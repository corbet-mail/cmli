// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! What a run would do, and what it refuses before anything is read.

use super::target::{Target, mailbox_of, target, target_key};
use super::{SCHEMA, handled, key, sql};
use crate::error::{Error, Result};
use crate::inventory::Store;
use crate::job::Job;
use crate::sorting::{Item, Work};
use cmll::{AccountId, Client, mail};

/// What a run would do in one account.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AccountPlan {
    pub name: String,
    pub messages: u64,
    pub bytes: u64,
    pub folders_there: u64,
    /// Paths (or `role:x`) a run would make.
    pub folders_new: Vec<String>,
    /// The `[limits]` number of folders, if the job names one.
    pub max_mailboxes: Option<u64>,
    pub largest: u64,
    /// Messages the target or `[limits]` will not take because of their size; they are not read.
    pub too_large: u64,
    /// What it would bring into each folder (a path, or `role:x`): messages.
    pub folders: std::collections::BTreeMap<String, u64>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Plan {
    pub accounts: Vec<AccountPlan>,
    /// How many days the source needs at its daily limit, when the job names it.
    pub source_days: Option<u64>,
}

/// The largest message a run takes.
pub(super) fn largest_taken(job: &Job, client: &Client) -> u64 {
    let server = client.limits().max_size_upload;
    job.limits
        .max_message_size
        .map_or(server, |n| n.min(server))
}

/// Looks at one account and refuses one the login may not add mail or folders to.
fn look(
    client: &Client,
    a: &AccountId,
    number: usize,
    wanted: &[String],
    plan: &mut AccountPlan,
) -> Result<()> {
    let refused = |what: &str| {
        Error::Refused(format!(
            "the login may not {what} in account {number} of the table"
        ))
    };
    if !client
        .accounts()
        .iter()
        .any(|x| x.id == *a && x.capabilities.iter().any(|c| c == cmll::capability::MAIL))
    {
        return Err(refused("keep mail"));
    }
    let held = mail::folders(client, a).map_err(target)?;
    let got = client
        .get_all(a, "Mailbox", &["id", "myRights"])
        .map_err(target)?;
    let may = |id: &str, right: &str| {
        got.list
            .iter()
            .find(|m| m["id"] == id)
            .is_none_or(|m| m["myRights"][right] != false)
    };
    plan.folders_there = held.list.len() as u64;
    let mut new: Vec<String> = Vec::new();
    for key in wanted {
        if let Some(id) = mailbox_of(&held, key) {
            if !may(&id, "mayAddItems") {
                return Err(refused("add mail to a folder"));
            }
            continue;
        }
        let Some(path) = key.strip_prefix("path:") else {
            new.push(key.clone());
            continue;
        };
        let levels: Vec<&str> = path.split('/').collect();
        for depth in 1..=levels.len() {
            let prefix = format!("path:{}", levels[..depth].join("/"));
            if mailbox_of(&held, &prefix).is_some() || new.contains(&prefix) {
                continue;
            }
            let parent = format!("path:{}", levels[..depth - 1].join("/"));
            if depth > 1 && mailbox_of(&held, &parent).is_some_and(|p| !may(&p, "mayCreateChild")) {
                return Err(refused("make a folder"));
            }
            new.push(prefix);
        }
    }
    plan.folders_new = new;
    Ok(())
}

pub(super) fn wanted_of(work: &Work, items: &[&Item], account: usize) -> Result<Vec<String>> {
    let mut wanted = Vec::new();
    for item in items.iter().filter(|m| m.account == account) {
        let key = target_key(work, item)?;
        if !wanted.contains(&key) {
            wanted.push(key);
        }
    }
    Ok(wanted)
}

pub(super) fn plan_for(job: &Job, t: &Target, work: &Work, items: &[&Item]) -> Result<Plan> {
    let largest = largest_taken(job, &t.client);
    let mut plan = Plan::default();
    for (i, a) in t.accounts.iter().enumerate() {
        let mut one = AccountPlan {
            name: work.accounts[i].name.clone(),
            max_mailboxes: job.sort_limits().max_mailboxes,
            ..AccountPlan::default()
        };
        for item in items.iter().filter(|m| m.account == i) {
            one.messages += 1;
            one.bytes += item.size;
            one.largest = one.largest.max(item.size);
            one.too_large += u64::from(item.size > largest);
            if item.size <= largest {
                *one.folders.entry(target_key(work, item)?).or_default() += 1;
            }
        }
        let wanted = wanted_of(work, items, i)?;
        look(&t.client, a, i + 1, &wanted, &mut one)?;
        plan.accounts.push(one);
    }
    let bytes: u64 = plan.accounts.iter().map(|a| a.bytes).sum();
    plan.source_days = job
        .limits
        .source_bytes_per_day
        .filter(|n| *n > 0)
        .map(|n| bytes.div_ceil(n));
    Ok(plan)
}

/// What a run would bring now; nothing is read from the source and nothing is changed.
pub fn plan(job: &Job, store: &Store, work: &Work, limit: Option<usize>) -> Result<Plan> {
    store.db().execute_batch(SCHEMA).map_err(sql)?;
    let names: Vec<String> = work.accounts.iter().map(|a| a.name.clone()).collect();
    let t = Target::connect(job, &names)?;
    let done = handled(store)?;
    let largest = largest_taken(job, &t.client);
    let chosen = limit.map(|n| super::first(work, n, largest));
    let todo: Vec<&Item> = work
        .messages
        .iter()
        .filter(|i| !done.contains(&key(i)) && i.received.is_some())
        .filter(|i| {
            chosen
                .as_ref()
                .is_none_or(|c| i.size > largest || c.contains(&key(i)))
        })
        .collect();
    plan_for(job, &t, work, &todo)
}
