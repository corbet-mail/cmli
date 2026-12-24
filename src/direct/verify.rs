// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! `verify` of a sorted import: every target account is listed anew, and each email there proves one source
//! message at most.

use super::target::{Held, Target, digests, every_email, held, mailbox_of, target, target_key};
use super::{Item, SCHEMA, Work, carried, sql};
use crate::error::Result;
use crate::inventory::Store;
use crate::job::Job;
use cmll::mail;
use std::collections::{HashMap, HashSet};

/// What the fresh listing of the target says about everything that was brought.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Proof {
    pub expected: u64,
    pub verified: u64,
    /// There, but in another folder than the sorting names.
    pub misplaced: u64,
    /// Only in the trash or spam folder without the sorting saying so.
    pub discarded: u64,
    pub missing: u64,
    pub bad: u64,
    /// No longer at the source when they were asked for: reported, not blocking.
    pub vanished: u64,
    /// The source's keywords changed since they were last brought over.
    pub flags_differ: u64,
    /// The messages proven, by their inventory id.
    pub proven: Vec<i64>,
}

impl Proof {
    pub fn ok(&self) -> bool {
        self.missing == 0
            && self.discarded == 0
            && self.bad == 0
            && self.flags_differ == 0
            && self.verified == self.expected
    }
}

struct Row {
    state: String,
    sha: String,
    blob: String,
    flags: String,
}

fn rows(store: &Store) -> Result<HashMap<(i64, u64), Row>> {
    let mut st = store
        .db()
        .prepare(
            "SELECT message, uidvalidity, state, sha256, blob, flags FROM arrived WHERE state != 'open'",
        )
        .map_err(sql)?;
    st.query_map([], |r| {
        Ok((
            (r.get(0)?, r.get::<_, i64>(1)? as u64),
            Row {
                state: r.get(2)?,
                sha: r.get(3)?,
                blob: r.get(4)?,
                flags: r.get(5)?,
            },
        ))
    })
    .map_err(sql)?
    .collect::<std::result::Result<_, _>>()
    .map_err(sql)
}

/// Asks every target account anew.
pub fn verify(job: &Job, store: &Store, work: &Work) -> Result<Proof> {
    store.db().execute_batch(SCHEMA).map_err(sql)?;
    let names: Vec<String> = work.accounts.iter().map(|a| a.name.clone()).collect();
    let t = Target::connect(job, &names)?;
    let rows = rows(store)?;
    let mut proof = Proof::default();
    for (i, a) in t.accounts.iter().enumerate() {
        let mut items: Vec<(&Item, &Row)> = Vec::new();
        for item in work.messages.iter().filter(|m| m.account == i) {
            match rows.get(&(item.message, item.uidvalidity)) {
                Some(row) if row.state == "gone" => proof.vanished += 1,
                Some(row) if row.state == "done" => {
                    proof.expected += 1;
                    proof.flags_differ += u64::from(carried(&item.flags) != row.flags);
                    items.push((item, row));
                }
                row => {
                    proof.expected += 1;
                    proof.bad += u64::from(row.is_some());
                    proof.missing += u64::from(row.is_none());
                }
            }
        }
        if items.is_empty() {
            continue;
        }
        let there = held(&t.client, a, &every_email(&t.client, a)?)?;
        let blobs: Vec<String> = there.iter().map(|h| h.blob.clone()).collect();
        let sha = digests(&t.client, a, &blobs)?;
        let folders = mail::folders(&t.client, a).map_err(target)?;
        let discard: HashSet<&str> = folders
            .list
            .iter()
            .filter(|f| matches!(f.role.as_deref(), Some("trash" | "junk")))
            .map(|f| f.id.as_str())
            .collect();
        let by_blob: HashMap<&str, &Held> = there.iter().map(|h| (h.blob.as_str(), h)).collect();
        let mut used: HashSet<&str> = HashSet::new();
        let mut found: Vec<(&Item, Option<&Held>)> = Vec::new();
        let mut later: Vec<(&Item, &Row)> = Vec::new();
        // First each by the blob id it got; the digest confirms.
        for (item, row) in items {
            match by_blob
                .get(row.blob.as_str())
                .filter(|h| sha.get(&h.blob) == Some(&row.sha) && used.insert(&h.blob))
            {
                Some(h) => found.push((item, Some(*h))),
                None => later.push((item, row)),
            }
        }
        // Then by content, for what was copied and deleted since: one email for one message.
        for (item, row) in later {
            let wanted = mailbox_of(&folders, &target_key(work, item)?);
            let free =
                |h: &&Held| sha.get(&h.blob) == Some(&row.sha) && !used.contains(h.blob.as_str());
            let one = there
                .iter()
                .find(|h| free(h) && wanted.as_ref().is_some_and(|w| h.mailboxes.contains(w)))
                .or_else(|| {
                    there
                        .iter()
                        .filter(free)
                        .max_by_key(|h| h.mailboxes.iter().any(|m| !discard.contains(m.as_str())))
                });
            if let Some(h) = one {
                used.insert(&h.blob);
            }
            found.push((item, one));
        }
        for (item, one) in found {
            let Some(h) = one else {
                proof.missing += 1;
                continue;
            };
            let wanted = mailbox_of(&folders, &target_key(work, item)?);
            if !wanted.is_some_and(|w| h.mailboxes.contains(&w)) {
                if h.mailboxes.iter().all(|m| discard.contains(m.as_str())) {
                    proof.discarded += 1;
                    continue;
                }
                proof.misplaced += 1;
            }
            proof.verified += 1;
            proof.proven.push(item.message);
        }
    }
    Ok(proof)
}
