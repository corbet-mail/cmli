// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! What changed at the source after a message was brought: a keyword that came or went there comes or goes
//! at the target. What the owner did there stays.

use super::target::{Target, every_email, held, target};
use super::{carried, sql};
use crate::error::{Error, Result};
use crate::inventory::Store;
use crate::sorting::{Item, Work};
use cmll::{Set, Value};
use rusqlite::{OptionalExtension, params};
use serde_json::{Map, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};

struct Change<'a> {
    item: &'a Item,
    /// Where the copy lies: one taken over stays there, whatever account the table names now.
    account: String,
    blob: String,
    now: String,
    patch: Map<String, Value>,
}

/// The messages whose keywords at the source differ from those last brought, with what to change.
fn changed<'a>(store: &Store, items: impl Iterator<Item = &'a Item>) -> Result<Vec<Change<'a>>> {
    let mut st = store
        .db()
        .prepare("SELECT blob, flags, account FROM arrived WHERE folder = ?1 AND uidvalidity = ?2 AND uid = ?3 AND state = 'done'")
        .map_err(sql)?;
    let mut out = Vec::new();
    for item in items {
        let row: Option<(String, String, String)> = st
            .query_row(
                params![item.folder, item.uidvalidity as i64, item.uid as i64],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(sql)?;
        let Some((blob, then, account)) = row else {
            continue;
        };
        let now = carried(&item.flags);
        if now == then {
            continue;
        }
        let old: BTreeSet<&str> = then.split_whitespace().collect();
        let new: BTreeSet<&str> = now.split_whitespace().collect();
        let mut patch = Map::new();
        for k in new.difference(&old) {
            patch.insert(format!("keywords/{k}"), Value::Bool(true));
        }
        for k in old.difference(&new) {
            patch.insert(format!("keywords/{k}"), Value::Null);
        }
        out.push(Change {
            item,
            account,
            blob,
            now,
            patch,
        });
    }
    Ok(out)
}

pub(super) fn carry(store: &mut Store, t: &Target, work: &Work) -> Result<u64> {
    let mut count = 0;
    let mut by_account: BTreeMap<String, Vec<Change>> = BTreeMap::new();
    for change in changed(store, work.messages.iter())? {
        by_account
            .entry(change.account.clone())
            .or_default()
            .push(change);
    }
    for (name, changes) in by_account {
        // an account the login no longer sees: nothing is recorded, so `verify` goes on naming the difference
        let Ok(a) = &t.client.account(&name) else {
            continue;
        };
        let all = held(&t.client, a, &every_email(&t.client, a)?)?;
        let ids: HashMap<&str, &str> = all
            .iter()
            .map(|h| (h.blob.as_str(), h.email.as_str()))
            .collect();
        // One that was deleted at the target stays deleted.
        let update: Map<String, Value> = changes
            .iter()
            .filter_map(|c| Some(((*ids.get(c.blob.as_str())?).to_owned(), json!(c.patch))))
            .collect();
        if !update.is_empty() {
            let answer = t
                .client
                .set(
                    a,
                    "Email",
                    Set {
                        update,
                        ..Set::default()
                    },
                )
                .map_err(target)?;
            if !answer.complete() {
                return Err(Error::Target(format!(
                    "the keywords of {} emails could not be changed",
                    answer.not_updated.len()
                )));
            }
        }
        for c in &changes {
            store
                .db()
                .execute(
                    "UPDATE arrived SET flags = ?4 WHERE folder = ?1 AND uidvalidity = ?2 AND uid = ?3",
                    params![c.item.folder, c.item.uidvalidity as i64, c.item.uid as i64, c.now],
                )
                .map_err(sql)?;
            count += 1;
        }
    }
    Ok(count)
}
