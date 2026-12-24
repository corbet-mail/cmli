// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! Going on after an interrupted run: what of the open batch is at the target already?
//!
//! An arrived message is found by its content, copies are counted, and each arrived email stands for one
//! source message only.

use super::target::{Held, Target, digests, every_email, held, target};
use super::transfer::Message;
use super::{Item, sql, utc};
use crate::error::{Error, Result};
use crate::inventory::Store;
use cmll::AccountId;
use rusqlite::params;
use std::collections::{BTreeSet, HashMap, HashSet};

/// One message that was about to be imported.
struct Open {
    message: i64,
    uidvalidity: i64,
    account: String,
    mailbox: String,
    since: String,
    sha: String,
    size: u64,
    received: i64,
    /// Known when the server's answer had arrived.
    blob: String,
}

impl Open {
    fn could_be(&self, h: &Held) -> bool {
        h.size == self.size && (self.received <= 0 || h.received == utc(self.received))
    }
}

/// Adopts what arrived of the open rows and forgets the rest, which is then imported again.
pub(super) fn resume(store: &mut Store, t: &Target) -> Result<u64> {
    let open: Vec<Open> = {
        let mut st = store
            .db()
            .prepare(
                "SELECT message, uidvalidity, account, mailbox, since, sha256, size, received, blob
                 FROM arrived WHERE state = 'open'",
            )
            .map_err(sql)?;
        st.query_map([], |r| {
            Ok(Open {
                message: r.get(0)?,
                uidvalidity: r.get(1)?,
                account: r.get(2)?,
                mailbox: r.get(3)?,
                since: r.get(4)?,
                sha: r.get(5)?,
                size: r.get::<_, i64>(6)?.max(0) as u64,
                received: r.get(7)?,
                blob: r.get(8)?,
            })
        })
        .map_err(sql)?
        .collect::<std::result::Result<_, _>>()
        .map_err(sql)?
    };
    let accounts: BTreeSet<&str> = open.iter().map(|o| o.account.as_str()).collect();
    let mut adopted = 0;
    for name in accounts {
        let rows: Vec<&Open> = open.iter().filter(|o| o.account == name).collect();
        adopted += resume_account(store, t, name, &rows)?;
    }
    Ok(adopted)
}

fn resume_account(store: &mut Store, t: &Target, name: &str, rows: &[&Open]) -> Result<u64> {
    let a = t.client.account(name).map_err(|_| {
        Error::Refused(
            "an interrupted run was importing into an account the login no longer sees".into(),
        )
    })?;
    // Contents that are not one of the open messages: there before, or proven for another.
    let mut taken: HashSet<String> = {
        let mut st = store
            .db()
            .prepare(
                "SELECT blob FROM before WHERE account = ?1
                 UNION SELECT blob FROM arrived WHERE account = ?1 AND state != 'open'",
            )
            .map_err(sql)?;
        st.query_map([name], |r| r.get(0))
            .map_err(sql)?
            .collect::<std::result::Result<_, _>>()
            .map_err(sql)?
    };
    let mut adopt: Vec<(&Open, Option<Held>)> = Vec::new();

    // With the answer received, the blob id says which email it is.
    let (mut known, lost): (Vec<&Open>, Vec<&Open>) =
        rows.iter().copied().partition(|o| !o.blob.is_empty());
    if !known.is_empty() {
        let all = held(&t.client, &a, &every_email(&t.client, &a)?)?;
        let mut by_blob: HashMap<String, Held> =
            all.into_iter().map(|h| (h.blob.clone(), h)).collect();
        for o in known.drain(..) {
            let found = by_blob.remove(&o.blob);
            taken.insert(o.blob.clone());
            adopt.push((o, found));
        }
    }

    // With the answer lost, the content is looked for among what was made since.
    let mut since: HashMap<&str, Vec<&Open>> = HashMap::new();
    for o in lost {
        since.entry(&o.since).or_default().push(o);
    }
    for (state, rows) in since {
        let made = made_since(t, &a, state)?;
        let mut candidates: Vec<Held> = held(&t.client, &a, &made)?
            .into_iter()
            .filter(|h| !taken.contains(&h.blob) && rows.iter().any(|o| o.could_be(h)))
            .collect();
        let blobs: Vec<String> = candidates.iter().map(|h| h.blob.clone()).collect();
        let found = digests(&t.client, &a, &blobs)?;
        for o in rows {
            let fits = |h: &Held| found.get(&h.blob) == Some(&o.sha);
            let i = candidates
                .iter()
                .position(|h| fits(h) && h.mailboxes.contains(&o.mailbox))
                .or_else(|| candidates.iter().position(fits));
            let one = i.map(|i| candidates.swap_remove(i));
            if let Some(h) = &one {
                taken.insert(h.blob.clone());
            }
            adopt.push((o, one));
        }
    }

    let tx = store.db_mut().transaction().map_err(sql)?;
    let mut adopted = 0;
    for (o, found) in adopt {
        match found {
            Some(h) => {
                tx.execute(
                    "UPDATE arrived SET state = 'done', email = ?3, blob = ?4 WHERE message = ?1 AND uidvalidity = ?2",
                    params![o.message, o.uidvalidity, h.email, h.blob],
                )
                .map_err(sql)?;
                adopted += 1;
            }
            None => {
                tx.execute(
                    "DELETE FROM arrived WHERE message = ?1 AND uidvalidity = ?2",
                    params![o.message, o.uidvalidity],
                )
                .map_err(sql)?;
            }
        }
    }
    tx.commit().map_err(sql)?;
    Ok(adopted)
}

fn made_since(t: &Target, a: &AccountId, state: &str) -> Result<Vec<String>> {
    match t.client.changes(a, "Email", state) {
        Ok(changes) => Ok(changes.created),
        // The server no longer knows the state: everything is looked at.
        Err(cmll::Error::Method(_)) => every_email(&t.client, a),
        Err(e) => Err(target(e)),
    }
}

/// Writes down what the accounts of this run hold before anything is imported.
pub(super) fn snapshot(store: &mut Store, t: &Target, todo: &[&Item]) -> Result<()> {
    for (i, a) in t.accounts.iter().enumerate() {
        if !todo.iter().any(|m| m.account == i) {
            continue;
        }
        let name = &t.names[i];
        let all = held(&t.client, a, &every_email(&t.client, a)?)?;
        let tx = store.db_mut().transaction().map_err(sql)?;
        tx.execute("DELETE FROM before WHERE account = ?1", [name])
            .map_err(sql)?;
        {
            let mut insert = tx
                .prepare("INSERT OR IGNORE INTO before(account, blob) VALUES(?1, ?2)")
                .map_err(sql)?;
            for h in all {
                insert.execute(params![name, h.blob]).map_err(sql)?;
            }
        }
        tx.commit().map_err(sql)?;
    }
    Ok(())
}

/// A message that arrived under another number (the source renumbered or moved the folder) is not brought
/// again: a proven row that no message of the work has any more is taken over by one with the same content.
pub(super) fn taken_over(
    store: &Store,
    listed: &HashSet<(i64, u64)>,
    account: &str,
    m: &Message,
) -> Result<bool> {
    let mut st = store
        .db()
        .prepare_cached(
            "SELECT message, uidvalidity FROM arrived WHERE state = 'done' AND sha256 = ?1 AND account = ?2 AND target = ?3",
        )
        .map_err(sql)?;
    let rows: Vec<(i64, i64)> = st
        .query_map(params![m.sha, account, m.target], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .map_err(sql)?
        .collect::<std::result::Result<_, _>>()
        .map_err(sql)?;
    let Some((message, uidvalidity)) = rows
        .into_iter()
        .find(|(message, v)| !listed.contains(&(*message, *v as u64)))
    else {
        return Ok(false);
    };
    store
        .db()
        .execute(
            "UPDATE arrived SET message = ?3, uidvalidity = ?4 WHERE message = ?1 AND uidvalidity = ?2",
            params![message, uidvalidity, m.item.message, m.item.uidvalidity as i64],
        )
        .map_err(sql)?;
    Ok(true)
}
