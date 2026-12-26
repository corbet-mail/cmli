// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! Going on after an interrupted run: what of the open batch is at the target already?
//!
//! An arrived message is found by its content, copies are counted, and each arrived email stands for one
//! source message only.

use super::target::{Held, Target, digests, every_email, held, target};
use super::transfer::Message;
use super::{Key, LONGEST_WAIT, key, sql, utc};
use crate::error::{Error, Result};
use crate::inventory::Store;
use crate::sorting::{Item, Work};
use cmll::AccountId;
use rusqlite::{OptionalExtension as _, params};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::{Duration, Instant};

/// An account in which nothing changes for this long is not being imported into.
const REST: Duration = Duration::from_secs(10);

/// One message that was about to be imported.
struct Open {
    folder: String,
    uidvalidity: i64,
    uid: i64,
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
                "SELECT folder, uidvalidity, uid, account, mailbox, since, sha256, size, received, blob
                 FROM arrived WHERE state = 'open'",
            )
            .map_err(sql)?;
        st.query_map([], |r| {
            Ok(Open {
                folder: r.get(0)?,
                uidvalidity: r.get(1)?,
                uid: r.get(2)?,
                account: r.get(3)?,
                mailbox: r.get(4)?,
                since: r.get(5)?,
                sha: r.get(6)?,
                size: r.get::<_, i64>(7)?.max(0) as u64,
                received: r.get(8)?,
                blob: r.get(9)?,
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
        let mut rested = false;
        let mut candidates: Vec<Held> = loop {
            let made = made_since(t, &a, state)?;
            let candidates: Vec<Held> = held(&t.client, &a, &made)?
                .into_iter()
                .filter(|h| !taken.contains(&h.blob) && rows.iter().any(|o| o.could_be(h)))
                .collect();
            if candidates.len() >= rows.len() {
                break candidates;
            }
            // Before anything is imported again, the whole account is looked at: the server's list of what is
            // new does not have to name every email.
            if rested {
                break held(&t.client, &a, &every_email(&t.client, &a)?)?
                    .into_iter()
                    .filter(|h| !taken.contains(&h.blob) && rows.iter().any(|o| o.could_be(h)))
                    .collect();
            }
            // The server may still be at work on the import whose answer nobody waits for any more.
            at_rest(t, &a)?;
            rested = true;
        };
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
                    "UPDATE arrived SET state = 'done', email = ?4, blob = ?5 WHERE folder = ?1 AND uidvalidity = ?2 AND uid = ?3",
                    params![o.folder, o.uidvalidity, o.uid, h.email, h.blob],
                )
                .map_err(sql)?;
                adopted += 1;
            }
            None => {
                tx.execute(
                    "DELETE FROM arrived WHERE folder = ?1 AND uidvalidity = ?2 AND uid = ?3",
                    params![o.folder, o.uidvalidity, o.uid],
                )
                .map_err(sql)?;
            }
        }
    }
    tx.commit().map_err(sql)?;
    Ok(adopted)
}

/// Waits until nothing has changed in the account for a while.
fn at_rest(t: &Target, a: &AccountId) -> Result<()> {
    let state = || Ok::<_, Error>(t.client.get(a, "Email", &[], &[]).map_err(target)?.state);
    let begun = Instant::now();
    let (mut last, mut since) = (state()?, Instant::now());
    while since.elapsed() < REST && begun.elapsed() < LONGEST_WAIT {
        std::thread::sleep(Duration::from_secs(1));
        let now = state()?;
        if now != last {
            (last, since) = (now, Instant::now());
        }
    }
    Ok(())
}

fn made_since(t: &Target, a: &AccountId, state: &str) -> Result<Vec<String>> {
    match t.client.changes(a, "Email", state) {
        Ok(changes) => Ok(changes.created.into_iter().chain(changes.updated).collect()),
        // The server no longer knows the state: everything is looked at.
        Err(cmll::Error::Method(_)) => every_email(&t.client, a),
        Err(e) => Err(target(e)),
    }
}

/// One that was found otherwise than sent right after its import, because somebody moved, marked or deleted it
/// at that moment, is looked at again: with its own content it counts as arrived.
fn look_again(store: &mut Store, t: &Target) -> Result<()> {
    for (name, a) in t.names.iter().zip(&t.accounts) {
        let rows: Vec<(String, String)> = {
            let mut st = store
                .db()
                .prepare("SELECT blob, sha256 FROM arrived WHERE state = 'bad' AND account = ?1")
                .map_err(sql)?;
            st.query_map([name], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(sql)?
                .collect::<std::result::Result<_, _>>()
                .map_err(sql)?
        };
        if rows.is_empty() {
            continue;
        }
        let there: HashSet<String> = held(&t.client, a, &every_email(&t.client, a)?)?
            .into_iter()
            .map(|h| h.blob)
            .collect();
        let blobs: Vec<String> = rows
            .iter()
            .map(|r| r.0.clone())
            .filter(|b| there.contains(b))
            .collect();
        let found = digests(&t.client, a, &blobs)?;
        for (blob, sha) in rows {
            // One that is not there any more is `done` for a moment: `missing` follows it.
            if !there.contains(&blob) || found.get(&blob) == Some(&sha) {
                store
                    .db()
                    .execute(
                        "UPDATE arrived SET state = 'done' WHERE state = 'bad' AND account = ?1 AND blob = ?2",
                        params![name, blob],
                    )
                    .map_err(sql)?;
            }
        }
    }
    Ok(())
}

/// A proven message of the work whose content left its account: moved or copied within the job's accounts it
/// is followed, gone altogether it is marked lost and so brought again if the source still has it.
pub(super) fn missing(store: &mut Store, t: &Target, work: &Work) -> Result<u64> {
    look_again(store, t)?;
    let done: HashMap<Key, (String, String, String)> = {
        let mut st = store
            .db()
            .prepare(
                "SELECT folder, uidvalidity, uid, account, sha256, blob FROM arrived WHERE state = 'done'",
            )
            .map_err(sql)?;
        st.query_map([], |r| {
            Ok((
                (
                    r.get(0)?,
                    r.get::<_, i64>(1)? as u64,
                    r.get::<_, i64>(2)? as u64,
                ),
                (r.get(3)?, r.get(4)?, r.get(5)?),
            ))
        })
        .map_err(sql)?
        .collect::<std::result::Result<_, _>>()
        .map_err(sql)?
    };
    let current: Vec<(&Item, &(String, String, String))> = work
        .messages
        .iter()
        .filter_map(|m| Some((m, done.get(&key(m))?)))
        .collect();
    if current.is_empty() {
        return Ok(0);
    }
    let mut listed: Vec<(&str, Vec<Held>)> = Vec::new();
    for (name, a) in t.names.iter().zip(&t.accounts) {
        listed.push((name, held(&t.client, a, &every_email(&t.client, a)?)?));
    }
    let there: HashSet<&str> = listed
        .iter()
        .flat_map(|(_, l)| l.iter().map(|h| h.blob.as_str()))
        .collect();
    let gone: Vec<_> = current
        .iter()
        .filter(|(_, (_, _, blob))| !there.contains(blob.as_str()))
        .collect();
    if gone.is_empty() {
        return Ok(0);
    }
    // Where else the content may be: every email that stands for no message yet.
    let mut used: HashSet<String> = done.values().map(|d| d.2.clone()).collect();
    let mut free: Vec<(&str, String, String)> = Vec::new();
    for ((name, list), a) in listed.iter().zip(&t.accounts) {
        let blobs: Vec<String> = list
            .iter()
            .filter(|h| !used.contains(&h.blob))
            .map(|h| h.blob.clone())
            .collect();
        for (blob, sha) in digests(&t.client, a, &blobs)? {
            free.push((name, blob, sha));
        }
    }
    let mut forgotten = 0;
    let tx = store.db_mut().transaction().map_err(sql)?;
    for (item, (_, sha, _)) in gone {
        match free
            .iter()
            .find(|(_, blob, s)| s == sha && !used.contains(blob))
        {
            Some((account, blob, _)) => {
                used.insert(blob.clone());
                tx.execute(
                    "UPDATE arrived SET account = ?4, blob = ?5 WHERE folder = ?1 AND uidvalidity = ?2 AND uid = ?3",
                    params![item.folder, item.uidvalidity as i64, item.uid as i64, account, blob],
                )
                .map_err(sql)?;
            }
            None => {
                // Not forgotten: should the source no longer have it either, `verify` has to keep saying so.
                tx.execute(
                    "UPDATE arrived SET state = 'lost' WHERE folder = ?1 AND uidvalidity = ?2 AND uid = ?3",
                    params![item.folder, item.uidvalidity as i64, item.uid as i64],
                )
                .map_err(sql)?;
                forgotten += 1;
            }
        }
    }
    tx.commit().map_err(sql)?;
    Ok(forgotten)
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

/// A message that arrived under another number is not brought again: a proven row that no message of the work
/// has any more is taken over by it. Identical content is not enough for that, since two deliveries of one
/// text are two messages, and each needs a copy of its own:
/// - at Gmail the row must have the same `X-GM-MSGID`;
/// - elsewhere the folder must really have been renumbered (same name, another `UIDVALIDITY`), and one old
///   proof serves one new number.
///
/// Anything else is imported: a second copy is better than one copy standing for two messages.
/// It stays in the folder it was put in; `place` moves it if the table names another.
pub(super) fn taken_over(
    store: &Store,
    listed: &HashSet<Key>,
    account: &str,
    m: &Message,
) -> Result<bool> {
    let gm: String = store
        .db()
        .query_row(
            "SELECT COALESCE(gm_msgid, '') FROM messages WHERE id = ?1",
            [m.item.message],
            |r| r.get(0),
        )
        .optional()
        .map_err(sql)?
        .unwrap_or_default();
    let mut st = store
        .db()
        .prepare_cached(
            "SELECT folder, uidvalidity, uid FROM arrived
             WHERE state = 'done' AND sha256 = ?1 AND account = ?2 AND gm = ?4
                   AND (?4 != '' OR folder = ?5 AND uidvalidity != ?6)
             ORDER BY target != ?3, uid",
        )
        .map_err(sql)?;
    let rows: Vec<Key> = st
        .query_map(
            params![
                m.sha,
                account,
                m.target,
                gm,
                m.item.folder,
                m.item.uidvalidity as i64
            ],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get::<_, i64>(1)? as u64,
                    r.get::<_, i64>(2)? as u64,
                ))
            },
        )
        .map_err(sql)?
        .collect::<std::result::Result<_, _>>()
        .map_err(sql)?;
    let Some(old) = rows.into_iter().find(|row| !listed.contains(row)) else {
        return Ok(false);
    };
    store
        .db()
        .execute(
            "UPDATE arrived SET folder = ?4, uidvalidity = ?5, uid = ?6 WHERE folder = ?1 AND uidvalidity = ?2 AND uid = ?3",
            params![
                old.0,
                old.1 as i64,
                old.2 as i64,
                m.item.folder,
                m.item.uidvalidity as i64,
                m.item.uid as i64
            ],
        )
        .map_err(sql)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sorting::Item;
    use crate::direct::SCHEMA;

    fn message(uidvalidity: u64, uid: u64) -> Message {
        Message {
            item: Item {
                message: 0,
                folder: "INBOX".into(),
                uidvalidity,
                uid,
                size: 1,
                received: None,
                flags: String::new(),
                message_id: None,
                account: 0,
                target: 0,
                role: None,
                folder_id: 1,
                jmap_id: None,
                blob: None,
            },
            target: "path:a".into(),
            raw: Vec::new(),
            sha: "same".into(),
            flags: String::new(),
        }
    }

    #[test]
    fn without_googles_id_only_a_renumbered_folder_hands_a_proof_on() {
        let store = Store::open(None, "test").unwrap();
        store.db().execute_batch(SCHEMA).unwrap();
        store
            .db()
            .execute(
                "INSERT INTO arrived(folder, uidvalidity, uid, state, sha256, account, target)
                 VALUES('INBOX', 1, 1, 'done', 'same', 'a', 'path:a')",
                [],
            )
            .unwrap();
        let none = HashSet::new();
        // the old one left, an identical one has a new number under the same numbering
        assert!(!taken_over(&store, &none, "a", &message(1, 2)).unwrap());
        assert!(taken_over(&store, &none, "a", &message(2, 7)).unwrap());
        // one old proof for one new number
        let listed = HashSet::from([("INBOX".to_owned(), 2, 7)]);
        assert!(!taken_over(&store, &listed, "a", &message(2, 8)).unwrap());
    }
}
