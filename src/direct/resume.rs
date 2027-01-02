// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! What earlier runs have brought: what of an interrupted batch is at the target already, what has been moved
//! or deleted there since, and which message the source now has under another place.
//!
//! An arrived message is found by its content, copies are counted, and each arrived email stands for one
//! source message only. What was brought once is not brought again, whatever became of it at the target.

use super::target::{Held, Target, digests, every_email, held, target, target_key};
use super::transfer::Message;
use super::{Key, LONGEST_WAIT, key, sql, utc};
use crate::error::{Error, Result};
use crate::imap::{Connection, Options};
use crate::inventory::Store;
use crate::job::Job;
use crate::sorting::{Item, Work};
use cmll::{AccountId, Set, Value, mail};
use rusqlite::{OptionalExtension as _, params};
use serde_json::Map;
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
    /// `size:SHA-256` it would have with its line ends rewritten.
    crlf: String,
}

impl Open {
    fn could_be(&self, h: &Held) -> bool {
        // also in the form a server that rewrites line ends holds it, or it would be imported a second time
        let size = h.size == self.size || self.crlf.starts_with(&format!("{}:", h.size));
        size && h.received == utc(self.received)
    }
}

/// A source message as it was read to look for it at the target.
struct Sought<'a> {
    item: &'a Item,
    sha: String,
    size: u64,
    /// `size:SHA-256` with its line ends rewritten.
    crlf: String,
}

/// An older inventory lies beside this one: what it recorded is at the target and not on record here. Each
/// message not on record is read, and a copy of these bytes and this arrival date that stands for no message
/// yet is taken for it, in its own account first. What was deleted or changed at the target since cannot be told
/// from what never arrived: it is brought again.
pub(super) fn find_again(
    store: &mut Store,
    job: &Job,
    t: &Target,
    work: &Work,
    opts: Options,
) -> Result<u64> {
    let recorded = super::keys(store, "true")?;
    let taken: HashSet<(String, String)> = {
        let mut st = store
            .db()
            .prepare("SELECT account, blob FROM arrived")
            .map_err(sql)?;
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(sql)?
            .collect::<std::result::Result<_, _>>()
            .map_err(sql)?
    };
    let mut there: Vec<(usize, Held, String)> = Vec::new();
    for (i, a) in t.accounts.iter().enumerate() {
        let all = held(&t.client, a, &every_email(&t.client, a)?)?;
        let blobs: Vec<String> = all.iter().map(|h| h.blob.clone()).collect();
        let shas = digests(&t.client, a, &blobs)?;
        for h in all {
            if let Some(sha) = shas.get(&h.blob)
                && !taken.contains(&(t.names[i].clone(), h.blob.clone()))
            {
                there.push((i, h, sha.clone()));
            }
        }
    }

    let mut wanted: Vec<&Item> = work
        .messages
        .iter()
        .filter(|i| i.received.is_some() && !recorded.contains(&key(i)))
        .collect();
    wanted.sort_by(|a, b| (&a.folder, a.uid).cmp(&(&b.folder, b.uid)));
    let s = &job.source;
    let password = s
        .password
        .as_ref()
        .ok_or_else(|| Error::Config("source.password is required".into()))?
        .resolve()?;
    let mut conn = Connection::connect(s.url.as_deref().unwrap_or_default(), opts)?;
    conn.login(
        s.user.as_deref().unwrap_or_default(),
        s.act_as.as_deref(),
        &password,
    )?;
    let mut sought: Vec<Sought> = Vec::new();
    for folder in wanted.chunk_by(|a, b| a.folder == b.folder) {
        // a folder renumbered since the survey is left to the transfer, which stops on it
        if conn.examine(&folder[0].folder)?.uidvalidity != folder[0].uidvalidity {
            continue;
        }
        let items: HashMap<u64, &Item> = folder.iter().map(|i| (i.uid, *i)).collect();
        let sizes: Vec<(u64, u64)> = folder.iter().map(|i| (i.uid, i.size)).collect();
        conn.bodies_of(&sizes, &mut |m| {
            if let (Some(raw), Some(item)) = (m.body, items.get(&m.uid)) {
                sought.push(Sought {
                    item,
                    sha: crate::stage::sha256(&raw),
                    size: raw.len() as u64,
                    crlf: crate::lines::rewritten(&raw)
                        .map_or_else(String::new, |(n, sha)| format!("{n}:{}", super::hex(&sha))),
                });
            }
            Ok(())
        })?;
    }
    conn.logout();

    let mut used = vec![false; there.len()];
    let mut found = vec![false; sought.len()];
    let mut n = 0;
    // The very bytes for all of them first, then the form a server that rewrites line ends holds.
    for rewritten in [false, true] {
        for (s, done) in sought.iter().zip(&mut found) {
            let sha = if rewritten {
                s.crlf.split_once(':').map(|c| c.1)
            } else {
                Some(s.sha.as_str())
            };
            let received = utc(s.item.received.unwrap_or(0));
            let at = (0..there.len())
                .filter(|&i| !used[i] && Some(there[i].2.as_str()) == sha)
                .filter(|&i| there[i].1.received == received)
                .min_by_key(|&i| there[i].0 != s.item.account);
            let Some(at) = at.filter(|_| !*done) else {
                continue;
            };
            (used[at], *done) = (true, true);
            n += 1;
            let (account, h, _) = &there[at];
            let (state, why) = if rewritten {
                ("bad", crate::lines::REASON)
            } else {
                ("done", "")
            };
            store
                .db()
                .execute(
                    "INSERT OR IGNORE INTO arrived(folder, uidvalidity, uid, state, sha256, account, target, mailbox,
                                                   email, size, blob, flags, received, gm, why, crlf)
                     VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13,
                            COALESCE((SELECT gm_msgid FROM messages WHERE id = ?14), ''), ?15, ?16)",
                    params![
                        s.item.folder,
                        s.item.uidvalidity as i64,
                        s.item.uid as i64,
                        state,
                        s.sha,
                        t.names[*account],
                        target_key(work, s.item)?,
                        h.mailboxes.iter().next().map_or("", String::as_str),
                        h.email,
                        s.size as i64,
                        h.blob,
                        super::carried(&s.item.flags),
                        s.item.received.unwrap_or(0),
                        s.item.message,
                        why,
                        s.crlf,
                    ],
                )
                .map_err(sql)?;
        }
    }
    Ok(n)
}

/// Adopts what arrived of the open rows. The rest is imported again, and its row stays open until that has
/// succeeded: should the source lose the message first, `verify` has to know that it was never seen here.
pub(super) fn resume(store: &mut Store, t: &Target) -> Result<u64> {
    let open: Vec<Open> = {
        let mut st = store
            .db()
            .prepare(
                "SELECT folder, uidvalidity, uid, account, mailbox, since, sha256, size, received, blob, crlf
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
                crlf: r.get(10)?,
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
    let mut adopt: Vec<(&Open, Held)> = Vec::new();

    // With the answer received, the blob id says which email it is.
    let (mut known, lost): (Vec<&Open>, Vec<&Open>) =
        rows.iter().copied().partition(|o| !o.blob.is_empty());
    if !known.is_empty() {
        let all = held(&t.client, &a, &every_email(&t.client, &a)?)?;
        let mut by_blob: HashMap<String, Held> =
            all.into_iter().map(|h| (h.blob.clone(), h)).collect();
        for o in known.drain(..) {
            taken.insert(o.blob.clone());
            // Also when the server had answered that it made the email: nobody has read it back, so nobody
            // knows that it ever arrived. Brought once more rather than never.
            if let Some(h) = by_blob.remove(&o.blob) {
                adopt.push((o, h));
            }
        }
    }

    // With the answer lost, the content is looked for among what was made since.
    let mut since: HashMap<&str, Vec<&Open>> = HashMap::new();
    for o in lost {
        since.entry(&o.since).or_default().push(o);
    }
    // What is found is decided by the bytes: as many candidates as messages says nothing about whose they are.
    // Whatever is not found is waited for, and before it is imported again the whole account is looked at: the
    // server may still be at work, and its list of what is new does not have to name every email.
    for (state, mut left) in since {
        for look in 0..3 {
            if look == 1 {
                // The server may still be at work on the import whose answer nobody waits for any more.
                at_rest(t, &a)?;
            }
            let ids = if look == 2 {
                every_email(&t.client, &a)?
            } else {
                made_since(t, &a, state)?
            };
            let mut candidates: Vec<Held> = held(&t.client, &a, &ids)?
                .into_iter()
                .filter(|h| !taken.contains(&h.blob) && left.iter().any(|o| o.could_be(h)))
                .collect();
            let blobs: Vec<String> = candidates.iter().map(|h| h.blob.clone()).collect();
            let found = digests(&t.client, &a, &blobs)?;
            // Those that are there as sent come first, so that none of them is taken for the rewritten form of
            // another: a rewritten one is only taken once everything has been looked at.
            let forms: &[bool] = if look == 2 { &[false, true] } else { &[false] };
            for &rewritten in forms {
                left.retain(|o| {
                    // Its own date too: with the date of another of these messages it is somebody else's.
                    let fits = |h: &Held| {
                        o.could_be(h)
                            && found.get(&h.blob).is_some_and(|sha| {
                                if rewritten {
                                    o.crlf == format!("{}:{sha}", h.size)
                                } else {
                                    h.size == o.size && *sha == o.sha
                                }
                            })
                    };
                    let i = candidates
                        .iter()
                        .position(|h| fits(h) && h.mailboxes.contains(&o.mailbox))
                        .or_else(|| candidates.iter().position(fits));
                    let Some(i) = i else { return true };
                    let h = candidates.swap_remove(i);
                    taken.insert(h.blob.clone());
                    adopt.push((*o, h));
                    false
                });
            }
            if left.is_empty() {
                break;
            }
        }
    }

    let tx = store.db_mut().transaction().map_err(sql)?;
    let mut adopted = 0;
    for (o, h) in adopt {
        tx.execute(
            "UPDATE arrived SET state = 'bad', why = '', email = ?4, blob = ?5 WHERE folder = ?1 AND uidvalidity = ?2 AND uid = ?3",
            params![o.folder, o.uidvalidity, o.uid, h.email, h.blob],
        )
        .map_err(sql)?;
        adopted += 1;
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

/// What was written down about one arrival.
struct Arrival {
    key: Key,
    blob: String,
    sha: String,
    /// The carried keywords it was sent with.
    flags: String,
    received: i64,
    mailbox: String,
    /// `size:SHA-256` it would have with its line ends rewritten.
    crlf: String,
}

/// One that is not proven yet, because it was found otherwise than sent or because an interrupted run never
/// read it back. It counts as arrived only with its own content, the source's arrival date and the keywords it
/// was sent with; the folder may differ, since somebody may have filed it.
/// - Keywords that are missing are set, and asked for again.
/// - One with another date is brought once more; the copy made wrongly is removed when the right one is
///   proven (see `tidy`). Should that one be wrong too, it stays not proven and `verify` names it. One that
///   somebody has thrown into the trash is left there.
/// - One that is not there any more is brought again, whoever took it: it never arrived as it was sent, and
///   only a proven one is ever taken for deleted. Its row is open again until that has succeeded.
fn look_again(store: &mut Store, t: &Target) -> Result<()> {
    for (name, a) in t.names.iter().zip(&t.accounts) {
        let rows: Vec<Arrival> = {
            let mut st = store
                .db()
                .prepare(
                    "SELECT folder, uidvalidity, uid, blob, sha256, flags, received, mailbox, crlf FROM arrived
                     WHERE state = 'bad' AND account = ?1",
                )
                .map_err(sql)?;
            st.query_map([name], |r| {
                Ok(Arrival {
                    key: (
                        r.get(0)?,
                        r.get::<_, i64>(1)? as u64,
                        r.get::<_, i64>(2)? as u64,
                    ),
                    blob: r.get(3)?,
                    sha: r.get(4)?,
                    flags: r.get(5)?,
                    received: r.get(6)?,
                    mailbox: r.get(7)?,
                    crlf: r.get(8)?,
                })
            })
            .map_err(sql)?
            .collect::<std::result::Result<_, _>>()
            .map_err(sql)?
        };
        if rows.is_empty() {
            continue;
        }
        let there: HashMap<String, Held> = held(&t.client, a, &every_email(&t.client, a)?)?
            .into_iter()
            .map(|h| (h.blob.clone(), h))
            .collect();
        let blobs: Vec<String> = rows
            .iter()
            .map(|r| r.blob.clone())
            .filter(|b| there.contains_key(b))
            .collect();
        let found = digests(&t.client, a, &blobs)?;
        let discard =
            crate::disposable::disposable(&mail::folders(&t.client, a).map_err(target)?.list);
        for row in rows {
            let at = params![row.key.0, row.key.1 as i64, row.key.2 as i64];
            let proven = match there.get(&row.blob) {
                None => {
                    store.db().execute(REOPEN, at).map_err(sql)?;
                    continue;
                }
                Some(h) if found.get(&row.blob) != Some(&row.sha) => {
                    let rewritten = found
                        .get(&row.blob)
                        .is_some_and(|sha| row.crlf == format!("{}:{sha}", h.size));
                    if rewritten {
                        store
                            .db()
                            .execute(
                                "UPDATE arrived SET why = ?4 WHERE folder = ?1 AND uidvalidity = ?2 AND uid = ?3",
                                params![row.key.0, row.key.1 as i64, row.key.2 as i64, crate::lines::REASON],
                            )
                            .map_err(sql)?;
                    }
                    false
                }
                Some(h) if h.received != utc(row.received) => {
                    let thrown_away = !h.mailboxes.is_empty()
                        && !h.mailboxes.contains(&row.mailbox)
                        && h.mailboxes.iter().all(|m| discard.contains(m));
                    if thrown_away {
                        continue;
                    }
                    set_aside(store, name, &row)?;
                    continue;
                }
                Some(h) => give_keywords(t, a, &h.email, &row.flags)?,
            };
            if proven {
                store
                    .db()
                    .execute(
                        "UPDATE arrived SET state = 'done' WHERE folder = ?1 AND uidvalidity = ?2 AND uid = ?3",
                        at,
                    )
                    .map_err(sql)?;
            }
        }
    }
    Ok(())
}

/// An arrival that was never proven and is to be brought once more.
const REOPEN: &str = "UPDATE arrived SET state = 'open', why = 'again'
                      WHERE folder = ?1 AND uidvalidity = ?2 AND uid = ?3";

/// Records our wrongly dated copy and what it was sent with, and opens the arrival again so that the message is
/// brought once more: all in one, since a record without that would leave the row as it is for good.
fn set_aside(store: &mut Store, account: &str, row: &Arrival) -> Result<()> {
    let at = params![row.key.0, row.key.1 as i64, row.key.2 as i64];
    let tx = store.db_mut().transaction().map_err(sql)?;
    let first = tx
        .execute(
            "INSERT OR IGNORE INTO wrongs(folder, uidvalidity, uid, account, blob, sha256)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                row.key.0,
                row.key.1 as i64,
                row.key.2 as i64,
                account,
                row.blob,
                row.sha
            ],
        )
        .map_err(sql)?;
    // the copy on record and not yet forgotten: an interrupted run of an earlier version left it so
    let recorded: String = tx
        .query_row(
            "SELECT blob FROM wrongs WHERE folder = ?1 AND uidvalidity = ?2 AND uid = ?3",
            at,
            |r| r.get(0),
        )
        .map_err(sql)?;
    if first > 0 || recorded == row.blob {
        tx.execute(
            "INSERT OR REPLACE INTO wrong_sent(folder, uidvalidity, uid, mailbox, flags)
             SELECT folder, uidvalidity, uid, mailbox, flags FROM arrived
             WHERE folder = ?1 AND uidvalidity = ?2 AND uid = ?3",
            at,
        )
        .map_err(sql)?;
        tx.execute(REOPEN, at).map_err(sql)?;
    }
    tx.commit().map_err(sql)
}

/// Sets the keywords an email lacks of those it was sent with; whether it has them all, asked anew.
fn give_keywords(t: &Target, a: &AccountId, email: &str, flags: &str) -> Result<bool> {
    let lacking = || -> Result<Option<Vec<&str>>> {
        let got = t
            .client
            .get(a, "Email", &[email.to_owned()], &["id", "keywords"])
            .map_err(target)?;
        Ok(got.list.first().map(|e| {
            flags
                .split_whitespace()
                .filter(|k| e["keywords"][*k] != true)
                .collect()
        }))
    };
    let Some(missing) = lacking()? else {
        return Ok(false);
    };
    if missing.is_empty() {
        return Ok(true);
    }
    let patch: Map<String, Value> = missing
        .iter()
        .map(|k| (format!("keywords/{k}"), Value::Bool(true)))
        .collect();
    let mut update = Map::new();
    update.insert(email.to_owned(), Value::Object(patch));
    t.client
        .set(
            a,
            "Email",
            Set {
                update,
                ..Set::default()
            },
        )
        .map_err(target)?;
    Ok(lacking()?.is_some_and(|m| m.is_empty()))
}

/// One wrongly dated copy of ours, and the right one of the same message.
struct Wrong {
    folder: String,
    uid: i64,
    blob: String,
    sha: String,
    right: String,
    right_sha: String,
    right_account: String,
    received: i64,
    /// Where it was put and with which keywords; empty when that is not on record.
    mailbox: String,
    flags: String,
}

/// Removes our own wrongly dated copies of messages that have since arrived rightly. A copy is destroyed only
/// while the right one is seen at the target (the same content and date, outside trash and junk) and the wrong
/// one is where and as it was sent: one the owner filed, flagged or answered is the owner's now. The removal
/// holds to the state of the account that was looked at. Returns what is kept, and why.
pub(super) fn tidy(store: &mut Store, t: &Target) -> Result<Vec<String>> {
    let mut kept = Vec::new();
    for (name, a) in t.names.iter().zip(&t.accounts) {
        let wrong: Vec<Wrong> = {
            let mut st = store
                .db()
                .prepare(
                    "SELECT w.folder, w.uid, w.blob, w.sha256, r.blob, r.sha256, r.account, r.received,
                            COALESCE(s.mailbox, ''), COALESCE(s.flags, '')
                     FROM wrongs w JOIN arrived r USING (folder, uidvalidity, uid)
                     LEFT JOIN wrong_sent s USING (folder, uidvalidity, uid)
                     WHERE w.account = ?1 AND r.state = 'done' AND r.blob != w.blob
                       AND w.blob NOT IN (SELECT blob FROM arrived WHERE state = 'done' AND account = ?1)",
                )
                .map_err(sql)?;
            st.query_map([name], |r| {
                Ok(Wrong {
                    folder: r.get(0)?,
                    uid: r.get(1)?,
                    blob: r.get(2)?,
                    sha: r.get(3)?,
                    right: r.get(4)?,
                    right_sha: r.get(5)?,
                    right_account: r.get(6)?,
                    received: r.get(7)?,
                    mailbox: r.get(8)?,
                    flags: r.get(9)?,
                })
            })
            .map_err(sql)?
            .collect::<std::result::Result<_, _>>()
            .map_err(sql)?
        };
        if wrong.is_empty() {
            continue;
        }
        // taken before anything is looked at: whatever changes from here on stops the removal
        let state = t.client.get(a, "Email", &[], &[]).map_err(target)?.state;
        let folders = mail::folders(&t.client, a).map_err(target)?;
        let discard = crate::disposable::disposable(&folders.list);
        let there = held(&t.client, a, &every_email(&t.client, a)?)?;
        let blobs: Vec<String> = wrong
            .iter()
            .flat_map(|w| [w.blob.clone(), w.right.clone()])
            .filter(|b| there.iter().any(|h| h.blob == *b))
            .collect();
        let found = digests(&t.client, a, &blobs)?;
        let mut destroy = Vec::new();
        for w in &wrong {
            let ours: Vec<&Held> = there
                .iter()
                .filter(|h| h.blob == w.blob && found.get(&w.blob) == Some(&w.sha))
                .collect();
            if ours.is_empty() {
                continue;
            }
            let proven = w.right_account == *name
                && w.right_sha == w.sha
                && found.get(&w.right) == Some(&w.sha)
                && there.iter().any(|h| {
                    h.blob == w.right
                        && h.received == utc(w.received)
                        && !h.mailboxes.is_empty()
                        && !h.mailboxes.iter().any(|m| discard.contains(m))
                });
            for h in ours {
                let why = if !proven {
                    "the right copy is not proven to be at the target"
                } else if h.mailboxes.len() != 1
                    || !h.mailboxes.contains(&w.mailbox)
                    || !has_exactly(t, a, &h.email, &w.flags)?
                {
                    "it is not where or as it was sent: somebody filed or marked it"
                } else {
                    destroy.push(h.email.clone());
                    continue;
                };
                kept.push(format!(
                    "the wrongly dated copy of {} uid {} in the account {name} stays: {why}",
                    crate::utf7::decode(&w.folder),
                    w.uid
                ));
            }
        }
        if destroy.is_empty() {
            continue;
        }
        t.client
            .set(
                a,
                "Email",
                Set {
                    destroy,
                    if_in_state: Some(state),
                    ..Set::default()
                },
            )
            .map_err(target)?;
    }
    Ok(kept)
}

/// What a server writes on an email by itself, about its content.
const SERVERS_OWN: [&str; 2] = ["$hasattachment", "$hasnoattachment"];

/// Whether an email has these keywords and no others.
fn has_exactly(t: &Target, a: &AccountId, email: &str, flags: &str) -> Result<bool> {
    let got = t
        .client
        .get(a, "Email", &[email.to_owned()], &["id", "keywords"])
        .map_err(target)?;
    let sent: BTreeSet<&str> = flags.split_whitespace().collect();
    Ok(got.list.first().is_some_and(|e| {
        e["keywords"].as_object().is_some_and(|k| {
            k.iter()
                .filter(|(k, v)| !SERVERS_OWN.contains(&k.as_str()) && **v == Value::Bool(true))
                .map(|(k, _)| k.as_str())
                .collect::<BTreeSet<_>>()
                == sent
        })
    }))
}

/// Account, SHA-256, blob id and arrival date of a proven arrival.
type Done = (String, String, String, i64);

/// The rows of one state, with what was proven about each.
fn rows_in(store: &Store, state: &str) -> Result<HashMap<Key, Done>> {
    let mut st = store
        .db()
        .prepare(
            "SELECT folder, uidvalidity, uid, account, sha256, blob, received FROM arrived WHERE state = ?1",
        )
        .map_err(sql)?;
    st.query_map([state], |r| {
        Ok((
            (
                r.get(0)?,
                r.get::<_, i64>(1)? as u64,
                r.get::<_, i64>(2)? as u64,
            ),
            (r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?),
        ))
    })
    .map_err(sql)?
    .collect::<std::result::Result<_, _>>()
    .map_err(sql)
}

/// A proven message whose content left its account: moved or copied within the job's accounts it is followed.
/// Gone altogether while the source still lists it, it is marked `lost`: brought once, deleted since, and not
/// brought again. One the source no longer lists stays as it was (`verify` has to keep saying that it is
/// nowhere) and is returned, in case the source turns out to have it under another number. A `lost` one whose
/// own email is listed again (the server left it out of a listing) is proven again.
pub(super) fn missing(
    store: &mut Store,
    t: &Target,
    listed: &HashSet<Key>,
) -> Result<HashSet<Key>> {
    look_again(store, t)?;
    let done = rows_in(store, "done")?;
    let lost = rows_in(store, "lost")?;
    let mut vanished = HashSet::new();
    if done.is_empty() && lost.is_empty() {
        return Ok(vanished);
    }
    let mut accounts: Vec<(&str, Vec<Held>)> = Vec::new();
    for (name, a) in t.names.iter().zip(&t.accounts) {
        accounts.push((name, held(&t.client, a, &every_email(&t.client, a)?)?));
    }
    let there: HashMap<&str, &str> = accounts
        .iter()
        .flat_map(|(_, l)| l.iter().map(|h| (h.blob.as_str(), h.received.as_str())))
        .collect();
    // Every email that stands for a message.
    let mut used: HashSet<String> = done.values().map(|d| d.2.clone()).collect();
    for (at, (_, _, blob, received)) in &lost {
        if there.get(blob.as_str()) == Some(&utc(*received).as_str()) && used.insert(blob.clone()) {
            store
                .db()
                .execute(
                    "UPDATE arrived SET state = 'done' WHERE folder = ?1 AND uidvalidity = ?2 AND uid = ?3",
                    params![at.0, at.1 as i64, at.2 as i64],
                )
                .map_err(sql)?;
        }
    }
    let gone: Vec<_> = done
        .iter()
        .filter(|(_, (_, _, blob, _))| !there.contains_key(blob.as_str()))
        .collect();
    if gone.is_empty() {
        return Ok(vanished);
    }
    // Where else the content may be: every email that stands for no message yet. Only one with the date of a
    // missing message can be it, and the server is asked for no other digest: a message that is gone from
    // both sides stays on record, and every later run comes by here.
    let dates: HashSet<String> = gone.iter().map(|(_, d)| utc(d.3)).collect();
    let mut free: Vec<(&str, String, String, &str)> = Vec::new();
    for ((name, list), a) in accounts.iter().zip(&t.accounts) {
        let blobs: Vec<String> = list
            .iter()
            .filter(|h| !used.contains(&h.blob) && dates.contains(&h.received))
            .map(|h| h.blob.clone())
            .collect();
        let found = digests(&t.client, a, &blobs)?;
        for h in list {
            if let Some(sha) = found.get(&h.blob) {
                free.push((name, h.blob.clone(), sha.clone(), &h.received));
            }
        }
    }
    let tx = store.db_mut().transaction().map_err(sql)?;
    for (at, (was_in, sha, _, received)) in gone {
        let date = utc(*received);
        match free
            .iter()
            .find(|(_, blob, s, d)| s == sha && *d == date && !used.contains(blob))
        {
            Some((account, blob, _, _)) => {
                used.insert(blob.clone());
                tx.execute(
                    "UPDATE arrived SET account = ?4, blob = ?5 WHERE folder = ?1 AND uidvalidity = ?2 AND uid = ?3",
                    params![at.0, at.1 as i64, at.2 as i64, account, blob],
                )
                .map_err(sql)?;
            }
            // An account the job names no more cannot be looked into: nothing is said about what was there.
            None if !t.names.contains(was_in) => {}
            None if listed.contains(at) => {
                // Not forgotten: should the source no longer have it either, `verify` has to know what it was.
                tx.execute(
                    "UPDATE arrived SET state = 'lost' WHERE folder = ?1 AND uidvalidity = ?2 AND uid = ?3",
                    params![at.0, at.1 as i64, at.2 as i64],
                )
                .map_err(sql)?;
            }
            None => {
                vanished.insert(at.clone());
            }
        }
    }
    tx.commit().map_err(sql)?;
    Ok(vanished)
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

/// What decides whether a message that has no proof of its own was brought before.
pub(super) struct Earlier {
    /// The places the work lists now.
    pub(super) listed: HashSet<Key>,
    /// Places whose copy is nowhere at the target and that the work does not list (see `missing`).
    pub(super) vanished: HashSet<Key>,
    /// Places `empty` took a message from (not Gmail's).
    pub(super) emptied: HashSet<Key>,
}

/// What became of the arrival a message takes over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Prior {
    Arrived,
    Deleted,
    Bad,
    Early,
}

/// Writes what is on record for one place of the source under another.
fn rekey(store: &Store, old: &Key, new: &Key) -> Result<()> {
    let place = params![
        old.0,
        old.1 as i64,
        old.2 as i64,
        new.0,
        new.1 as i64,
        new.2 as i64
    ];
    // `OR REPLACE`: the new place may carry the note of an earlier try (refused, not delivered).
    for table in ["arrived", "wrongs", "wrong_sent"] {
        store
            .db()
            .execute(
                &format!(
                    "UPDATE OR REPLACE {table} SET folder = ?4, uidvalidity = ?5, uid = ?6
                     WHERE folder = ?1 AND uidvalidity = ?2 AND uid = ?3"
                ),
                place,
            )
            .map_err(sql)?;
    }
    Ok(())
}

/// Whether the source had this place when it was last surveyed.
fn at_source(store: &Store, at: &Key) -> Result<bool> {
    store
        .db()
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM messages m JOIN folders f ON f.id = m.folder
             WHERE f.name = ?1 AND f.uidvalidity = ?2 AND m.uid = ?3
                   AND m.id NOT IN (SELECT message FROM absent))",
        )
        .and_then(|mut st| st.query_row(params![at.0, at.1 as i64, at.2 as i64], |r| r.get(0)))
        .map_err(sql)
}

/// Whether some survey saw messages at both places: then the second is not the first one moved, however alike
/// they are. `new` is there now, so the two were there at once if it was seen before `old` was seen last.
fn beside(store: &Store, old: &Key, new: &Key) -> Result<bool> {
    store
        .db()
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM sighted o, sighted n
             WHERE o.folder = ?1 AND o.uidvalidity = ?2 AND o.uid = ?3
                   AND n.folder = ?4 AND n.uidvalidity = ?5 AND n.uid = ?6 AND n.first <= o.last)",
        )
        .and_then(|mut st| {
            st.query_row(
                params![
                    old.0,
                    old.1 as i64,
                    old.2 as i64,
                    new.0,
                    new.1 as i64,
                    new.2 as i64
                ],
                |r| r.get(0),
            )
        })
        .map_err(sql)
}

/// A message an earlier run brought and that the source now has under another place (the folder renumbered or
/// renamed, the message filed elsewhere there) is not brought again: the arrival on record is taken over by it,
/// with whatever became of the copy since. It needs the same content and arrival date, and
/// - at Gmail the same `X-GM-MSGID`;
/// - elsewhere a recorded place the source no longer has, and that no survey saw beside the new one. Two that
///   were there at once are two messages and need a copy each.
///
/// One record serves one new place. What `empty` took from a source without Gmail's ids is not handed on: the
/// owner has put it back, and the journal of `empty` asks for a copy for each time it left.
/// It stays in the folder it was put in; `place` moves it if the table names another.
pub(super) fn taken_over(
    store: &Store,
    earlier: &Earlier,
    account: &str,
    m: &Message,
) -> Result<Option<Prior>> {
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
            "SELECT folder, uidvalidity, uid, state FROM arrived
             WHERE state IN ('done', 'lost', 'bad', 'early', 'open') AND sha256 = ?1 AND gm = ?3 AND received = ?5
             ORDER BY state = 'open', state != 'done', account != ?2, target != ?4, uid",
        )
        .map_err(sql)?;
    let rows: Vec<(Key, String)> = st
        .query_map(
            params![m.sha, account, gm, m.target, m.item.received.unwrap_or(0)],
            |r| {
                Ok((
                    (
                        r.get(0)?,
                        r.get::<_, i64>(1)? as u64,
                        r.get::<_, i64>(2)? as u64,
                    ),
                    r.get(3)?,
                ))
            },
        )
        .map_err(sql)?
        .collect::<std::result::Result<_, _>>()
        .map_err(sql)?;
    let mut found = None;
    for (at, state) in rows {
        let free = !earlier.listed.contains(&at)
            && (!gm.is_empty()
                || !earlier.emptied.contains(&at)
                    && !at_source(store, &at)?
                    && !beside(store, &at, &key(&m.item))?);
        if free {
            found = Some((at, state));
            break;
        }
    }
    let Some((old, state)) = found else {
        return Ok(None);
    };
    // One that was never proven is brought again, and its row stands for this place until that has succeeded.
    let was = match state.as_str() {
        "open" => {
            rekey(store, &old, &key(&m.item))?;
            return Ok(None);
        }
        "bad" => Prior::Bad,
        "early" => Prior::Early,
        "done" if !earlier.vanished.contains(&old) => Prior::Arrived,
        _ => Prior::Deleted,
    };
    let state = if was == Prior::Deleted {
        "lost"
    } else {
        &state
    };
    rekey(store, &old, &key(&m.item))?;
    store
        .db()
        .execute(
            "UPDATE arrived SET state = ?4 WHERE folder = ?1 AND uidvalidity = ?2 AND uid = ?3",
            params![
                m.item.folder,
                m.item.uidvalidity as i64,
                m.item.uid as i64,
                state
            ],
        )
        .map_err(sql)?;
    Ok(Some(was))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::direct::prepare;
    use crate::sorting::Item;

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
    fn without_googles_id_only_a_place_the_source_left_hands_a_proof_on() {
        let store = Store::open(None, "test").unwrap();
        prepare(store.db()).unwrap();
        store
            .db()
            .execute_batch(
                "INSERT INTO folders(name, uidvalidity) VALUES('INBOX', 1);
                 INSERT INTO messages(folder, uid, size, seen) VALUES(1, 1, 1, 0);
                 INSERT INTO arrived(folder, uidvalidity, uid, state, sha256, account, target)
                 VALUES('INBOX', 1, 1, 'done', 'same', 'a', 'path:a');",
            )
            .unwrap();
        let mut earlier = Earlier {
            listed: HashSet::new(),
            vanished: HashSet::new(),
            emptied: HashSet::new(),
        };
        let take = |earlier: &Earlier, m: Message| taken_over(&store, earlier, "a", &m).unwrap();
        // the source still has the old one: an identical one is a second message
        assert_eq!(take(&earlier, message(1, 2)), None);
        store.db().execute("DELETE FROM messages", []).unwrap();
        // what `empty` took and the owner put back is brought
        earlier.emptied.insert(("INBOX".into(), 1, 1));
        assert_eq!(take(&earlier, message(1, 2)), None);
        earlier.emptied.clear();
        assert_eq!(take(&earlier, message(2, 7)), Some(Prior::Arrived));
        // one old proof for one new number
        earlier.listed.insert(("INBOX".into(), 2, 7));
        assert_eq!(take(&earlier, message(2, 8)), None);
        // one whose copy is nowhere is handed on as deleted
        earlier.listed.clear();
        earlier.vanished.insert(("INBOX".into(), 2, 7));
        assert_eq!(take(&earlier, message(3, 1)), Some(Prior::Deleted));
        assert_eq!(take(&earlier, message(4, 1)), Some(Prior::Deleted));
        // one that arrived otherwise than sent was brought too, and stays what it is
        for (state, was, uidvalidity) in [("bad", Prior::Bad, 5), ("early", Prior::Early, 6)] {
            store
                .db()
                .execute("UPDATE arrived SET state = ?1", [state])
                .unwrap();
            assert_eq!(take(&earlier, message(uidvalidity, 1)), Some(was));
        }
    }
}
