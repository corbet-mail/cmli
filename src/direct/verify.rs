// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! `verify` of a sorted import: every target account is listed anew, and each email there proves one source
//! message at most.

use super::plan::largest_taken;
use super::target::{Held, Target, digests, every_email, held, mailbox_of, target, target_key};
use super::{Key, carried, key, prepare, sql, utc};
use crate::disposable::disposable;
use crate::error::{Error, Result};
use crate::inventory::Store;
use crate::job::Job;
use crate::journal::{self, Record};
use crate::receipt::Arrived;
use crate::sorting::{Item, Work};
use cmll::{AccountId, mail};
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
    /// Where the table wants them, in the trash or spam folder: not in the receipt, since that copy goes by
    /// itself.
    pub binned: u64,
    pub missing: u64,
    pub bad: u64,
    /// Of the missing: the source lists them but did not deliver them.
    pub undelivered: u64,
    /// At the target as they were delivered, which is less than the size the source lists: not in the receipt.
    pub short: u64,
    /// The source's keywords changed since they were last brought over.
    pub flags_differ: u64,
    /// Too large for the target.
    pub too_large: u64,
    /// The largest message the target takes.
    pub target_limit: u64,
    /// Brought by an earlier run, gone from the source since, and no longer at the target.
    pub lost: u64,
    /// Further copies of messages brought, beyond the one each stands for: nothing is missing through them.
    pub surplus: u64,
    /// Why each message the source lists is not in `proven`, and how many: each is counted once.
    pub stays: std::collections::BTreeMap<String, u64>,
    /// Messages the source lists: the proven ones and every one of `stays`.
    pub listed: u64,
    /// The messages proven: source folder, `UIDVALIDITY`, uid and the size the source lists.
    pub proven: Vec<(String, u64, u64, u64)>,
    /// The copy that proves each of them, by source folder, `UIDVALIDITY` and uid.
    pub copies: HashMap<(String, u64, u64), Arrived>,
}

impl Proof {
    /// Whether a receipt may be given: what was brought and has left the source is still there. Every
    /// message the source lists and that is not proven is an exception in `stays`, never in the receipt.
    pub fn ok(&self) -> bool {
        self.lost == 0
    }

    fn stay(&mut self, why: &str, n: u64) {
        if n > 0 {
            *self.stays.entry(why.to_owned()).or_default() += n;
        }
    }
}

struct Row {
    state: String,
    account: String,
    sha: String,
    blob: String,
    flags: String,
    /// What was brought, in bytes.
    size: u64,
    why: String,
    /// The source's arrival date, which the copy must have.
    received: i64,
}

fn rows(store: &Store) -> Result<HashMap<Key, Row>> {
    let mut st = store
        .db()
        .prepare(
            "SELECT folder, uidvalidity, uid, state, account, sha256, blob, flags, size, why, received FROM arrived WHERE state != 'open'",
        )
        .map_err(sql)?;
    st.query_map([], |r| {
        Ok((
            (
                r.get(0)?,
                r.get::<_, i64>(1)? as u64,
                r.get::<_, i64>(2)? as u64,
            ),
            Row {
                state: r.get(3)?,
                account: r.get(4)?,
                sha: r.get(5)?,
                blob: r.get(6)?,
                flags: r.get(7)?,
                size: r.get::<_, i64>(8)?.max(0) as u64,
                why: r.get(9)?,
                received: r.get(10)?,
            },
        ))
    })
    .map_err(sql)?
    .collect::<std::result::Result<_, _>>()
    .map_err(sql)
}

/// What an account holds, asked now.
struct Listed {
    there: Vec<Held>,
    /// Where in the listing a blob id is.
    at: HashMap<String, usize>,
    sha: HashMap<String, String>,
    /// Blob ids that already stand for a source message.
    used: HashSet<String>,
}

impl Listed {
    fn of(t: &Target, a: &AccountId) -> Result<Listed> {
        let there = held(&t.client, a, &every_email(&t.client, a)?)?;
        let blobs: Vec<String> = there.iter().map(|h| h.blob.clone()).collect();
        let sha = digests(&t.client, a, &blobs)?;
        let at = blobs.into_iter().zip(0..).collect();
        Ok(Listed {
            there,
            at,
            sha,
            used: HashSet::new(),
        })
    }

    /// Whether this email is a copy of what was brought, with its date, that stands for no message yet.
    /// Keywords are not asked: they were confirmed at arrival, and what somebody changed since is theirs.
    fn free(&self, h: &Held, row: &Row) -> bool {
        self.sha.get(&h.blob).is_some_and(|s| *s == row.sha)
            && h.received == utc(row.received)
            && !self.used.contains(&h.blob)
    }

    /// Claims the email of this blob id, if its content is still the one brought.
    fn claim_blob(&mut self, row: &Row) -> Option<usize> {
        let i = *self.at.get(&row.blob)?;
        if !self.free(&self.there[i], row) {
            return None;
        }
        self.used.insert(row.blob.clone());
        Some(i)
    }
}

/// Every message the journal names must still be at the target, in a folder that lasts, and as many copies of a
/// content as the journal names messages with it.
/// Returns how many are not.
fn still_held(t: &Target, emptied: &[Record], listed: &mut Vec<(String, Listed)>) -> Result<u64> {
    let mut wanted: HashMap<&str, u64> = HashMap::new();
    for r in emptied {
        *wanted.entry(&r.sha256).or_default() += 1;
    }
    for r in emptied {
        if !listed.iter().any(|(name, _)| *name == r.account) {
            let a = t.client.account(&r.account).map_err(target)?;
            listed.push((r.account.clone(), Listed::of(t, &a)?));
        }
    }
    // In any account of the job: `place` may have moved one.
    let mut there: HashMap<&str, u64> = HashMap::new();
    for (name, account) in listed.iter() {
        let a = t.client.account(name).map_err(target)?;
        let folders = mail::folders(&t.client, &a).map_err(target)?;
        let discard = disposable(&folders.list);
        for h in &account.there {
            let lasts = !h.mailboxes.is_empty() && h.mailboxes.iter().all(|m| !discard.contains(m));
            if let Some(sha) = account.sha.get(&h.blob).filter(|_| lasts) {
                *there.entry(sha).or_default() += 1;
            }
        }
    }
    Ok(wanted
        .iter()
        .map(|(sha, n)| n.saturating_sub(there.get(sha).copied().unwrap_or(0)))
        .sum())
}

/// Asks every target account anew.
pub fn verify(job: &Job, store: &Store, work: &Work) -> Result<Proof> {
    prepare(store.db())?;
    // What `empty` took from the source is on record beside the receipt, whatever the inventory still knows.
    // a job with no place for a receipt has none for a journal either, so `empty` never ran for it
    let emptied = match job.receipt_path() {
        Ok(_) => journal::records(job)?,
        Err(_) => Vec::new(),
    };
    if emptied.is_empty() && journal::marked(store.db())? {
        return Err(Error::Refused(
            "the inventory says that empty has moved mail, but its journal is missing or empty: what has left \
             the source cannot be accounted for, so there is no receipt; put the journal back"
                .into(),
        ));
    }
    let names: Vec<String> = work.accounts.iter().map(|a| a.name.clone()).collect();
    let t = Target::connect(job, &names)?;
    let rows = rows(store)?;
    let largest = largest_taken(job, &t.client);
    let mut proof = Proof {
        target_limit: largest,
        ..Proof::default()
    };
    let now: HashSet<Key> = work.messages.iter().map(key).collect();
    // Every message brought that the source no longer lists: `empty` or the owner took it from there. One that a
    // run found deleted at the target while the source still had it (`lost`) is not among them: that was the
    // owner's own deletion, `empty` never takes such a message, and asking for it would refuse every receipt
    // from the day the owner deletes it at the source too.
    let mut old: HashMap<&str, Vec<&Row>> = HashMap::new();
    for (at, row) in &rows {
        // one the source still lists and the target lost stays at the source: nothing is gone with it
        if row.state == "done" && !now.contains(at) {
            old.entry(&row.account).or_default().push(row);
        }
    }
    let mut listed: Vec<(String, Listed)> = Vec::new();
    let mut unfound: Vec<&Row> = Vec::new();
    for (i, a) in t.accounts.iter().enumerate() {
        let mut items: Vec<(&Item, &Row)> = Vec::new();
        for item in work.messages.iter().filter(|m| m.account == i) {
            match rows.get(&key(item)) {
                None if item.received.is_none() => {
                    proof.expected += 1;
                    proof.stay("no arrival date at the source", 1);
                }
                // The survey has just seen it, so it is not gone.
                Some(row) if row.state == "gone" => {
                    proof.expected += 1;
                    proof.missing += 1;
                    proof.undelivered += 1;
                }
                Some(row) if row.state == "lost" => {
                    proof.expected += 1;
                    proof.missing += 1;
                }
                Some(row) if row.state == "done" => {
                    proof.expected += 1;
                    items.push((item, row));
                }
                row if item.size > largest && row.is_none_or(|r| r.state == "refused") => {
                    proof.too_large += 1
                }
                Some(row) if row.state == "early" => {
                    proof.expected += 1;
                    proof.stay(
                        "arrived before 1970 at the source, a date the target does not keep",
                        1,
                    );
                }
                Some(row) if row.state == "refused" => {
                    proof.expected += 1;
                    proof.stay(&format!("refused by the target: {}", row.why), 1);
                }
                row => {
                    proof.expected += 1;
                    proof.bad += u64::from(row.is_some());
                    proof.missing += u64::from(row.is_none());
                }
            }
        }
        let earlier = old.remove(t.names[i].as_str()).unwrap_or_default();
        if items.is_empty() && earlier.is_empty() {
            continue;
        }
        let mut account = Listed::of(&t, a)?;
        prove((&t, &t.names[i]), a, work, &mut account, &items, &mut proof)?;
        for row in earlier {
            let found = account.claim_blob(row).is_some()
                || account
                    .there
                    .iter()
                    .find(|h| account.free(h, row))
                    .map(|h| h.blob.clone())
                    .is_some_and(|blob| account.used.insert(blob));
            if !found {
                unfound.push(row);
            }
        }
        listed.push((t.names[i].clone(), account));
    }
    // In accounts the work names no more.
    for (name, earlier) in old {
        match t.client.account(name) {
            Ok(a) => {
                let mut account = Listed::of(&t, &a)?;
                unfound.extend(
                    earlier
                        .into_iter()
                        .filter(|r| account.claim_blob(r).is_none()),
                );
                listed.push((name.to_owned(), account));
            }
            Err(_) => unfound.extend(earlier),
        }
    }
    // `place` may have moved one into another account, where it has another blob id.
    for row in unfound {
        let found = listed.iter_mut().find_map(|(_, account)| {
            let blob = account
                .there
                .iter()
                .find(|h| account.free(h, row))?
                .blob
                .clone();
            Some(account.used.insert(blob))
        });
        proof.lost += u64::from(found.is_none());
    }
    proof.lost = proof.lost.max(still_held(&t, &emptied, &mut listed)?);
    let brought: HashSet<&str> = rows
        .values()
        .filter(|r| r.state != "early")
        .map(|r| r.sha.as_str())
        .collect();
    for (_, account) in &listed {
        proof.surplus += account
            .there
            .iter()
            .filter(|h| !account.used.contains(&h.blob))
            .filter(|h| {
                account
                    .sha
                    .get(&h.blob)
                    .is_some_and(|s| brought.contains(s.as_str()))
            })
            .count() as u64;
    }
    for (why, n) in [
        ("not at the target", proof.missing - proof.undelivered),
        (
            "not delivered by the source, though it lists them",
            proof.undelivered,
        ),
        ("larger than the target takes", proof.too_large),
        ("arrived otherwise than they were sent", proof.bad),
        (
            "only in the trash or spam folder, which empties itself",
            proof.discarded + proof.binned,
        ),
        (
            "at the target, but the source delivered less than the size it lists",
            proof.short,
        ),
        (
            "keywords changed at the source since they were brought over (run again)",
            proof.flags_differ,
        ),
        ("left at the source by the table", work.left),
        ("waiting in review", work.review),
        (
            "in a folder the job leaves out, deleted, or no longer at the source",
            work.set_aside,
        ),
    ] {
        proof.stay(why, n);
    }
    proof.listed = work.messages.len() as u64 + work.left + work.review + work.set_aside;
    Ok(proof)
}

/// Matches the messages of one account with its emails, one for one.
fn prove(
    (t, name): (&Target, &str),
    a: &AccountId,
    work: &Work,
    account: &mut Listed,
    items: &[(&Item, &Row)],
    proof: &mut Proof,
) -> Result<()> {
    let folders = mail::folders(&t.client, a).map_err(target)?;
    let discard = crate::disposable::disposable(&folders.list);
    let mut found: Vec<(&Item, &Row, Option<usize>)> = Vec::new();
    let mut later: Vec<(&Item, &Row)> = Vec::new();
    // First each by the blob id it got; the digest confirms.
    for &(item, row) in items {
        match account.claim_blob(row) {
            Some(i) => found.push((item, row, Some(i))),
            None => later.push((item, row)),
        }
    }
    // Then by content, for what was copied and deleted since.
    for (item, row) in later {
        let wanted = mailbox_of(&folders, &target_key(work, item)?);
        let free = |i: &usize| account.free(&account.there[*i], row);
        let held = &account.there;
        let one = (0..held.len())
            .find(|i| {
                free(i)
                    && wanted
                        .as_ref()
                        .is_some_and(|w| held[*i].mailboxes.contains(w))
            })
            .or_else(|| {
                (0..held.len()).filter(free).max_by_key(|i| {
                    held[*i]
                        .mailboxes
                        .iter()
                        .any(|m| !discard.contains(m.as_str()))
                })
            });
        if let Some(i) = one {
            account.used.insert(account.there[i].blob.clone());
        }
        found.push((item, row, one));
    }
    for (item, row, one) in found {
        let Some(h) = one.map(|i| &account.there[i]) else {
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
        // the table asked for the trash or spam folder: it arrived, but that copy goes by itself
        if h.mailboxes.is_empty() || h.mailboxes.iter().any(|m| discard.contains(m.as_str())) {
            proof.binned += 1;
            continue;
        }
        if row.size < item.size {
            proof.short += 1;
            continue;
        }
        // more than was listed is not known to be this message either, a placeholder for a damaged one say
        if row.size > item.size {
            proof.stay("the source delivered another size than it lists", 1);
            continue;
        }
        if carried(&item.flags) != row.flags {
            proof.flags_differ += 1;
            continue;
        }
        proof.verified += 1;
        let copy = Arrived {
            account: name.to_owned(),
            blob: h.blob.clone(),
            sha256: account.sha.get(&h.blob).cloned().unwrap_or_default(),
        };
        proof
            .copies
            .insert((item.folder.clone(), item.uidvalidity, item.uid), copy);
        proof
            .proven
            .push((item.folder.clone(), item.uidvalidity, item.uid, item.size));
    }
    Ok(())
}
