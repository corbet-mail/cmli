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
use std::collections::{BTreeMap, HashMap, HashSet};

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
    /// Of the bad: the server rewrote their line ends.
    pub line_ends: u64,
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
    /// Messages whose arrival was never proven and that the source no longer lists.
    pub unproven: u64,
    /// Brought by an earlier run, gone from the source since, and no longer at the target.
    pub lost: u64,
    /// Further copies of messages brought, beyond the one each stands for: nothing is missing through them.
    pub surplus: u64,
    /// Why each message the source lists is not in `proven`, and how many: each is counted once.
    pub stays: BTreeMap<String, u64>,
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
        self.lost == 0 && self.unproven == 0
    }

    fn stay(&mut self, why: &str, n: u64) {
        if n > 0 {
            *self.stays.entry(why.to_owned()).or_default() += n;
        }
    }
}

struct Row {
    /// Where the source has or had it, and Google's id for it (empty elsewhere): which message this is.
    at: Key,
    gm: String,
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
            "SELECT folder, uidvalidity, uid, state, account, sha256, blob, flags, size, why, received, gm FROM arrived WHERE state != 'open'",
        )
        .map_err(sql)?;
    st.query_map([], |r| {
        let at: Key = (
            r.get(0)?,
            r.get::<_, i64>(1)? as u64,
            r.get::<_, i64>(2)? as u64,
        );
        Ok((
            at.clone(),
            Row {
                at,
                gm: r.get(11)?,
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
    /// Blob ids of the emails that lie outside trash and spam: only those account for a message that has left
    /// the source, since the others go by themselves.
    lasting: HashSet<String>,
    /// Blob ids that already stand for a source message, and for which: its Google id and its place.
    used: HashMap<String, (String, Key)>,
}

impl Listed {
    fn of(t: &Target, a: &AccountId) -> Result<Listed> {
        let there = held(&t.client, a, &every_email(&t.client, a)?)?;
        let blobs: Vec<String> = there.iter().map(|h| h.blob.clone()).collect();
        let sha = digests(&t.client, a, &blobs)?;
        let folders = mail::folders(&t.client, a).map_err(target)?;
        let discard = disposable(&folders.list);
        let lasting = there
            .iter()
            .filter(|h| !h.mailboxes.is_empty())
            .filter(|h| h.mailboxes.iter().all(|m| !discard.contains(m.as_str())))
            .map(|h| h.blob.clone())
            .collect();
        let at = blobs.into_iter().zip(0..).collect();
        Ok(Listed {
            there,
            at,
            sha,
            lasting,
            used: HashMap::new(),
        })
    }

    /// Whether this email is a copy of what was brought, with its date, that stands for no message yet.
    /// Keywords are not asked: they were confirmed at arrival, and what somebody changed since is theirs.
    fn free(&self, h: &Held, row: &Row) -> bool {
        self.sha.get(&h.blob).is_some_and(|s| *s == row.sha)
            && h.received == utc(row.received)
            && !self.used.contains_key(&h.blob)
    }

    /// Claims the email of this blob id, if its content is still the one brought.
    fn claim_blob(&mut self, row: &Row) -> Option<usize> {
        let i = *self.at.get(&row.blob)?;
        if !self.free(&self.there[i], row) {
            return None;
        }
        self.give(row.blob.clone(), row);
        Some(i)
    }

    fn give(&mut self, blob: String, row: &Row) {
        self.used.insert(blob, (row.gm.clone(), row.at.clone()));
    }
}

/// The listing of an account, asked for once.
fn listing<'a>(
    t: &Target,
    listed: &'a mut Vec<(String, Listed)>,
    name: &str,
    a: &AccountId,
) -> Result<&'a mut Listed> {
    let i = match listed.iter().position(|(n, _)| n == name) {
        Some(i) => i,
        None => {
            listed.push((name.to_owned(), Listed::of(t, a)?));
            listed.len() - 1
        }
    };
    Ok(&mut listed[i].1)
}

/// Every place the source lists now, also of mail that no run brings any more: left by the table, in review,
/// flagged `\Deleted` or in a folder the job leaves out. With it, whether it is flagged `\Deleted`.
fn listed_now(store: &Store) -> Result<HashMap<Key, bool>> {
    store
        .db()
        .prepare(
            "SELECT f.name, f.uidvalidity, m.uid, instr(' ' || lower(m.flags) || ' ', ' \\deleted ') > 0
             FROM messages m JOIN folders f ON f.id = m.folder
             WHERE m.id NOT IN (SELECT message FROM absent)",
        )
        .map_err(sql)?
        .query_map([], |r| {
            let place = (
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)? as u64,
                r.get::<_, i64>(2)? as u64,
            );
            Ok((place, r.get(3)?))
        })
        .map_err(sql)?
        .collect::<std::result::Result<_, _>>()
        .map_err(sql)
}

/// Every message the journal names must still be at the target, in a folder that lasts: in the copy given to it,
/// or in one of the same content that is given to no message, each of those for one of them.
/// Returns how many are not. A record is written before the move: one whose place the source still lists never
/// left, so nothing is asked of the target for it. Unless it is flagged `\Deleted` there: that may be the mark
/// `empty` sets before it removes (the owner's looks the same), and then the mail is on its way out.
fn still_held(
    t: &Target,
    emptied: &[Record],
    listed: &mut Vec<(String, Listed)>,
    here: &HashMap<Key, bool>,
) -> Result<u64> {
    for r in emptied {
        let a = t.client.account(&r.account).map_err(target)?;
        listing(t, listed, &r.account, &a)?;
    }
    // In any account of the job: `place` may have moved one.
    let mut free: HashMap<&str, u64> = HashMap::new();
    // What the copies that are given to a message stand for, each by its content: an id or a place says which
    // message it is, not that these are the bytes the source was emptied of.
    let mut with_id: HashSet<(u64, &str)> = HashSet::new();
    let mut at_place: HashSet<(&Key, &str)> = HashSet::new();
    for (_, account) in listed.iter() {
        for h in &account.there {
            let Some(sha) = account.sha.get(&h.blob) else {
                continue;
            };
            if !account.lasting.contains(&h.blob) {
                continue;
            }
            match account.used.get(&h.blob) {
                Some((gm, at)) => {
                    with_id.extend(gm.parse::<u64>().ok().map(|gm| (gm, sha.as_str())));
                    at_place.insert((at, sha));
                }
                None => *free.entry(sha).or_default() += 1,
            }
        }
    }
    let mut wanted: HashMap<&str, u64> = HashMap::new();
    for r in emptied {
        let place = (r.folder.clone(), r.uidvalidity, r.uid);
        // at Gmail it may be back under another place: the same message, and the same copy
        if !r
            .gm
            .is_some_and(|id| with_id.contains(&(id, r.sha256.as_str())))
            && !at_place.contains(&(&place, r.sha256.as_str()))
            && here.get(&place) != Some(&false)
        {
            *wanted.entry(&r.sha256).or_default() += 1;
        }
    }
    Ok(wanted
        .iter()
        .map(|(sha, n)| n.saturating_sub(free.get(sha).copied().unwrap_or(0)))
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
    let here = listed_now(store)?;
    // The target was asked to take these and they were never seen there as sent; the source has them no more.
    proof.unproven = super::keys(store, "state IN ('open', 'bad', 'early')")?
        .iter()
        .filter(|at| !here.contains_key(at))
        .count() as u64;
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
    // Brought ones whose record names another account than the table does now.
    let mut moved: BTreeMap<(&str, usize), Vec<(&Item, &Row)>> = BTreeMap::new();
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
                    if row.account == t.names[i] {
                        items.push((item, row));
                    } else {
                        moved
                            .entry((&row.account, i))
                            .or_default()
                            .push((item, row));
                    }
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
                    proof.line_ends +=
                        u64::from(row.is_some_and(|r| r.why == crate::lines::REASON));
                    proof.bad += u64::from(row.is_some());
                    proof.missing += u64::from(row.is_none());
                }
            }
        }
        if !items.is_empty() {
            let account = listing(&t, &mut listed, &t.names[i], a)?;
            let there = (&t, t.names[i].as_str(), a);
            proof.missing += prove(there, work, account, &items, false, &mut proof)?.len() as u64;
        }
    }
    // Each is looked for where it lies, then where the table sends it: `place` may have carried it there since.
    for ((name, i), mut items) in moved {
        if let Ok(a) = t.client.account(name) {
            let account = listing(&t, &mut listed, name, &a)?;
            items = prove((&t, name, &a), work, account, &items, true, &mut proof)?;
        }
        if !items.is_empty() {
            let a = &t.accounts[i];
            let account = listing(&t, &mut listed, &t.names[i], a)?;
            let there = (&t, t.names[i].as_str(), a);
            items = prove(there, work, account, &items, false, &mut proof)?;
        }
        proof.missing += items.len() as u64;
    }
    // What has left the source may lie in any account of the job: `place` carries mail to accounts that no
    // listed message needs.
    if !old.is_empty() || !emptied.is_empty() {
        for (name, a) in t.names.iter().zip(&t.accounts) {
            listing(&t, &mut listed, name, a)?;
        }
    }
    // Those the source lists no longer, after the ones it does: a copy there is one message's only.
    let mut unfound: Vec<&Row> = Vec::new();
    for (name, earlier) in old {
        let Ok(a) = t.client.account(name) else {
            unfound.extend(earlier);
            continue;
        };
        let named = t.names.iter().any(|n| n == name);
        let account = listing(&t, &mut listed, name, &a)?;
        for row in earlier {
            if account.lasting.contains(&row.blob) && account.claim_blob(row).is_some() {
                continue;
            }
            let other = account
                .there
                .iter()
                .find(|h| account.lasting.contains(&h.blob) && account.free(h, row));
            match other.map(|h| h.blob.clone()).filter(|_| named) {
                Some(blob) => account.give(blob, row),
                None => unfound.push(row),
            }
        }
    }
    // `place` may have moved one into another account, where it has another blob id.
    for row in unfound {
        let found = listed.iter_mut().find_map(|(_, account)| {
            let blob = account
                .there
                .iter()
                .find(|h| account.lasting.contains(&h.blob) && account.free(h, row))?
                .blob
                .clone();
            account.give(blob, row);
            Some(())
        });
        // what the source still lists stays there: nothing is gone with it
        proof.lost += u64::from(found.is_none() && !here.contains_key(&row.at));
    }
    proof.lost = proof
        .lost
        .max(still_held(&t, &emptied, &mut listed, &here)?);
    let brought: HashSet<&str> = rows
        .values()
        .filter(|r| r.state != "early")
        .map(|r| r.sha.as_str())
        .collect();
    for (_, account) in &listed {
        proof.surplus += account
            .there
            .iter()
            .filter(|h| !account.used.contains_key(&h.blob))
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
        (
            "arrived otherwise than they were sent",
            proof.bad - proof.line_ends,
        ),
        (crate::lines::REASON, proof.line_ends),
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

/// Matches messages with the emails of one account, one for one, and returns those that have none there.
/// `moved`: the table now sends them to another account, so where they lie is not where it wants them.
fn prove<'a>(
    (t, name, a): (&Target, &str, &AccountId),
    work: &Work,
    account: &mut Listed,
    items: &[(&'a Item, &'a Row)],
    moved: bool,
    proof: &mut Proof,
) -> Result<Vec<(&'a Item, &'a Row)>> {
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
            account.give(account.there[i].blob.clone(), row);
        }
        found.push((item, row, one));
    }
    let mut unfound = Vec::new();
    for (item, row, one) in found {
        let Some(h) = one.map(|i| &account.there[i]) else {
            unfound.push((item, row));
            continue;
        };
        let wanted = mailbox_of(&folders, &target_key(work, item)?);
        if moved || !wanted.is_some_and(|w| h.mailboxes.contains(&w)) {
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
    Ok(unfound)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The rows of a folder that is gone at the source stay in the inventory. What they name is not there: taken
    /// for listed, a mail `empty` moved out of it would not be asked for at the target.
    #[test]
    fn only_what_the_last_survey_saw_counts_as_listed() {
        let store = Store::open(None, "test").unwrap();
        prepare(store.db()).unwrap();
        store
            .db()
            .execute_batch(
                "INSERT INTO folders(name, uidvalidity) VALUES('INBOX', 7), ('Old', 3);
                 INSERT INTO messages(id, folder, uid, size, seen) VALUES(1, 1, 1, 1, 0), (2, 2, 5, 1, 0);
                 INSERT INTO messages(id, folder, uid, size, seen, flags) VALUES(3, 1, 2, 1, 1, '\\Seen \\Deleted');
                 INSERT INTO absent(message) VALUES(2);",
            )
            .unwrap();
        assert_eq!(
            listed_now(&store).unwrap(),
            HashMap::from([
                (("INBOX".to_owned(), 7, 1), false),
                (("INBOX".to_owned(), 7, 2), true),
            ])
        );
    }
}
