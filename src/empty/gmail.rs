// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! Emptying Gmail. A folder there is a label on one message, so removing from a folder is not deleting.
//!
//! * Nothing is ever removed for good: the only thing done is a `UID MOVE` from All Mail into the folder the
//!   server declares as Trash. Google deletes it there after 30 days, or the owner empties the Trash.
//! * A message is the one `verify` proved only when its uid in All Mail, its `X-GM-MSGID`, its size and, read
//!   right before it moves, its bytes agree.
//! * A message the owner took back out of the Trash is left alone from then on (the journal remembers).
//! * Google does not document what the move does, so nothing is assumed: after every batch both folders are
//!   read back, and the first thing that is not as expected stops the run. The first batch is one message.

use super::{Done, FolderPlan, Plan, Stayed, proven_bytes, record, target, uid_set};
use crate::error::{Error, Result};
use crate::imap::{Connection, Folder, Msg, Role, Selected};
use crate::job::Job;
use crate::journal::{Journal, Record, State};
use crate::receipt::{Arrived, Receipt};
use std::collections::{BTreeMap, BTreeSet, HashMap};

const BATCH: usize = 100;

/// Size and Gmail id by uid.
type ByUid = HashMap<u64, (u64, u64)>;

#[derive(Debug, Clone)]
struct Item {
    /// In All Mail.
    uid: u64,
    size: u64,
    gm: u64,
    /// The copy at the target.
    kept: Arrived,
}

#[derive(Debug)]
pub(super) struct Work {
    all: String,
    all_validity: u64,
    trash: String,
    trash_validity: u64,
    moves: Vec<Item>,
}

impl Work {
    /// The messages to be moved, in their order: folder, UIDVALIDITY, uid and proving copy.
    pub(super) fn each(&self, mut add: impl FnMut(&str, u64, u64, &Arrived)) {
        for i in &self.moves {
            add(&self.all, self.all_validity, i.uid, &i.kept);
        }
    }

    /// The copies at the target that prove the messages to be moved.
    pub(super) fn copies(&self) -> impl Iterator<Item = &Arrived> {
        self.moves.iter().map(|i| &i.kept)
    }
}

/// A folder's messages by uid: size and Gmail id.
fn contents(conn: &mut Connection, name: &str) -> Result<(Selected, ByUid)> {
    let sel = conn.examine(name)?;
    let mut out = HashMap::new();
    let mut unnamed = false;
    if sel.exists > 0 {
        conn.listing(sel.exists, &mut |m| match gm_id(&m) {
            Some(gm) => {
                out.insert(m.uid, (m.size, gm));
            }
            None => unnamed = true,
        })?;
    }
    if unnamed {
        return Err(Error::Refused(format!(
            "Gmail gave no message id for a message of {name}; nothing is touched"
        )));
    }
    Ok((sel, out))
}

fn gm_id(m: &Msg) -> Option<u64> {
    m.gm_msgid.as_deref().and_then(|v| v.parse().ok())
}

/// Whether anything but the capability says that this is Gmail, where the ordinary way of emptying (copy,
/// flag, expunge) could remove a message for good.
pub(super) fn looks_like_it(job: &Job, receipt: &Receipt, listed: &[Folder]) -> bool {
    let url = job.source.url.as_deref().unwrap_or_default();
    let host = url.split("://").last().unwrap_or_default();
    let host = host.split([':', '/']).next().unwrap_or_default();
    ["imap.gmail.com", "imap.googlemail.com"]
        .iter()
        .any(|g| host.eq_ignore_ascii_case(g))
        || receipt.folders.iter().any(|f| !f.gm_msgids.is_empty())
        || listed
            .iter()
            .any(|f| f.name.starts_with("[Gmail]") || f.name.starts_with("[Google Mail]"))
}

/// The folder the server itself declares for a role; a guess from a name is not enough to delete by.
fn declared<'a>(listed: &'a [Folder], role: Role, what: &str) -> Result<&'a Folder> {
    listed
        .iter()
        .find(|f| f.role == Some(role) && f.role_declared && f.selectable())
        .ok_or_else(|| {
            Error::Refused(format!(
                "Gmail lists no {what} folder for IMAP (Gmail's label settings can hide it); nothing was changed"
            ))
        })
}

pub(super) fn plan(
    conn: &mut Connection,
    job: &Job,
    receipt: &Receipt,
    listed: &[Folder],
    plan: &mut Plan,
) -> Result<()> {
    if !conn.has_move() {
        return Err(Error::Refused(
            "this Gmail server offers no MOVE command, the only way mail is moved there; nothing was changed".into(),
        ));
    }
    let all = declared(listed, Role::All, "All Mail")?.name.clone();
    let trash = declared(listed, Role::Trash, "Trash")?.name.clone();
    plan.trash = Some(trash.clone());

    let mut proven: Vec<Item> = Vec::new();
    let mut all_plan = FolderPlan::empty(&all, 0);
    let mut recorded = BTreeSet::new();
    for rf in &receipt.folders {
        if rf.name != all {
            let mut f = FolderPlan::empty(&rf.name, rf.uidvalidity);
            f.not_all_mail = rf.messages.len() as u64;
            plan.folders.push(f);
            continue;
        }
        recorded.insert(rf.uidvalidity);
        for (uid, size) in &rf.messages {
            let Some(gm) = rf.gm_msgids.get(uid) else {
                return Err(Error::Refused(
                    "the receipt holds no Gmail message ids (it is from an older version): run verify again".into(),
                ));
            };
            proven.push(Item {
                uid: *uid,
                size: *size,
                gm: *gm,
                kept: rf.arrived[uid].clone(),
            });
        }
    }
    proven.sort_by_key(|i| i.uid);

    let (all_sel, in_all) = contents(conn, &all)?;
    if recorded.iter().any(|v| *v != all_sel.uidvalidity) {
        return Err(Error::Refused(format!(
            "the folder {all} was renumbered since verify: its UIDs name other messages now, run verify again"
        )));
    }
    all_plan.uidvalidity = all_sel.uidvalidity;
    let (trash_sel, in_trash) = contents(conn, &trash)?;
    let trash_ids: BTreeSet<u64> = in_trash.values().map(|(_, gm)| *gm).collect();
    let all_ids: BTreeSet<u64> = in_all.values().map(|(_, gm)| *gm).collect();

    // A move that was announced and is found done counts as moved from now on. So does an announced
    // message that is in All Mail under a later uid: it has been away, and the owner took it back.
    let journal = Journal::of(job)?;
    let mut known = journal.known()?;
    let back = |r: &Record| {
        in_all.iter().any(|(uid, (_, gm))| {
            Some(*gm) == r.gm && r.uidvalidity == all_sel.uidvalidity && *uid > r.uid
        })
    };
    let seen: Vec<Record> = known
        .moving
        .values()
        .filter(|r| {
            r.gm.is_some_and(|gm| trash_ids.contains(&gm) && !all_ids.contains(&gm)) || back(r)
        })
        .cloned()
        .collect();
    if !seen.is_empty() {
        journal.record(State::Moved, &seen)?;
        known
            .moved
            .extend(seen.into_iter().filter_map(|r| Some((r.gm?, r))));
    }

    let mut moves = Vec::new();
    for p in proven {
        // Whatever its uid is now: once moved and back again, it is the owner's decision.
        if known.moved.contains_key(&p.gm) && all_ids.contains(&p.gm) {
            all_plan.taken_back += 1;
            continue;
        }
        match in_all.get(&p.uid) {
            Some((_, gm)) if *gm != p.gm => all_plan.other_id += 1,
            Some((size, _)) if *size != p.size => all_plan.changed += 1,
            Some(_) if job.limits.max_message_size.is_some_and(|max| p.size > max) => {
                all_plan.too_large += 1
            }
            Some(_) if trash_ids.contains(&p.gm) => all_plan.other_id += 1,
            Some(_) => {
                all_plan.uids.push(p.uid);
                moves.push(p);
            }
            None => all_plan.gone += 1,
        }
    }
    // The limit counts what can still be moved, so that equal portions go on.
    let room = plan.limit.unwrap_or(usize::MAX);
    moves.truncate(room);
    all_plan.uids.truncate(room);
    plan.total = moves.len() as u64;
    plan.folders.insert(0, all_plan);
    plan.gmail = Some(Work {
        all,
        all_validity: all_sel.uidvalidity,
        trash,
        trash_validity: trash_sel.uidvalidity,
        moves,
    });
    Ok(())
}

fn surprise(what: impl std::fmt::Display) -> Error {
    Error::Source(format!(
        "Gmail did not behave as expected: {what}. The run stopped here and touches nothing more; \
         look at All Mail and Trash before running it again"
    ))
}

/// Opens a folder and makes sure it is still the one the plan was made for.
fn look(conn: &mut Connection, name: &str, validity: u64, write: bool) -> Result<Selected> {
    let sel = if write {
        conn.select(name)?
    } else {
        conn.examine(name)?
    };
    if sel.uidvalidity != validity {
        return Err(surprise(format!("the folder {name} was renumbered")));
    }
    if sel.uidnext == 0 {
        return Err(surprise(format!(
            "the folder {name} names no next UID, so new arrivals cannot be told apart"
        )));
    }
    Ok(sel)
}

/// The messages of the open folder that arrived since `before` was read.
fn arrivals(conn: &mut Connection, before: Selected, now: Selected) -> Result<Vec<Msg>> {
    if now.exists == 0 {
        return Ok(Vec::new());
    }
    let mut found = conn.uid_identities(&format!("{}:*", before.uidnext))?;
    // `n:*` always names the last message, also when it is older than n.
    // What arrives after `now` was read is not part of it.
    found.retain(|m| m.uid >= before.uidnext && m.uid < now.uidnext);
    Ok(found)
}

/// Moves one batch out of All Mail and reads both folders back.
fn move_batch(conn: &mut Connection, work: &Work, batch: &[Item]) -> Result<()> {
    let trash_before = look(conn, &work.trash, work.trash_validity, false)?;
    let all_before = look(conn, &work.all, work.all_validity, true)?;
    let uids: Vec<u64> = batch.iter().map(|i| i.uid).collect();
    let set = uid_set(&uids);
    // What is about to move is looked at once more, in the folder it moves out of.
    let now: BTreeMap<u64, (u64, Option<u64>)> = conn
        .uid_identities(&set)?
        .iter()
        .map(|m| (m.uid, (m.size, gm_id(m))))
        .collect();
    if batch
        .iter()
        .any(|i| now.get(&i.uid) != Some(&(i.size, Some(i.gm))))
    {
        return Err(surprise("All Mail changed since the plan was made"));
    }
    conn.uid_move(&set, &work.trash)?;

    let all_after = look(conn, &work.all, work.all_validity, false)?;
    if all_after.exists > 0 && !conn.uid_identities(&set)?.is_empty() {
        return Err(surprise("messages moved to Trash are still in All Mail"));
    }
    let new = arrivals(conn, all_before, all_after)?;
    if all_after.exists + batch.len() as u64 != all_before.exists + new.len() as u64 {
        return Err(surprise(
            "All Mail lost more or fewer messages than were moved",
        ));
    }
    if new
        .iter()
        .any(|m| batch.iter().any(|i| gm_id(m) == Some(i.gm)))
    {
        return Err(surprise("a moved message came back into All Mail"));
    }

    let trash_after = look(conn, &work.trash, work.trash_validity, false)?;
    let arrived = arrivals(conn, trash_before, trash_after)?;
    let by_gm: BTreeMap<u64, u64> = arrived
        .iter()
        .filter_map(|m| Some((gm_id(m)?, m.size)))
        .collect();
    if batch.iter().any(|i| by_gm.get(&i.gm) != Some(&i.size)) {
        return Err(surprise(
            "a moved message did not arrive in the Trash folder",
        ));
    }
    if arrived.len() != batch.len()
        || trash_after.exists != trash_before.exists + batch.len() as u64
    {
        return Err(surprise(
            "the Trash folder holds other changes than the messages just moved",
        ));
    }
    Ok(())
}

pub(super) fn execute(
    conn: &mut Connection,
    job: &Job,
    work: &Work,
    check: &mut target::Check,
    stayed: &mut Stayed,
) -> Result<Done> {
    let journal = Journal::of(job)?;
    let server = job.target()?.url.clone();
    let mut done = Done::default();
    // Until one message left, they are taken one at a time, so that a surprise costs one; then in groups.
    let mut first = true;
    let mut rest = &work.moves[..];
    while !rest.is_empty() {
        let n = if first { 1 } else { rest.len().min(BATCH) };
        let (next, after) = rest.split_at(n);
        rest = after;
        look(conn, &work.all, work.all_validity, false)?;
        let wanted: Vec<(u64, u64, &str)> = next
            .iter()
            .map(|i| (i.uid, i.size, i.kept.sha256.as_str()))
            .collect();
        let go = proven_bytes(conn, &wanted)?;
        let (batch, stay): (Vec<Item>, Vec<Item>) =
            next.iter().cloned().partition(|i| go.contains(&i.uid));
        if !stay.is_empty() {
            stayed
                .entry(work.all.clone())
                .or_default()
                .extend(stay.iter().map(|i| i.uid));
        }
        if batch.is_empty() {
            continue;
        }
        let records: Vec<Record> = batch
            .iter()
            .map(|i| {
                let gm = Some(i.gm);
                record(
                    &i.kept,
                    gm,
                    &work.all,
                    work.all_validity,
                    i.uid,
                    i.size,
                    &server,
                )
            })
            .collect();
        check.holds(batch.iter().map(|i| &i.kept))?;
        journal.record(State::Moving, &records)?;
        let canary = std::mem::take(&mut first);
        let before = if canary { Some(check.lasting()?) } else { None };
        move_batch(conn, work, &batch)?;
        journal.record(State::Moved, &records)?;
        done.removed += batch.len() as u64;
        if let Some(before) = before {
            check.still(&before, batch.iter().map(|i| &i.kept))?;
        }
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::receipt::{self, Place};

    #[test]
    fn each_sign_of_gmail_counts_by_itself() {
        let looks = |url: &str, ids: bool, folder: &str| {
            let job = Job::parse(
                &format!(
                    "[source]\nkind = \"imap\"\nurl = \"{url}\"\nuser = \"u\"\npassword = \"file:p\"\n\n\
                     [target]\nurl = \"https://mail.example.net\"\nuser = \"a\"\npassword = \"file:p\"\n\
                     account = \"person\"\n\n[archive]\npath = \"/nowhere\"\n"
                ),
                "test",
            )
            .unwrap();
            let place = || Place {
                url: String::new(),
                who: String::new(),
                act_as: None,
            };
            let receipt = Receipt {
                version: receipt::VERSION,
                created: 0,
                source: place(),
                target: place(),
                folders: vec![receipt::Folder {
                    name: "INBOX".into(),
                    uidvalidity: 1,
                    messages: vec![(1, 1)],
                    gm_msgids: ids.then_some((1, 1)).into_iter().collect(),
                    arrived: BTreeMap::new(),
                }],
                target_limit: None,
                too_large: 0,
                listed: 0,
                stays: BTreeMap::new(),
                fingerprint: None,
            };
            let listed = [Folder {
                name: folder.into(),
                delimiter: None,
                attrs: Vec::new(),
                role: None,
                role_declared: false,
            }];
            looks_like_it(&job, &receipt, &listed)
        };
        let other = "imaps://mail.example.org";
        assert!(!looks(other, false, "INBOX"));
        assert!(looks(other, true, "INBOX"));
        assert!(looks(other, false, "[Gmail]/All Mail"));
        assert!(looks(other, false, "[Google Mail]/Trash"));
        assert!(looks("imaps://imap.gmail.com:993", false, "INBOX"));
        assert!(looks("imaps://IMAP.GoogleMail.com", false, "INBOX"));
    }
}
