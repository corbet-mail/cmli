// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! Emptying Gmail. A folder there is a label on one message, so removing from a folder is not deleting.
//!
//! * A message is the one `verify` proved only when its uid in All Mail, its `X-GM-MSGID` and its size agree.
//! * The only way out is a `UID MOVE` from All Mail into the folder the server declares as Trash.
//! * Deleting is that move and then `UID EXPUNGE` in the Trash folder, on exactly the messages moved by this
//!   tool (recorded in a journal first). What the owner had in Trash is never touched.
//! * Google does not document what these commands do, so nothing is assumed: after every batch both folders
//!   are read back, and the first thing that is not as expected stops the run. The first batch is one message.

use super::{Done, FolderPlan, Mode, Plan, uid_set};
use crate::error::{Error, Result};
use crate::imap::{Connection, Folder, Msg, Role, Selected};
use crate::job::Job;
use crate::journal::{Entry, Journal, State};
use crate::receipt::Receipt;
use std::collections::{BTreeMap, BTreeSet, HashMap};

const BATCH: usize = 100;

/// Size and Gmail id by uid.
type ByUid = HashMap<u64, (u64, u64)>;

#[derive(Debug, Clone, Copy)]
struct Item {
    /// In All Mail for a message to move, in the Trash folder for one already there.
    uid: u64,
    size: u64,
    gm: u64,
}

#[derive(Debug)]
pub(super) struct Work {
    all: String,
    all_validity: u64,
    trash: String,
    trash_validity: u64,
    moves: Vec<Item>,
    /// Moved by an earlier run and still in the Trash folder.
    pending: Vec<Item>,
}

impl Work {
    pub(super) fn waiting(&self) -> usize {
        self.pending.len()
    }
}

fn journal(job: &Job) -> Result<Journal> {
    let mut path = job.receipt_path()?.into_os_string();
    path.push(".journal");
    Ok(Journal::new(
        path.into(),
        job.source.url.as_deref().unwrap_or_default(),
        job.source.user.as_deref().unwrap_or_default(),
    ))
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
    let mut recorded = None;
    for rf in &receipt.folders {
        if rf.name != all {
            let mut f = FolderPlan::empty(&rf.name, rf.uidvalidity);
            f.not_all_mail = rf.messages.len() as u64;
            plan.folders.push(f);
            continue;
        }
        recorded = Some(rf.uidvalidity);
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
            });
        }
    }
    proven.sort_by_key(|i| i.uid);

    let (all_sel, in_all) = contents(conn, &all)?;
    if recorded.is_some_and(|v| v != all_sel.uidvalidity) {
        return Err(Error::Refused(format!(
            "the folder {all} was renumbered since verify: its UIDs name other messages now, run verify again"
        )));
    }
    all_plan.uidvalidity = all_sel.uidvalidity;
    let (trash_sel, in_trash) = contents(conn, &trash)?;
    let trash_by_gm: HashMap<u64, (u64, u64)> = in_trash
        .iter()
        .map(|(uid, (size, gm))| (*gm, (*uid, *size)))
        .collect();
    let all_gms: BTreeSet<u64> = in_all.values().map(|(_, gm)| *gm).collect();
    let ours = journal(job)?.pending()?;
    // A journaled message that is in the Trash folder, unchanged, and nowhere in All Mail.
    let waiting = |gm: u64, size: u64| -> Option<Item> {
        let (uid, now) = *trash_by_gm.get(&gm)?;
        // Where it was seen to arrive must still be where it is: restored and trashed again by the owner,
        // it has another uid and is not ours any more.
        let known = ours.get(&gm).is_some_and(|e| {
            e.size == size && e.at.is_none_or(|at| at == (trash_sel.uidvalidity, uid))
        });
        (plan.mode == Mode::Delete && known && now == size && !all_gms.contains(&gm))
            .then_some(Item { uid, size, gm })
    };

    // Moved under an older receipt, so no longer in this one. These come first.
    let in_receipt: BTreeSet<u64> = proven.iter().map(|i| i.gm).collect();
    let mut pending: Vec<Item> = ours
        .iter()
        .filter(|(gm, _)| !in_receipt.contains(gm))
        .filter_map(|(gm, e)| waiting(*gm, e.size))
        .collect();
    let limit = plan.limit.unwrap_or(usize::MAX);
    pending.truncate(limit);
    let mut moves = Vec::new();
    for p in proven.into_iter().take(limit - pending.len()) {
        match in_all.get(&p.uid) {
            Some((_, gm)) if *gm != p.gm => all_plan.other_id += 1,
            Some((size, _)) if *size != p.size => all_plan.changed += 1,
            Some(_) if job.limits.max_message_size.is_some_and(|max| p.size > max) => {
                all_plan.too_large += 1
            }
            Some(_) if trash_by_gm.contains_key(&p.gm) => all_plan.other_id += 1,
            Some(_) => {
                all_plan.uids.push(p.uid);
                moves.push(p);
            }
            None => match waiting(p.gm, p.size) {
                Some(item) => pending.push(item),
                None => all_plan.gone += 1,
            },
        }
    }
    plan.total = (moves.len() + pending.len()) as u64;
    plan.folders.insert(0, all_plan);
    plan.gmail = Some(Work {
        all,
        all_validity: all_sel.uidvalidity,
        trash,
        trash_validity: trash_sel.uidvalidity,
        moves,
        pending,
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

/// Moves one batch out of All Mail and reads both folders back. Returns the batch as it now is in Trash.
fn move_batch(conn: &mut Connection, work: &Work, batch: &[Item]) -> Result<Vec<Item>> {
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
    let mut by_gm: BTreeMap<u64, (u64, u64)> = arrived
        .iter()
        .filter_map(|m| Some((gm_id(m)?, (m.uid, m.size))))
        .collect();
    let mut moved = Vec::new();
    for i in batch {
        match by_gm.remove(&i.gm) {
            Some((uid, size)) if size == i.size => moved.push(Item { uid, ..*i }),
            _ => {
                return Err(surprise(
                    "a moved message did not arrive in the Trash folder",
                ));
            }
        }
    }
    if arrived.len() != batch.len()
        || trash_after.exists != trash_before.exists + batch.len() as u64
    {
        return Err(surprise(
            "the Trash folder holds other changes than the messages just moved",
        ));
    }
    Ok(moved)
}

/// Removes one batch from the Trash folder for good, and reads both folders back.
fn remove_batch(conn: &mut Connection, work: &Work, batch: &[Item]) -> Result<()> {
    let all_before = look(conn, &work.all, work.all_validity, false)?;
    let trash_before = look(conn, &work.trash, work.trash_validity, true)?;
    let mut uids: Vec<u64> = batch.iter().map(|i| i.uid).collect();
    uids.sort_unstable();
    let set = uid_set(&uids);
    let now: BTreeMap<u64, (u64, Option<u64>)> = conn
        .uid_identities(&set)?
        .iter()
        .map(|m| (m.uid, (m.size, gm_id(m))))
        .collect();
    if batch
        .iter()
        .any(|i| now.get(&i.uid) != Some(&(i.size, Some(i.gm))))
    {
        return Err(surprise("the Trash folder changed since it was read"));
    }
    conn.uid_store_deleted(&set)?;
    conn.uid_expunge(&set)?;

    let trash_after = look(conn, &work.trash, work.trash_validity, false)?;
    if trash_after.exists > 0 && !conn.uid_identities(&set)?.is_empty() {
        return Err(surprise("removed messages are still in the Trash folder"));
    }
    let new = arrivals(conn, trash_before, trash_after)?;
    if trash_after.exists + batch.len() as u64 != trash_before.exists + new.len() as u64 {
        return Err(surprise(
            "the Trash folder lost more or fewer messages than were removed",
        ));
    }
    let all_after = look(conn, &work.all, work.all_validity, false)?;
    let back = arrivals(conn, all_before, all_after)?;
    if back
        .iter()
        .any(|m| batch.iter().any(|i| gm_id(m) == Some(i.gm)))
    {
        return Err(surprise("a removed message came back into All Mail"));
    }
    if all_after.exists != all_before.exists + back.len() as u64 {
        return Err(surprise(
            "All Mail lost messages while the Trash folder was cleared",
        ));
    }
    Ok(())
}

/// The first batch is one message, so that a surprise costs one; then the rest in groups.
fn batches(items: &[Item]) -> impl Iterator<Item = &[Item]> {
    let (first, rest) = items.split_at(items.len().min(1));
    std::iter::once(first)
        .filter(|b| !b.is_empty())
        .chain(rest.chunks(BATCH))
}

pub(super) fn execute(conn: &mut Connection, job: &Job, mode: Mode, work: &Work) -> Result<Done> {
    let journal = journal(job)?;
    let entries = |items: &[Item], validity: Option<u64>| {
        items
            .iter()
            .map(|i| Entry {
                gm: i.gm,
                size: i.size,
                at: validity.map(|v| (v, i.uid)),
            })
            .collect::<Vec<_>>()
    };
    let mut done = Done::default();
    for batch in batches(&work.moves) {
        journal.record(State::Moving, &entries(batch, None))?;
        let moved = move_batch(conn, work, batch)?;
        journal.record(State::Moved, &entries(&moved, Some(work.trash_validity)))?;
        if mode == Mode::Delete {
            remove_batch(conn, work, &moved)?;
            journal.record(State::Removed, &entries(&moved, None))?;
        }
        done.removed += batch.len() as u64;
    }
    for batch in batches(&work.pending) {
        remove_batch(conn, work, batch)?;
        journal.record(State::Removed, &entries(batch, None))?;
        done.removed += batch.len() as u64;
    }
    Ok(done)
}
