// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! The direct import of a sorted run: read from the source, upload, `Email/import` into the account and folder
//! the sorting chose, read back and compare the digest the server computes. No local copy of the mail.
//!
//! Every message is written down as `open` before it is imported and as `done` once it is proven. A run that

use crate::error::{Error, Result};
use crate::imap::Options;
use crate::inventory::Store;
use crate::job::Job;
use crate::sorting::{Item, Work};
use cmll::Value;
use serde_json::Map;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Write;
use std::time::Duration;

mod carry;
pub mod command;
mod plan;
mod resume;
mod target;
mod transfer;
mod verify;

use carry::carry;
pub use plan::{AccountPlan, Plan, plan};
use plan::{largest_taken, plan_for, wanted_of};
use resume::{missing, resume, snapshot, tidy};
use target::{Target, folders, target_key};
use transfer::transfer;
pub use verify::{Proof, verify};

/// Messages on their way or being imported hold at most this much; a larger one travels alone.
const BUDGET: u64 = 64 * 1024 * 1024;

/// One import call takes at most this much, so that the next batch can be read meanwhile.
const BATCH_BYTES: u64 = 16 * 1024 * 1024;

const BATCH_MESSAGES: usize = 100;

/// A server that asks for a longer wait ends the run; the next one goes on.
const LONGEST_WAIT: Duration = Duration::from_secs(300);

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS arrived(
  folder TEXT NOT NULL,
  uidvalidity INTEGER NOT NULL,
  uid INTEGER NOT NULL,
  -- open (about to be imported), done (proven), bad (arrived otherwise than sent), gone (not delivered),
  -- refused (the target would not take it: asked again by the next run)
  state TEXT NOT NULL,
  sha256 TEXT NOT NULL DEFAULT '',
  account TEXT NOT NULL DEFAULT '',
  -- `path:a/b` or `role:sent`
  target TEXT NOT NULL DEFAULT '',
  mailbox TEXT NOT NULL DEFAULT '',
  -- the account's email state before the import
  since TEXT NOT NULL DEFAULT '',
  email TEXT NOT NULL DEFAULT '',
  size INTEGER NOT NULL DEFAULT 0,
  -- the content's id in the account: it follows the email
  blob TEXT NOT NULL DEFAULT '',
  -- the carried keywords as last brought from the source
  flags TEXT NOT NULL DEFAULT '',
  received INTEGER NOT NULL DEFAULT 0,
  -- Gmail's id of the message (X-GM-MSGID): what tells two identical messages apart
  gm TEXT NOT NULL DEFAULT '',
  -- the target's word for a refusal
  why TEXT NOT NULL DEFAULT '',
  PRIMARY KEY(folder, uidvalidity, uid)
);
CREATE INDEX IF NOT EXISTS arrived_content ON arrived(sha256);
-- a copy of ours that arrived with another date than the source's: removed once the message has arrived
-- rightly. A message is brought again for this only once.
CREATE TABLE IF NOT EXISTS wrongs(
  folder TEXT NOT NULL,
  uidvalidity INTEGER NOT NULL,
  uid INTEGER NOT NULL,
  account TEXT NOT NULL,
  blob TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  PRIMARY KEY(folder, uidvalidity, uid)
);
-- the contents an account held when the last run began: none of them is a message of an interrupted batch
CREATE TABLE IF NOT EXISTS before(account TEXT NOT NULL, blob TEXT NOT NULL, PRIMARY KEY(account, blob));
";

/// What names a message at the source: folder, `UIDVALIDITY` and uid. Inventory ids are reused.
pub(super) type Key = (String, u64, u64);

pub(super) fn key(item: &Item) -> Key {
    (item.folder.clone(), item.uidvalidity, item.uid)
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Summary {
    /// Proven to be at the target after this run, earlier runs included.
    pub arrived: u64,
    /// Imported by this run.
    pub imported: u64,
    pub bytes: u64,
    /// Found at the target from an interrupted run.
    pub adopted: u64,
    /// The source did not deliver them.
    pub vanished: u64,
    /// The target refused these.
    pub refused: u64,
    /// The target's words for the refusals, with the number of messages.
    pub reasons: BTreeMap<String, u64>,
    /// Arrived otherwise than sent, in this run or an earlier one.
    pub bad: u64,
    pub left_to_do: u64,
    /// Messages whose keywords changed at the source and were changed at the target to match.
    pub flags_carried: u64,
    /// Deleted at the target since it arrived, and brought again.
    pub restored: u64,
    /// Brought earlier to another folder than the table names now; `place` moves them.
    pub elsewhere: u64,
    /// Keywords of the source that are not carried, with the number of messages.
    pub not_carried: BTreeMap<String, u64>,
    /// Time spent reading from the source, uploading, and importing with the reading back.
    pub read_time: Duration,
    pub upload_time: Duration,
    pub import_time: Duration,
}

fn sql(e: rusqlite::Error) -> Error {
    Error::Io(format!("the inventory: {e}"))
}

/// Flags a server sets on its own; nothing is lost with them.
fn server_made(flag: &str) -> bool {
    ["\\recent", "$hasattachment", "$hasnoattachment"]
        .iter()
        .any(|f| flag.eq_ignore_ascii_case(f))
}

pub fn keyword(flag: &str) -> Option<&'static str> {
    match flag.to_ascii_lowercase().as_str() {
        "\\seen" => Some("$seen"),
        "\\answered" => Some("$answered"),
        "\\flagged" => Some("$flagged"),
        "\\draft" => Some("$draft"),
        "$forwarded" => Some("$forwarded"),
        _ => None,
    }
}

/// The carried keywords of a source's flags, in one order.
fn carried(flags: &str) -> String {
    let set: BTreeSet<&str> = flags.split_whitespace().filter_map(keyword).collect();
    set.into_iter().collect::<Vec<_>>().join(" ")
}

fn keywords(flags: &str) -> Map<String, Value> {
    flags
        .split_whitespace()
        .filter_map(keyword)
        .map(|k| (k.to_owned(), Value::Bool(true)))
        .collect()
}

/// `2024-03-18T12:00:00Z`.
fn utc(epoch: i64) -> String {
    let (y, m, d) = crate::dates::civil_from_days(epoch.div_euclid(86_400));
    let s = epoch.rem_euclid(86_400);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn handled(store: &Store) -> Result<HashSet<Key>> {
    keys(store, "state IN ('done', 'bad')")
}

fn bad(store: &Store) -> Result<HashSet<Key>> {
    keys(store, "state = 'bad'")
}

fn keys(store: &Store, which: &str) -> Result<HashSet<Key>> {
    let mut st = store
        .db()
        .prepare(&format!(
            "SELECT folder, uidvalidity, uid FROM arrived WHERE {which}"
        ))
        .map_err(sql)?;
    st.query_map([], |r| {
        Ok((
            r.get(0)?,
            r.get::<_, i64>(1)? as u64,
            r.get::<_, i64>(2)? as u64,
        ))
    })
    .map_err(sql)?
    .collect::<std::result::Result<_, _>>()
    .map_err(sql)
}

/// Where each proven message was put: account and target.
fn placed(store: &Store) -> Result<HashMap<Key, (String, String, String)>> {
    let mut st = store
        .db()
        .prepare(
            "SELECT folder, uidvalidity, uid, account, target, blob FROM arrived WHERE state = 'done'",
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
    .map_err(sql)
}

/// The end of a run: what it brought is in the account's listing, asked anew. Also counts what was brought
/// earlier and belongs elsewhere now.
fn check(
    store: &Store,
    t: &Target,
    work: &Work,
    brought: &[&Item],
    summary: &mut Summary,
) -> Result<()> {
    let placed = placed(store)?;
    for item in &work.messages {
        if let Some((account, target, _)) = placed.get(&key(item)) {
            let now = target_key(work, item)?;
            summary.elsewhere += u64::from(*target != now || *account != t.names[item.account]);
        }
    }
    let mut missing = 0;
    for (i, a) in t.accounts.iter().enumerate() {
        let blobs: Vec<&str> = brought
            .iter()
            .filter(|m| m.account == i)
            .filter_map(|m| placed.get(&key(m)))
            .map(|(_, _, blob)| blob.as_str())
            .collect();
        if blobs.is_empty() {
            continue;
        }
        let there: HashSet<String> =
            target::held(&t.client, a, &target::every_email(&t.client, a)?)?
                .into_iter()
                .map(|h| h.blob)
                .collect();
        missing += blobs.iter().filter(|b| !there.contains(**b)).count();
    }
    if missing > 0 {
        return Err(Error::Mismatch(format!(
            "{missing} messages of this run are not in the listing of their account"
        )));
    }
    Ok(())
}

/// Brings everything the work lists that is not proven yet. `summary` is filled as the run goes, so that
/// what arrived and what is left can be said also when it stops.
pub fn run(
    job: &Job,
    store: &mut Store,
    work: &Work,
    source: Options,
    out: &mut dyn Write,
    summary: &mut Summary,
) -> Result<()> {
    store.db().execute_batch(SCHEMA).map_err(sql)?;
    let names: Vec<String> = work.accounts.iter().map(|a| a.name.clone()).collect();
    let t = Target::connect(job, &names)?;
    summary.adopted = resume(store, &t)?;
    summary.restored = missing(store, &t, work)?;
    summary.flags_carried = carry(store, &t, work)?;
    let finished = handled(store)?;
    let mut todo: Vec<&Item> = work
        .messages
        .iter()
        .filter(|i| !finished.contains(&key(i)))
        .collect();
    let bad = bad(store)?;
    summary.bad = work
        .messages
        .iter()
        .filter(|i| bad.contains(&key(i)))
        .count() as u64;
    summary.arrived = (work.messages.len() - todo.len()) as u64 - summary.bad;
    summary.left_to_do = todo.len() as u64;
    todo.sort_by(|a, b| (&a.folder, a.uid).cmp(&(&b.folder, b.uid)));
    for item in &todo {
        for flag in item.flags.split_whitespace() {
            if keyword(flag).is_none() && !server_made(flag) {
                *summary.not_carried.entry(flag.to_owned()).or_default() += 1;
            }
        }
    }

    // Refusals come before anything is read.
    plan_for(job, &t, work, &todo)?;
    snapshot(store, &t, &todo)?;
    let largest = largest_taken(job, &t.client);
    let before = todo.len();
    todo.retain(|i| i.size <= largest);
    summary.refused += (before - todo.len()) as u64;
    let mut mailboxes = Vec::with_capacity(work.accounts.len());
    for (i, a) in t.accounts.iter().enumerate() {
        let wanted = wanted_of(work, &todo, i)?;
        mailboxes.push(if wanted.is_empty() {
            HashMap::new()
        } else {
            folders(&t.client, a, &wanted)?
        });
    }

    if !todo.is_empty() {
        transfer(
            job, store, &t, work, &todo, &mailboxes, source, summary, out,
        )?;
    }
    check(store, &t, work, &todo, summary)?;
    tidy(store, &t)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_five_keywords_are_carried_and_dates_are_written_in_utc() {
        let k = keywords(
            "\\Seen \\Answered \\Flagged \\Draft $Forwarded Junk NonJunk $NotJunk \\Deleted",
        );
        assert_eq!(
            k.keys().cloned().collect::<Vec<_>>(),
            ["$answered", "$draft", "$flagged", "$forwarded", "$seen"]
        );
        assert_eq!(utc(1_710_763_200), "2024-03-18T12:00:00Z");
        assert_eq!(utc(0), "1970-01-01T00:00:00Z");
    }
}
