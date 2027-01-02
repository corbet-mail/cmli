// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! What `cmli run` and `cmli verify` do for a job with a sorting table: survey what is new, sort, and then
//! import or prove. No command acts on a decision an earlier one stored.

use super::target::{Target, target};
use super::{Plan, Proof, Summary, plan};
use crate::error::{Error, Result};
use crate::imap::Options;
use crate::inventory::Store;
use crate::job::{Job, SourceKind};
use crate::receipt::{self, Receipt};
use crate::sorting::{self, Table, Work};
use crate::survey;
use crate::verify::{Report, note};
use cmll::mail;
use std::collections::{BTreeMap, HashMap};
use std::io::Write;

/// Surveys and sorts. `record` keeps the outcomes in the inventory, for `report`.
fn sorted(
    job: &Job,
    opts: Options,
    record: bool,
) -> Result<(Store, Table, Work, Vec<String>, survey::Survey)> {
    if job.source.kind != SourceKind::Imap {
        return Err(Error::Config(
            "a sorted run reads an IMAP source; a Takeout or Maildir tree is not supported by it yet"
                .into(),
        ));
    }
    let path = job.inventory_path()?;
    let surveyed = survey::run_kept(job, opts)?;
    let table = Table::for_job(job.sorting()?)?;
    let limits = job.sort_limits();
    let mut store = Store::open_existing_rw(path)?;
    // `run` brings what was read of an unfinished folder and ends with what was not; nothing else does
    if record {
        for folder in &surveyed.undelivered {
            store.finish_folder(folder.id)?;
        }
    } else {
        surveyed.whole()?;
    }
    record_found(job, &mut store, &table)?;
    let warnings = if record {
        sorting::record(&mut store, &table, &limits)?.warnings
    } else {
        Vec::new()
    };
    let work = sorting::work(&store, &table, &limits)?;
    Ok((store, table, work, warnings, surveyed))
}

/// Writes into the inventory which services have a folder in the accounts the table files into, so that the
/// sorting keeps it.
fn record_found(job: &Job, store: &mut Store, table: &Table) -> Result<()> {
    let mut names: Vec<String> = table
        .accounts()
        .into_iter()
        .map(|(name, _)| name.to_owned())
        .collect();
    if names.is_empty() {
        names.push(String::new());
    }
    let t = Target::connect(job, &names)?;
    let mut there = Vec::new();
    for (name, account) in names.iter().zip(&t.accounts) {
        for folder in mail::folders(&t.client, account).map_err(target)?.list {
            there.push((name.as_str(), folder.path.join("/")));
        }
    }
    sorting::record_folders(store, table, there.iter().map(|(a, p)| (*a, p.as_str())))
}

pub fn run(
    job: &Job,
    dry_run: bool,
    limit: Option<usize>,
    opts: Options,
    out: &mut dyn Write,
) -> Result<()> {
    // the word a server has for what went wrong can be anything it was sent
    bring(job, dry_run, limit, opts, out).map_err(|e| e.without(&job.used_forms()))
}

fn bring(
    job: &Job,
    dry_run: bool,
    limit: Option<usize>,
    opts: Options,
    out: &mut dyn Write,
) -> Result<()> {
    let (mut store, table, work, warnings, surveyed) = sorted(job, opts.clone(), true)?;
    let bytes: u64 = work.messages.iter().map(|m| m.size).sum();
    let _ = writeln!(
        out,
        "the table brings {} messages ({}), leaves {} at the source and holds {} in review",
        work.messages.len(),
        survey::human(bytes),
        work.left,
        work.review
    );
    if work.set_aside > 0 {
        let _ = writeln!(
            out,
            "{} are in a folder the job leaves out, deleted, or no longer at the source",
            work.set_aside
        );
    }
    for warning in warnings.iter().chain(&surveyed.hidden) {
        // they name folders of the source
        let _ = writeln!(out, "note: {}", job.redact(warning.clone()));
    }
    if dry_run {
        let planned = plan(job, &store, &work, limit)?;
        let _ = write!(out, "{}", job.redact(render(&planned)));
        return surveyed.whole();
    }
    let mut summary = Summary::default();
    let done = super::run(job, &mut store, &work, opts, limit, out, &mut summary);
    // also the folders this run made, when it did not get to its end
    let recorded = record_found(job, &mut store, &table);
    summary.line_ends = super::line_ends(&store, &work)?;
    let _ = write!(out, "{}", job.redact(report(&summary)));
    done?;
    recorded?;
    surveyed.whole()?;
    let open = summary.refused + summary.bad + summary.vanished + summary.left_to_do;
    if open > 0 {
        return Err(Error::Mismatch(format!(
            "{open} messages did not arrive as they should"
        )));
    }
    Ok(())
}

fn render(p: &Plan) -> String {
    use std::fmt::Write;
    let mut s = String::from("still to bring:\n");
    for a in &p.accounts {
        let limit = a
            .max_mailboxes
            .map_or(String::new(), |n| format!(" of at most {n}"));
        let _ = writeln!(
            s,
            "  {}: {} messages ({}), largest {}; {} folders there, {} to make{limit}",
            a.name,
            a.messages,
            survey::human(a.bytes),
            survey::human(a.largest),
            a.folders_there,
            a.folders_new.len()
        );
        if a.too_large > 0 {
            let _ = writeln!(s, "    {} too large for the target: they stay", a.too_large);
        }
        for (folder, n) in &a.folders {
            let name = folder.strip_prefix("path:").unwrap_or(folder);
            let _ = writeln!(s, "    {n} into {name}");
        }
    }
    if let Some(days) = p.source_days {
        let _ = writeln!(s, "days at the source's daily limit: {days}");
    }
    s
}

fn report(r: &Summary) -> String {
    use std::fmt::Write;
    let mut s = format!(
        "arrived: {} ({} in this run, {} found at the target already)\n",
        r.arrived, r.imported, r.adopted
    );
    for (n, label) in [
        (r.left_to_do, "still to bring: run again"),
        (
            r.beyond_limit,
            "after the limit: a run without it brings them",
        ),
        (
            r.undated,
            "without an arrival date at the source: not brought, they stay there",
        ),
        (
            r.early,
            "arrived before 1970 at the source, a date the target does not keep: they stay at the source",
        ),
        (
            r.short,
            "delivered by the source with less than the size it lists: at the target as delivered, they stay at the source",
        ),
        (r.refused, "refused by the target or too large for it"),
        (
            r.bad.saturating_sub(r.line_ends),
            "arrived otherwise than they were sent",
        ),
        (
            r.line_ends,
            &format!(
                "{}, so the copy is not what was sent: they stay at the source",
                crate::lines::REASON
            ),
        ),
        (
            r.vanished,
            "not delivered by the source: asked for again by the next run",
        ),
        (
            r.flags_carried,
            "keywords changed at the source and carried over",
        ),
        (
            r.gone,
            "deleted at the target since they arrived: not brought again, they stay at the source",
        ),
        (
            r.elsewhere,
            "brought earlier to another folder than the table names now: `place` moves them",
        ),
    ] {
        if n > 0 {
            let _ = writeln!(s, "  {n}: {label}");
        }
    }
    for line in &r.kept {
        let _ = writeln!(s, "  {line}");
    }
    for (why, n) in &r.reasons {
        let _ = writeln!(s, "  refused by the target: {why} ({n})");
    }
    for (keyword, n) in &r.not_carried {
        let _ = writeln!(s, "  keyword not carried: {keyword} ({n})");
    }
    s
}

/// The `X-GM-MSGID` of each uid of a Gmail source, by folder, as this survey read them.
fn gm_msgids(store: &Store) -> Result<HashMap<(String, u64), u64>> {
    let sql = |e: rusqlite::Error| Error::Io(format!("the inventory: {e}"));
    let mut st = store
        .db()
        .prepare(
            "SELECT f.name, m.uid, m.gm_msgid FROM messages m JOIN folders f ON f.id = m.folder
             WHERE m.gm_msgid IS NOT NULL",
        )
        .map_err(sql)?;
    let rows = st
        .query_map([], |r| {
            Ok((
                (r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64),
                r.get::<_, String>(2)?,
            ))
        })
        .map_err(sql)?;
    let mut out = HashMap::new();
    for row in rows {
        let (at, id) = row.map_err(sql)?;
        if let Ok(id) = id.parse() {
            out.insert(at, id);
        }
    }
    Ok(out)
}

/// One entry per source folder, under the numbering uid and content were read with.
fn folders(
    proven: Vec<(String, u64, u64, u64)>,
    mut copies: HashMap<(String, u64, u64), receipt::Arrived>,
    gm: &HashMap<(String, u64), u64>,
) -> Result<Vec<receipt::Folder>> {
    let mut out: BTreeMap<String, receipt::Folder> = BTreeMap::new();
    for (name, uidvalidity, uid, size) in proven {
        let folder = out.entry(name.clone()).or_insert_with(|| receipt::Folder {
            name: name.clone(),
            uidvalidity,
            messages: Vec::new(),
            gm_msgids: BTreeMap::new(),
            arrived: BTreeMap::new(),
        });
        if folder.uidvalidity != uidvalidity {
            return Err(Error::Refused(
                "a source folder was read under two numberings: run verify again".into(),
            ));
        }
        folder.messages.push((uid, size));
        if let Some(copy) = copies.remove(&(name.clone(), uidvalidity, uid)) {
            folder.arrived.insert(uid, copy);
        }
        match gm.get(&(name, uid)) {
            Some(id) => {
                folder.gm_msgids.insert(uid, *id);
            }
            // A Gmail receipt names every message by Google's id too, or it is none.
            None if !gm.is_empty() => {
                return Err(Error::Refused(
                    "a message of a Gmail source has no X-GM-MSGID: no receipt".into(),
                ));
            }
            None => {}
        }
    }
    for folder in out.values_mut() {
        folder.messages.sort_unstable();
    }
    Ok(out.into_values().collect())
}

pub fn verify(job: &Job, opts: Options) -> Result<Report> {
    check(job, opts).map_err(|e| e.without(&job.used_forms()))
}

fn check(job: &Job, opts: Options) -> Result<Report> {
    let path = job.receipt_path()?;
    // An older receipt does not outlive a check that does not succeed.
    Receipt::discard(&path)?;
    crate::journal::refuse_older_inventory(job)?;
    // taken before anything is read: what is edited while verify runs must not count as checked
    let fingerprint = job.fingerprint()?;
    let (store, _, work, _, _) = sorted(job, opts, false)?;
    let proof = super::verify(job, &store, &work)?;
    let mut out = as_report(&proof, &work);
    if !out.ok() {
        return Ok(out);
    }
    let gm = gm_msgids(&store)?;
    let target = job.target()?;
    Receipt {
        version: receipt::VERSION,
        created: receipt::now(),
        source: receipt::Place::source(&job.source),
        target: receipt::Place {
            url: target.url.clone(),
            who: target.account.clone(),
            act_as: None,
        },
        folders: folders(proof.proven, proof.copies, &gm)?,
        target_limit: Some(proof.target_limit),
        too_large: proof.too_large,
        listed: proof.listed,
        stays: proof.stays,
        fingerprint: Some(fingerprint),
    }
    .write(&path)?;
    out.receipt = Some(path.display().to_string());
    Ok(out)
}

fn as_report(p: &Proof, work: &Work) -> Report {
    let mut r = Report {
        source: "imap".into(),
        expected: p.expected,
        verified: p.verified,
        excepted: p.expected - p.verified,
        listed: p.listed,
        stays: p.stays.clone(),
        misplaced: p.discarded,
        placement_differs: p.misplaced,
        flags_differ: p.flags_differ,
        lost: p.lost,
        too_large: p.too_large,
        short: p.short,
        binned: p.binned,
        surplus: p.surplus,
        left: work.left,
        review: work.review,
        set_aside: work.set_aside,
        ..Report::default()
    };
    if p.unproven > 0 {
        note(
            &mut r,
            format!(
                "{} messages were never proven to have arrived and the source no longer lists them",
                p.unproven
            ),
        );
    }
    if p.lost > 0 {
        note(
            &mut r,
            format!(
                "{} messages brought earlier are no longer at the target",
                p.lost
            ),
        );
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_gmail_receipt_without_every_google_id_is_none_at_all() {
        let proven = vec![("All".into(), 1, 1, 10), ("All".into(), 1, 2, 10)];
        let gm = HashMap::from([(("All".to_owned(), 1), 77)]);
        assert!(matches!(
            folders(proven.clone(), HashMap::new(), &gm),
            Err(Error::Refused(_))
        ));
        let both = HashMap::from([(("All".to_owned(), 1), 77), (("All".to_owned(), 2), 78)]);
        assert_eq!(
            folders(proven, HashMap::new(), &both).unwrap()[0]
                .gm_msgids
                .len(),
            2
        );
    }

    #[test]
    fn one_folder_under_two_numberings_gives_no_receipt() {
        let proven = vec![("All".into(), 1, 1, 10), ("All".into(), 2, 2, 10)];
        assert!(folders(proven, HashMap::new(), &HashMap::new()).is_err());
    }
}
