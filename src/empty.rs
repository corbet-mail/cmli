// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! Emptying the source: removing from an IMAP source exactly the messages `verify` proved to be at
//! the target. This is the only code that changes the source, and it is never part of any default flow.
//!
//! * moving mail into the Trash folder needs a job that skips the trash role, so that mail moved there is not
//!   copied again by a later run;
//! * the way the mail leaves (moved to the Trash folder, or deleted) is chosen on every call, with no default;
//! * nothing happens without a receipt that is recent, belongs to this job, and whose folders still
//!   have the UIDVALIDITY it recorded (a changed UIDVALIDITY means the UIDs name other messages);
//! * only the exact UIDs of the receipt are touched, and only those whose size is still the one proven;
//! * a call without the confirmation phrase only shows the plan and the phrase, and changes nothing;
//! * messages are removed with `UID STORE` and `UID EXPUNGE` on exact UIDs; a plain `EXPUNGE`, which
//!   would also remove what somebody else flagged, is never sent;
//! * a server that is Gmail is refused: its delete semantics differ and have not been proven against it.

use crate::error::{Error, Result};
use crate::imap::{self, Connection, Role};
use crate::job::{Job, SourceKind};
use crate::receipt::{self, Receipt};
use std::collections::HashMap;
use std::io::Write;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Copy into the Trash folder, then remove from the folder. The provider's own retention applies.
    Trash,
    /// Remove at once.
    Delete,
}

impl Mode {
    fn words(self) -> &'static str {
        match self {
            Mode::Trash => "move to the Trash folder",
            Mode::Delete => "delete at once",
        }
    }
}

#[derive(Debug)]
pub struct FolderPlan {
    pub name: String,
    pub uidvalidity: u64,
    /// UIDs to remove: in the receipt, still there, still the size that was proven.
    pub uids: Vec<u64>,
    /// In the receipt but already gone.
    pub gone: u64,
    /// In the receipt, but of another size now: left alone.
    pub changed: u64,
    /// This folder is the Trash folder itself and the mode moves mail there: left alone.
    pub is_trash: bool,
}

#[derive(Debug)]
pub struct Plan {
    pub mode: Mode,
    pub folders: Vec<FolderPlan>,
    pub trash: Option<String>,
    pub total: u64,
    /// What must be typed to carry the plan out. It names the count, the way, the login and the receipt.
    pub phrase: String,
}

const DEFAULT_MAX_AGE_HOURS: u64 = 24;
const CHUNK: usize = 500;

/// `1,2,3,5,9,10` as `1:3,5,9:10`.
pub fn uid_set(uids: &[u64]) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut i = 0;
    while i < uids.len() {
        let start = uids[i];
        let mut end = start;
        while i + 1 < uids.len() && uids[i + 1] == end + 1 {
            i += 1;
            end = uids[i];
        }
        parts.push(if start == end {
            start.to_string()
        } else {
            format!("{start}:{end}")
        });
        i += 1;
    }
    parts.join(",")
}

fn open(job: &Job, opts: imap::Options) -> Result<Connection> {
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
    Ok(conn)
}

fn load_receipt(job: &Job, now: u64) -> Result<Receipt> {
    if job.source.kind != SourceKind::Imap {
        return Err(Error::Refused(
            "only an IMAP source is emptied; a Takeout or Maildir tree is never touched".into(),
        ));
    }
    let target = job.target()?;
    let r = Receipt::read(&job.receipt_path()?)?;
    let (url, user) = (
        job.source.url.clone().unwrap_or_default(),
        job.source.user.clone().unwrap_or_default(),
    );
    if r.source.url != url
        || r.source.who != user
        || r.target.url != target.url
        || r.target.who != target.account
    {
        return Err(Error::Refused(
            "the receipt belongs to another job: run verify again".into(),
        ));
    }
    let max = job.receipt.max_age_hours.unwrap_or(DEFAULT_MAX_AGE_HOURS);
    let age_hours = now.saturating_sub(r.created) / 3600;
    if age_hours > max {
        return Err(Error::Refused(format!(
            "the receipt is {age_hours} hours old and the limit is {max}: run verify again"
        )));
    }
    Ok(r)
}

/// Works out what would be removed, reading the source and changing nothing.
pub fn plan(job: &Job, mode: Mode, opts: imap::Options, now: u64) -> Result<Plan> {
    let receipt = load_receipt(job, now)?;
    let mut conn = open(job, opts)?;
    let result = plan_on(&mut conn, job, mode, &receipt);
    conn.logout();
    result
}

fn plan_on(conn: &mut Connection, job: &Job, mode: Mode, receipt: &Receipt) -> Result<Plan> {
    if conn.is_gmail() {
        return Err(Error::Refused(
            "this server is Gmail, whose delete semantics differ from plain IMAP and have not been proven; \
             empty it by hand once the copy is verified"
                .into(),
        ));
    }
    if !conn.has_uidplus() {
        return Err(Error::Refused(
            "the server has no UIDPLUS, so it cannot remove exact UIDs; a plain EXPUNGE is never used".into(),
        ));
    }
    if mode == Mode::Trash
        && !job
            .source
            .skip_roles
            .iter()
            .any(|r| r.eq_ignore_ascii_case("trash"))
    {
        return Err(Error::Refused(
            "moving mail into the Trash folder needs a job that skips the trash role (source.skip_roles), \
             or a later run would copy that mail again"
                .into(),
        ));
    }
    let listed = conn.list()?;
    let trash = listed
        .iter()
        .find(|f| f.role == Some(Role::Trash))
        .map(|f| f.name.clone());
    if mode == Mode::Trash && trash.is_none() {
        return Err(Error::Refused(
            "the source has no Trash folder to move the mail into".into(),
        ));
    }
    let mut folders = Vec::new();
    let mut total = 0u64;
    for rf in &receipt.folders {
        if !listed.iter().any(|f| f.name == rf.name) {
            return Err(Error::Refused(format!(
                "the folder {} of the receipt no longer exists",
                rf.name
            )));
        }
        let sel = conn.examine(&rf.name)?;
        if sel.uidvalidity != rf.uidvalidity {
            return Err(Error::Refused(format!(
                "the folder {} was renumbered (UIDVALIDITY {} was {}): its UIDs name other messages now, run verify again",
                rf.name, sel.uidvalidity, rf.uidvalidity
            )));
        }
        let mut now_sizes: HashMap<u64, u64> = HashMap::new();
        if sel.exists > 0 {
            conn.listing(sel.exists, &mut |m| {
                now_sizes.insert(m.uid, m.size);
            })?;
        }
        let is_trash = mode == Mode::Trash && trash.as_deref() == Some(rf.name.as_str());
        let (mut uids, mut gone, mut changed) = (Vec::new(), 0u64, 0u64);
        for (uid, size) in &rf.messages {
            match now_sizes.get(uid) {
                None => gone += 1,
                Some(s) if s != size => changed += 1,
                Some(_) if is_trash => {}
                Some(_) => uids.push(*uid),
            }
        }
        uids.sort_unstable();
        total += uids.len() as u64;
        folders.push(FolderPlan {
            name: rf.name.clone(),
            uidvalidity: rf.uidvalidity,
            uids,
            gone,
            changed,
            is_trash,
        });
    }
    let phrase = format!(
        "{} {total} messages from {} (receipt {})",
        mode.words(),
        job.source.user.as_deref().unwrap_or_default(),
        receipt.created
    );
    Ok(Plan {
        mode,
        folders,
        trash,
        total,
        phrase,
    })
}

pub fn render(plan: &Plan) -> String {
    use std::fmt::Write as _;
    let mut s = String::new();
    let _ = writeln!(s, "way: {}", plan.mode.words());
    for f in &plan.folders {
        let _ = write!(s, "  {}: {} to remove", f.name, f.uids.len());
        if f.gone > 0 {
            let _ = write!(s, ", {} already gone", f.gone);
        }
        if f.changed > 0 {
            let _ = write!(s, ", {} changed since verification (left alone)", f.changed);
        }
        if f.is_trash {
            let _ = write!(s, ", the Trash folder itself (left alone)");
        }
        let _ = writeln!(s);
    }
    let _ = writeln!(s, "total to remove: {}", plan.total);
    s
}

/// What was done.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Done {
    pub removed: u64,
}

/// Shows the plan; with the exact confirmation phrase, carries it out.
pub fn run(
    job: &Job,
    mode: Mode,
    confirm: Option<&str>,
    opts: imap::Options,
    out: &mut dyn Write,
) -> Result<Option<Done>> {
    let now = receipt::now();
    let p = plan(job, mode, opts.clone(), now)?;
    let _ = write!(out, "{}", render(&p));
    if p.total == 0 {
        let _ = writeln!(out, "nothing to remove");
        return Ok(Some(Done::default()));
    }
    match confirm {
        None => {
            let _ = writeln!(out, "nothing was changed. To carry this out, run the same command again with\n  --confirm \"{}\"", p.phrase);
            Ok(None)
        }
        Some(c) if c == p.phrase => execute(job, &p, opts).map(Some),
        Some(_) => Err(Error::Refused(
            "the confirmation does not match this plan (the source may have changed since it was shown); nothing was changed".into(),
        )),
    }
}

fn execute(job: &Job, plan: &Plan, opts: imap::Options) -> Result<Done> {
    let mut conn = open(job, opts)?;
    let result = execute_on(&mut conn, plan);
    conn.logout();
    result
}

fn execute_on(conn: &mut Connection, plan: &Plan) -> Result<Done> {
    let mut done = Done::default();
    for f in plan.folders.iter().filter(|f| !f.uids.is_empty()) {
        let sel = conn.select(&f.name)?;
        if sel.uidvalidity != f.uidvalidity {
            return Err(Error::Refused(format!(
                "the folder {} was renumbered during the run; stopped",
                f.name
            )));
        }
        for chunk in f.uids.chunks(CHUNK) {
            let set = uid_set(chunk);
            if plan.mode == Mode::Trash {
                // The copy comes first: if it fails, nothing has left the folder.
                let trash = plan.trash.as_deref().unwrap_or_default();
                conn.uid_copy(&set, trash)?;
            }
            conn.uid_store_deleted(&set)?;
            conn.uid_expunge(&set)?;
            done.removed += chunk.len() as u64;
        }
        // The server must agree that they are gone.
        let after = conn.examine(&f.name)?;
        let mut left = 0u64;
        if after.exists > 0 {
            let wanted: std::collections::HashSet<u64> = f.uids.iter().copied().collect();
            conn.listing(after.exists, &mut |m| {
                if wanted.contains(&m.uid) {
                    left += 1;
                }
            })?;
        }
        if left > 0 {
            return Err(Error::Source(format!(
                "{left} messages of {} are still there after the removal",
                f.name
            )));
        }
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uids_are_written_as_ranges() {
        assert_eq!(uid_set(&[1, 2, 3, 5, 9, 10]), "1:3,5,9:10");
        assert_eq!(uid_set(&[7]), "7");
        assert_eq!(uid_set(&[]), "");
        assert_eq!(uid_set(&[1, 3, 5]), "1,3,5");
    }
}
