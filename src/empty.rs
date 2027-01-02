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
//! * only the exact UIDs of the receipt are touched;
//! * right before a message leaves, its body is read from the source again: it goes only when these very
//!   bytes are the proven ones and lie at the target as a copy that lasts; otherwise it stays and is named;
//! * a call without the confirmation phrase only shows the plan and the phrase, and changes nothing;
//! * messages are removed with `UID MOVE`, or with `UID STORE` and `UID EXPUNGE`, on exact UIDs; a plain
//!   `EXPUNGE`, which would also remove what somebody else flagged, is never sent;
//! * before anything leaves, the target gets a folder with a name nobody has, and the source must not show it:
//!   that is how one mailbox under two names is told;
//! * what is taken is written down beside the receipt (see [`crate::journal`]);
//! * with a limit, only the next that many messages that can still be moved are taken; the phrase names it;
//! * Gmail has labels instead of folders and is handled by itself (see [`gmail`]).

mod gmail;
mod target;

use crate::error::{Error, Result};
use crate::imap::{self, Connection, Folder, Role};
use crate::job::{Job, SourceKind};
use crate::journal::{Journal, Record, State};
use crate::receipt::{self, Arrived, Place, Receipt};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Move into the Trash folder (or copy there, then remove from the folder). The provider's own retention applies.
    Trash,
    /// Remove at once. The first message goes to the Trash folder, where there is one, and stays there.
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
    /// Larger than the target accepts by the job's declared limit: left alone.
    pub too_large: u64,
    /// Gmail: the uid now names another message id, or the message is in the Trash folder too: left alone.
    pub other_id: u64,
    /// Gmail: moved to Trash by an earlier run and taken back by the owner: left alone.
    pub taken_back: u64,
    /// Gmail: not All Mail, the only folder emptied there: left alone.
    pub not_all_mail: u64,
    /// This folder is the Trash folder itself and the mode moves mail there: left alone.
    pub is_trash: bool,
}

#[derive(Debug)]
pub struct Plan {
    pub mode: Mode,
    pub folders: Vec<FolderPlan>,
    pub trash: Option<String>,
    pub total: u64,
    /// Only the first this many proven messages.
    pub limit: Option<usize>,
    /// Source messages `verify` found too big for the target; they are not in the receipt.
    pub too_large: u64,
    /// What the source listed at `verify`: the proven ones and why each other one stays. Empty without a
    /// sorting table.
    stays: String,
    gmail: Option<gmail::Work>,
    /// What must be typed to carry the plan out. It names the count, the way, the login and the receipt.
    /// Without labels: size and proving copy of every message to be taken, by folder and uid.
    listed: HashMap<(String, u64), (u64, Arrived)>,
    pub phrase: String,
}

const DEFAULT_MAX_AGE_HOURS: u64 = 24;
const CHUNK: usize = 500;
/// Bodies are asked for in portions of at most this many bytes: a whole answer is held in memory.
const BODY_BYTES: u64 = 16 * 1024 * 1024;

/// The messages that stay although they were next, by folder.
type Stayed = BTreeMap<String, Vec<u64>>;

/// Why `--mode delete` is refused on Gmail.
pub const GMAIL_NEVER_DELETES: &str = "At Gmail nothing is ever removed for good by us: use --mode trash. \
     Google deletes what is in the Trash after 30 days by itself, or the owner empties the Trash with one click.";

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
    // A damaged or foreign journal stops everything.
    Journal::of(job)?.known()?;
    let r = Receipt::read(&job.receipt_path()?)?;
    if r.source != Place::source(&job.source)
        || r.target.url != target.url
        || r.target.who != target.account
    {
        return Err(Error::Refused(
            "the receipt belongs to another job: run verify again".into(),
        ));
    }
    match &r.fingerprint {
        None => {
            return Err(Error::Refused(
                "the receipt is from an older version and does not say which filters it was made with: run verify again"
                    .into(),
            ));
        }
        Some(f) if *f != job.fingerprint()? => {
            return Err(Error::Refused(
                "the job, the sorting table or a filter changed since verify: run verify again"
                    .into(),
            ));
        }
        Some(_) => {}
    }
    if r.created > now {
        return Err(Error::Refused(
            "the receipt is dated in the future (was the clock set back?): run verify again".into(),
        ));
    }
    let max = job.receipt.max_age_hours.unwrap_or(DEFAULT_MAX_AGE_HOURS);
    let age_hours = now.saturating_sub(r.created) / 3600;
    if age_hours > max {
        return Err(Error::Refused(format!(
            "the receipt is {age_hours} hours old and the limit is {max}: run verify again"
        )));
    }
    let unsaid = r.folders.iter().any(|f| {
        f.messages
            .iter()
            .any(|(uid, _)| !f.arrived.contains_key(uid))
    });
    if unsaid {
        return Err(Error::Refused(
            "the receipt does not say which copy at the target proves each message: run verify again"
                .into(),
        ));
    }
    Ok(r)
}

/// Works out what would be removed, reading the source and changing nothing.
pub fn plan(
    job: &Job,
    mode: Mode,
    limit: Option<usize>,
    opts: imap::Options,
    now: u64,
) -> Result<Plan> {
    let receipt = load_receipt(job, now)?;
    let mut conn = open(job, opts)?;
    let result = plan_on(&mut conn, job, mode, limit, &receipt);
    conn.logout();
    result
}

/// Whether moved mail would be copied again by a later run.
fn skips_trash(job: &Job) -> bool {
    job.source
        .skip_roles
        .iter()
        .any(|r| r.eq_ignore_ascii_case("trash"))
}

fn plan_on(
    conn: &mut Connection,
    job: &Job,
    mode: Mode,
    limit: Option<usize>,
    receipt: &Receipt,
) -> Result<Plan> {
    if !conn.has_uidplus() {
        return Err(Error::Refused(
            "the server has no UIDPLUS, so it cannot remove exact UIDs; a plain EXPUNGE is never used".into(),
        ));
    }
    if mode == Mode::Delete && conn.is_gmail() {
        return Err(Error::Refused(GMAIL_NEVER_DELETES.into()));
    }
    if mode == Mode::Trash && !skips_trash(job) {
        return Err(Error::Refused(
            "moving mail into the Trash folder needs a job that skips the trash role (source.skip_roles), \
             or a later run would copy that mail again"
                .into(),
        ));
    }
    let listed = conn.list()?;
    if !conn.is_gmail() && gmail::looks_like_it(job, receipt, &listed) {
        return Err(Error::Refused(
            "this is Gmail, but the server does not offer its message ids (X-GM-EXT-1) in this session; \
             nothing is touched without them"
                .into(),
        ));
    }
    let mut plan = Plan {
        mode,
        folders: Vec::new(),
        trash: listed
            .iter()
            .find(|f| f.role == Some(Role::Trash))
            .map(|f| f.name.clone()),
        total: 0,
        limit,
        too_large: receipt.too_large,
        stays: if receipt.listed > 0 {
            crate::verify::stays(receipt.listed, receipt.total(), &receipt.stays)
        } else {
            String::new()
        },
        gmail: None,
        listed: HashMap::new(),
        phrase: String::new(),
    };
    if conn.is_gmail() {
        gmail::plan(conn, job, receipt, &listed, &mut plan)?;
    } else {
        plan_folders(conn, job, receipt, &listed, &mut plan)?;
    }
    let first = limit.map_or(String::new(), |n| format!(", only the next {n}"));
    let who = match &job.source.act_as {
        Some(other) => format!(
            "{} acting as {other}",
            job.source.user.as_deref().unwrap_or_default()
        ),
        None => job.source.user.clone().unwrap_or_default(),
    };
    plan.phrase = format!(
        "{} {} messages from {}{first} (receipt {}, plan {})",
        mode.words(),
        plan.total,
        who,
        receipt.created,
        digest(&plan)
    );
    Ok(plan)
}

/// What the phrase stands for: the very messages, in the order they would leave, and the copy that proves
/// each. Without it the phrase read for one portion also confirms another of the same size.
fn digest(plan: &Plan) -> String {
    use std::fmt::Write as _;
    let mut s = String::new();
    let mut add = |folder: &str, uidvalidity: u64, uid: u64, a: &Arrived| {
        let _ = writeln!(
            s,
            "{folder:?} {uidvalidity} {uid} {:?} {:?} {}",
            a.account, a.blob, a.sha256
        );
    };
    match &plan.gmail {
        Some(work) => work.each(add),
        None => {
            for f in &plan.folders {
                for uid in &f.uids {
                    let (_, a) = &plan.listed[&(f.name.clone(), *uid)];
                    add(&f.name, f.uidvalidity, *uid, a);
                }
            }
        }
    }
    let mut digest = crate::stage::sha256(s.as_bytes());
    digest.truncate(16);
    digest
}

fn plan_folders(
    conn: &mut Connection,
    job: &Job,
    receipt: &Receipt,
    listed: &[Folder],
    plan: &mut Plan,
) -> Result<()> {
    if plan.mode == Mode::Trash && plan.trash.is_none() {
        return Err(Error::Refused(
            "the source has no Trash folder to move the mail into".into(),
        ));
    }
    let mut room = plan.limit.unwrap_or(usize::MAX);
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
        let is_trash = plan.mode == Mode::Trash && plan.trash.as_deref() == Some(rf.name.as_str());
        let mut f = FolderPlan::empty(&rf.name, rf.uidvalidity);
        f.is_trash = is_trash;
        let mut messages = rf.messages.clone();
        messages.sort_unstable();
        for (uid, size) in &messages {
            match now_sizes.get(uid) {
                None => f.gone += 1,
                Some(s) if s != size => f.changed += 1,
                Some(_) if job.limits.max_message_size.is_some_and(|max| *size > max) => {
                    f.too_large += 1
                }
                Some(_) if is_trash => {}
                Some(_) => f.uids.push(*uid),
            }
        }
        // The limit counts what can still be moved, so that equal portions go on.
        f.uids.truncate(room);
        room -= f.uids.len();
        for (uid, size) in messages.iter().filter(|(uid, _)| f.uids.contains(uid)) {
            let kept = (*size, rf.arrived[uid].clone());
            plan.listed.insert((rf.name.clone(), *uid), kept);
        }
        plan.total += f.uids.len() as u64;
        plan.folders.push(f);
    }
    Ok(())
}

/// Opens the folder of the plan for writing, if its uids still name the same messages.
fn select_same(conn: &mut Connection, f: &FolderPlan) -> Result<()> {
    if conn.select(&f.name)?.uidvalidity != f.uidvalidity {
        return Err(Error::Refused(format!(
            "the folder {} was renumbered during the run; stopped",
            f.name
        )));
    }
    Ok(())
}

/// Are these still the messages of the plan? This session may have reached another mailbox than the one that
/// made it, or the server may have changed; the same uids then name other messages. The size tells.
fn same_messages(conn: &mut Connection, f: &FolderPlan, uids: &[u64], plan: &Plan) -> Result<()> {
    let now: HashMap<u64, u64> = conn
        .uid_identities(&uid_set(uids))?
        .iter()
        .map(|m| (m.uid, m.size))
        .collect();
    let other = uids
        .iter()
        .find(|uid| now.get(uid) != Some(&plan.listed[&(f.name.clone(), **uid)].0));
    match other {
        None => Ok(()),
        Some(uid) => Err(Error::Refused(format!(
            "uid {uid} of {} and the ones with it are not the messages of the plan any more: none of them was \
             touched; run verify again",
            f.name
        ))),
    }
}

/// The uids whose bytes the source gives right now are the proven ones, of `(uid, size, sha256)`, in their
/// order. A listing tells the size only, and other mail of that size can lie under the same folder and uid. A
/// body that is missing, cut or different proves nothing.
fn proven_bytes(conn: &mut Connection, wanted: &[(u64, u64, &str)]) -> Result<Vec<u64>> {
    let sha: HashMap<u64, &str> = wanted.iter().map(|(uid, _, sha)| (*uid, *sha)).collect();
    let mut same = HashSet::new();
    let mut start = 0;
    while start < wanted.len() {
        let (mut end, mut bytes) = (start, 0);
        while end < wanted.len() && (end == start || bytes + wanted[end].1 <= BODY_BYTES) {
            bytes += wanted[end].1;
            end += 1;
        }
        let uids: Vec<u64> = wanted[start..end].iter().map(|w| w.0).collect();
        conn.bodies(&uid_set(&uids), &mut |m| {
            if let (Some(raw), Some(sha)) = (m.body, sha.get(&m.uid))
                && crate::stage::sha256(&raw) == *sha
            {
                same.insert(m.uid);
            }
            Ok(())
        })?;
        start = end;
    }
    Ok(wanted
        .iter()
        .map(|w| w.0)
        .filter(|uid| same.contains(uid))
        .collect())
}

/// What the run says when messages stayed that it was to take.
fn stayed_behind(done: &Done, stayed: &Stayed) -> Error {
    let n: usize = stayed.values().map(Vec::len).sum();
    let names: Vec<String> = stayed
        .iter()
        .map(|(folder, uids)| format!("{folder} uid {}", uid_set(uids)))
        .collect();
    Error::Mismatch(format!(
        "{} messages removed; {n} stay at the source, which no longer gives the bytes that were proven for \
         them: {}. Run verify again",
        done.removed,
        names.join("; ")
    ))
}

/// What the journal keeps of one message.
fn record(
    a: &Arrived,
    gm: Option<u64>,
    folder: &str,
    uidvalidity: u64,
    uid: u64,
    size: u64,
    server: &str,
) -> Record {
    Record {
        gm,
        folder: folder.to_owned(),
        uidvalidity,
        uid,
        sha256: a.sha256.clone(),
        size,
        server: server.to_owned(),
        account: a.account.clone(),
    }
}

impl FolderPlan {
    fn empty(name: &str, uidvalidity: u64) -> FolderPlan {
        FolderPlan {
            name: name.to_owned(),
            uidvalidity,
            uids: Vec::new(),
            gone: 0,
            changed: 0,
            too_large: 0,
            other_id: 0,
            taken_back: 0,
            not_all_mail: 0,
            is_trash: false,
        }
    }
}

pub fn render(plan: &Plan) -> String {
    use std::fmt::Write as _;
    let mut s = String::new();
    let _ = writeln!(s, "way: {}", plan.mode.words());
    if let Some(n) = plan.limit {
        let _ = writeln!(s, "limit: only the next {n} messages that can be moved");
    }
    for f in &plan.folders {
        let _ = write!(s, "  {}: {} to remove", f.name, f.uids.len());
        if f.gone > 0 {
            let _ = write!(s, ", {} already gone", f.gone);
        }
        if f.changed > 0 {
            let _ = write!(s, ", {} changed since verification (left alone)", f.changed);
        }
        if f.too_large > 0 {
            let _ = write!(
                s,
                ", {} too large for the job or the target (left alone)",
                f.too_large
            );
        }
        if f.other_id > 0 {
            let _ = write!(
                s,
                ", {} with another Gmail id than verified, or in the Trash folder too (left alone)",
                f.other_id
            );
        }
        if f.taken_back > 0 {
            let _ = write!(
                s,
                ", {} taken back out of the Trash by the owner (left alone)",
                f.taken_back
            );
        }
        if f.not_all_mail > 0 {
            let _ = write!(s, ", {} outside All Mail (left alone)", f.not_all_mail);
        }
        if f.is_trash {
            let _ = write!(s, ", the Trash folder itself (left alone)");
        }
        let _ = writeln!(s);
    }
    s.push_str(&plan.stays);
    if plan.too_large > 0 && plan.stays.is_empty() {
        let _ = writeln!(
            s,
            "too large for the job or the target, never touched: {}",
            plan.too_large
        );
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
    limit: Option<usize>,
    confirm: Option<&str>,
    opts: imap::Options,
    out: &mut dyn Write,
) -> Result<Option<Done>> {
    // the word the target has for what went wrong can be anything it was sent
    show_or_remove(job, mode, limit, confirm, opts, out).map_err(|e| e.without(&job.target_forms()))
}

fn show_or_remove(
    job: &Job,
    mode: Mode,
    limit: Option<usize>,
    confirm: Option<&str>,
    opts: imap::Options,
    out: &mut dyn Write,
) -> Result<Option<Done>> {
    let now = receipt::now();
    let p = plan(job, mode, limit, opts.clone(), now)?;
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
    let mut check = match &plan.gmail {
        Some(work) => target::Check::connect(job, work.copies())?,
        None => target::Check::connect(job, plan.listed.values().map(|(_, a)| a))?,
    };
    check.apart(|| {
        // A session of its own: one that was open before may still show the folders of then.
        let mut conn = open(job, opts.clone())?;
        let folders = conn.list();
        conn.logout();
        Ok(folders?.into_iter().map(|f| f.name).collect())
    })?;
    let mut conn = open(job, opts)?;
    let mut stayed = Stayed::new();
    let result = match &plan.gmail {
        Some(work) => gmail::execute(&mut conn, job, work, &mut check, &mut stayed),
        None => execute_on(&mut conn, job, plan, &mut check, &mut stayed),
    };
    conn.logout();
    match result {
        Ok(done) if !stayed.is_empty() => Err(stayed_behind(&done, &stayed)),
        result => result,
    }
}

fn execute_on(
    conn: &mut Connection,
    job: &Job,
    plan: &Plan,
    check: &mut target::Check,
    stayed: &mut Stayed,
) -> Result<Done> {
    let journal = Journal::of(job)?;
    let server = job.target()?.url.clone();
    let mut done = Done::default();
    // Until one message left, they are taken one at a time, and the target is asked again after it.
    let mut first = true;
    for f in plan.folders.iter().filter(|f| !f.uids.is_empty()) {
        select_same(conn, f)?;
        let kept = |uid: &u64| &plan.listed[&(f.name.clone(), *uid)];
        let mut gone = HashSet::new();
        let mut rest = &f.uids[..];
        while !rest.is_empty() {
            let n = if first { 1 } else { rest.len().min(CHUNK) };
            let (chunk, after) = rest.split_at(n);
            rest = after;
            same_messages(conn, f, chunk, plan)?;
            let wanted: Vec<(u64, u64, &str)> = chunk
                .iter()
                .map(|uid| (*uid, kept(uid).0, kept(uid).1.sha256.as_str()))
                .collect();
            let go = proven_bytes(conn, &wanted)?;
            if go.len() < chunk.len() {
                let stay = chunk.iter().filter(|uid| !go.contains(uid));
                stayed.entry(f.name.clone()).or_default().extend(stay);
            }
            if go.is_empty() {
                continue;
            }
            let canary = std::mem::take(&mut first);
            let set = uid_set(&go);
            let records: Vec<Record> = go
                .iter()
                .map(|uid| {
                    let (size, a) = kept(uid);
                    record(a, None, &f.name, f.uidvalidity, *uid, *size, &server)
                })
                .collect();
            let copies = || go.iter().map(|uid| &kept(uid).1);
            // after the bodies were read: the copy lasts at the moment the message leaves
            check.holds(copies())?;
            let before = if canary { Some(check.lasting()?) } else { None };
            // The first message goes to the Trash folder where that can be, and stays there to be had back.
            let trash = plan.trash.as_deref().unwrap_or_default();
            let to_trash =
                plan.mode == Mode::Trash || canary && !trash.is_empty() && trash != f.name;
            journal.record(State::Moving, &records)?;
            if to_trash && conn.has_move() {
                // One step: a stopped run leaves no second copy behind.
                conn.uid_move(&set, trash)?;
            } else {
                if to_trash {
                    // The copy comes first: if it fails, nothing has left the folder.
                    conn.uid_copy(&set, trash)?;
                }
                conn.uid_store_deleted(&set)?;
                conn.uid_expunge(&set)?;
            }
            journal.record(State::Moved, &records)?;
            done.removed += go.len() as u64;
            gone.extend(go.iter().copied());
            if let Some(before) = before {
                check.still(&before, copies())?;
            }
        }
        // The server must agree that they are gone.
        let after = conn.examine(&f.name)?;
        let mut left = 0u64;
        if after.exists > 0 {
            conn.listing(after.exists, &mut |m| {
                if gone.contains(&m.uid) {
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
