// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! The survey: read the source without writing anything to it and report what an import would carry.
//! Message bodies are never downloaded; an IMAP source is asked for sizes and a handful of header lines
//! only. What the survey learns about every message goes into the inventory (see [`crate::inventory`]),
//! and the totals below are read back from it, so a survey that was interrupted and continued reports the
//! same as one that ran through.

use crate::error::{Error, Result};
use crate::imap::{self, Connection, Folder, Role, Traffic};
use crate::inventory::{FolderInfo, Rec, Store};
use crate::job::{Job, Limits, Source, SourceKind};
use crate::{account, dates, headers, maildir, mbox, utf7};
use regex::Regex;
use rusqlite::params;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::time::Instant;

#[derive(Debug, Default, Serialize, Clone, PartialEq, Eq)]
pub struct FolderStat {
    pub name: String,
    pub role: Option<String>,
    /// Counted in what the import reads.
    pub imported: bool,
    pub left_out_because: Option<String>,
    pub messages: u64,
    pub bytes: u64,
    pub unseen: u64,
    pub without_message_id: u64,
    pub repeated_message_id: u64,
    pub over_size_limit: u64,
    pub largest: u64,
    pub uidvalidity: Option<u64>,
}

/// A folder of which the source lists messages that it did not deliver.
#[derive(Debug, Default, Serialize, Clone, PartialEq, Eq)]
pub struct Undelivered {
    pub folder: String,
    #[serde(skip)]
    pub(crate) id: i64,
    pub uids: Vec<u64>,
}

impl Survey {
    /// An error naming every folder and uid the source lists and did not deliver.
    pub fn whole(&self) -> Result<()> {
        if self.undelivered.is_empty() {
            return Ok(());
        }
        let folders: Vec<String> = self
            .undelivered
            .iter()
            .map(|u| format!("{} (uid {})", u.folder, imap::client::uid_set(&u.uids)))
            .collect();
        Err(Error::Source(format!(
            "the source lists messages that it does not deliver, so these folders are unfinished and nothing is proven of them: {}; run again, or leave the folder out in the job",
            folders.join(", ")
        )))
    }
}

#[derive(Debug, Default, Serialize, Clone, PartialEq, Eq)]
pub struct Totals {
    pub messages: u64,
    pub bytes: u64,
    pub unseen: u64,
    pub over_size_limit: u64,
    pub without_message_id: u64,
    pub folders_read: u64,
    pub mailboxes_to_create: u64,
}

/// What this run cost the source: the bytes that crossed the connection, the commands sent, the time taken.
#[derive(Debug, Default, Serialize, Clone, PartialEq, Eq)]
pub struct Transfer {
    pub received_bytes: u64,
    pub sent_bytes: u64,
    pub commands: u64,
    pub seconds: u64,
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub struct Survey {
    pub source: String,
    /// How messages are enumerated: `folders`, or `all-mail` for Gmail (labels are metadata of one message).
    pub enumeration: String,
    pub folders: Vec<FolderStat>,
    /// Label name to message count (Takeout, and Gmail over IMAP).
    pub labels: BTreeMap<String, u64>,
    pub totals: Totals,
    /// Network use of this run (IMAP sources only).
    pub transfer: Option<Transfer>,
    /// The inventory file the facts were kept in; none when the job names no path and they were not kept.
    pub inventory: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub undelivered: Vec<Undelivered>,
    #[serde(skip)]
    pub(crate) hidden: Vec<String>,
    pub notes: Vec<String>,
}

pub fn run(job: &Job) -> Result<Survey> {
    run_with(
        job,
        imap::Options {
            allow_cleartext: job.source.allow_cleartext,
            ..imap::Options::default()
        },
    )
}

/// What names a source in an inventory file, so a file is never continued with another source's mail.
pub(crate) fn identity(s: &Source) -> String {
    match s.kind {
        SourceKind::Imap => format!(
            "imap:{}:{}:{}",
            s.url.as_deref().unwrap_or_default(),
            s.user.as_deref().unwrap_or_default(),
            s.act_as.as_deref().unwrap_or_default()
        ),
        SourceKind::Takeout => format!(
            "takeout:{}",
            s.path.as_deref().unwrap_or(Path::new("")).display()
        ),
        SourceKind::Maildir => format!(
            "maildir:{}",
            s.path.as_deref().unwrap_or(Path::new("")).display()
        ),
        SourceKind::Jmap => format!(
            "jmap:{}:{}:{}",
            s.url.as_deref().unwrap_or_default(),
            s.user.as_deref().unwrap_or_default(),
            s.account.as_deref().unwrap_or_default()
        ),
    }
}

/// The same with the connection's patience set by the caller (a test waits milliseconds, not seconds).
pub fn run_with(job: &Job, opts: imap::Options) -> Result<Survey> {
    let survey = run_kept(job, opts)?;
    survey.whole()?;
    Ok(survey)
}

/// The same, but a folder the source did not deliver whole is no error here: the survey says it in
/// `undelivered`, and the caller must end with [`Survey::whole`].
pub(crate) fn run_kept(job: &Job, opts: imap::Options) -> Result<Survey> {
    if let Some(path) = crate::journal::older_inventory(job)? {
        crate::inventory::set_aside(&path)?;
    }
    let mut store = Store::open(job.inventory.path.as_deref(), &identity(&job.source))?;
    let (mut survey, visited) = match job.source.kind {
        SourceKind::Imap => survey_imap(&job.source, &mut store, opts)?,
        SourceKind::Takeout => survey_takeout(&job.source, &mut store)?,
        SourceKind::Maildir => survey_maildir(&job.source, &mut store)?,
        SourceKind::Jmap => survey_jmap(&job.source, &mut store)?,
    };
    store.finish_pass()?;
    store.sight()?;
    survey.folders = folder_stats(&store, &visited, job.limits.max_message_size)?;
    if survey.enumeration == "all-mail" || survey.source == "takeout" || survey.source == "jmap" {
        survey.labels = label_counts(&store, &visited)?;
    }
    survey.inventory = job.inventory.path.as_ref().map(|p| p.display().to_string());
    if survey.inventory.is_none() {
        survey.notes.push(
            "the job names no [inventory] path: what was read is not kept, so a report or a later run starts from nothing"
                .into(),
        );
    }
    finish(&mut survey, &job.limits);
    Ok(survey)
}

fn finish(s: &mut Survey, limits: &Limits) {
    let mut t = Totals::default();
    for f in s.folders.iter().filter(|f| f.imported) {
        t.messages += f.messages;
        t.bytes += f.bytes;
        t.unseen += f.unseen;
        t.over_size_limit += f.over_size_limit;
        t.without_message_id += f.without_message_id;
        t.folders_read += 1;
    }
    t.mailboxes_to_create = match s.enumeration.as_str() {
        // the folders are there already
        "account" => 0,
        // Every label becomes a mailbox, whether or not its folder is read.
        "all-mail" => s.folders.iter().filter(|f| f.role.is_none()).count() as u64,
        _ if !s.labels.is_empty() => s.labels.len() as u64,
        _ => s.folders.iter().filter(|f| f.imported).count() as u64,
    };
    if let Some(max) = limits.max_mailboxes
        && t.mailboxes_to_create > max
    {
        s.notes.push(format!(
            "{} mailboxes would be created but the target allows {max}",
            t.mailboxes_to_create
        ));
    }
    if let Some(max) = limits.max_message_size
        && t.over_size_limit > 0
    {
        s.notes.push(format!(
            "{} messages are larger than the target's {max} byte limit and will be refused",
            t.over_size_limit
        ));
    }
    if let Some(max) = limits.max_mailbox_depth {
        let deepest = s
            .folders
            .iter()
            .filter(|f| f.imported)
            .map(|f| depth(&f.name))
            .max()
            .unwrap_or(0);
        if deepest > max {
            s.notes.push(format!(
                "a folder is {deepest} levels deep but the target allows {max}"
            ));
        }
    }
    if t.without_message_id > 0 {
        s.notes.push(format!(
            "{} messages have no Message-ID: they can be copied but not matched by id",
            t.without_message_id
        ));
    }
    s.totals = t;
}

fn depth(name: &str) -> u64 {
    name.split(['/', '.']).filter(|p| !p.is_empty()).count() as u64
}

/// The counts of every folder this pass visited, read back from the inventory. A Gmail label folder holds no
/// messages of its own; its count is the number of messages carrying the label.
fn folder_stats(store: &Store, visited: &[i64], max_size: Option<u64>) -> Result<Vec<FolderStat>> {
    let db = store.db();
    let limit = max_size.map_or(i64::MAX, |m| m as i64);
    let mut out = Vec::new();
    for id in visited {
        let (mut stat, label): (FolderStat, Option<String>) = db
            .query_row(
                "SELECT f.name, f.role, f.left_out, f.uidvalidity, f.read, f.label,
                        COUNT(m.id), COALESCE(SUM(m.size), 0), COALESCE(SUM(m.seen = 0), 0),
                        COALESCE(SUM(m.message_id IS NULL), 0),
                        COUNT(COALESCE(m.gm_msgid, m.message_id)) - COUNT(DISTINCT COALESCE(m.gm_msgid, m.message_id)),
                        COALESCE(SUM(m.size > ?2), 0), COALESCE(MAX(m.size), 0)
                 FROM folders f LEFT JOIN messages m ON m.folder = f.id WHERE f.id = ?1",
                params![id, limit],
                |r| {
                    let left_out: Option<String> = r.get(2)?;
                    let read: bool = r.get(4)?;
                    Ok((
                        FolderStat {
                            name: utf7::decode(&r.get::<_, String>(0)?),
                            role: r.get(1)?,
                            imported: left_out.is_none(),
                            left_out_because: left_out,
                            uidvalidity: read.then(|| r.get::<_, i64>(3).unwrap_or(0) as u64),
                            messages: r.get::<_, i64>(6)? as u64,
                            bytes: r.get::<_, i64>(7)? as u64,
                            unseen: r.get::<_, i64>(8)? as u64,
                            without_message_id: r.get::<_, i64>(9)? as u64,
                            repeated_message_id: r.get::<_, i64>(10)? as u64,
                            over_size_limit: r.get::<_, i64>(11)? as u64,
                            largest: r.get::<_, i64>(12)? as u64,
                        },
                        r.get(5)?,
                    ))
                },
            )
            .map_err(|e| Error::Io(format!("the inventory: {e}")))?;
        if let Some(label) = label {
            let (n, bytes, unseen): (i64, i64, i64) = db
                .query_row(
                    "SELECT COUNT(*), COALESCE(SUM(m.size), 0), COALESCE(SUM(m.seen = 0), 0)
                     FROM labels l JOIN messages m ON m.id = l.message WHERE l.label = ?1",
                    [&label],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .map_err(|e| Error::Io(format!("the inventory: {e}")))?;
            stat.messages = n as u64;
            stat.bytes = bytes as u64;
            stat.unseen = unseen as u64;
        }
        out.push(stat);
    }
    Ok(out)
}

/// Label name to the number of messages carrying it, over the folders this pass visited.
fn label_counts(store: &Store, visited: &[i64]) -> Result<BTreeMap<String, u64>> {
    let db = store.db();
    let mut counts = BTreeMap::new();
    let mut statement = db
        .prepare(
            "SELECT l.label, COUNT(*) FROM labels l JOIN messages m ON m.id = l.message
             WHERE m.folder = ?1 GROUP BY l.label",
        )
        .map_err(|e| Error::Io(format!("the inventory: {e}")))?;
    for id in visited {
        let rows = statement
            .query_map([id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
            .map_err(|e| Error::Io(format!("the inventory: {e}")))?;
        for row in rows.flatten() {
            *counts.entry(row.0).or_default() += row.1 as u64;
        }
    }
    Ok(counts)
}

struct Filters {
    include: Vec<Regex>,
    exclude: Vec<Regex>,
    skip_roles: Vec<String>,
}

impl Filters {
    fn new(s: &Source) -> Result<Filters> {
        let compile = |v: &[String]| -> Result<Vec<Regex>> {
            v.iter()
                .map(|p| Regex::new(p).map_err(|e| Error::Config(format!("`{p}`: {e}"))))
                .collect()
        };
        Ok(Filters {
            include: compile(&s.include)?,
            exclude: compile(&s.exclude)?,
            skip_roles: s
                .skip_roles
                .iter()
                .map(|r| r.to_ascii_lowercase())
                .collect(),
        })
    }

    /// Why a folder is left out, or None when it is read.
    fn verdict(&self, name: &str, role: Option<Role>) -> Option<String> {
        if let Some(r) = role
            && self.skip_roles.iter().any(|s| s == r.name())
        {
            return Some(format!("role {} is skipped by the job", r.name()));
        }
        if !self.include.is_empty() && !self.include.iter().any(|re| re.is_match(name)) {
            return Some("not matched by an include filter".into());
        }
        if self.exclude.iter().any(|re| re.is_match(name)) {
            return Some("matched by an exclude filter".into());
        }
        None
    }
}

/// True when a message the owner wrote: it sits in a sent folder or carries the sent label, and is no draft.
fn written_by_owner(in_sent_folder: bool, labels: &[String]) -> bool {
    let has = |name: &str| {
        labels
            .iter()
            .any(|l| l.eq_ignore_ascii_case(name) || l.eq_ignore_ascii_case(&format!("\\{name}")))
    };
    in_sent_folder || (has("Sent") && !has("Draft") && !has("Drafts"))
}

fn survey_imap(
    source: &Source,
    store: &mut Store,
    opts: imap::Options,
) -> Result<(Survey, Vec<i64>)> {
    let (url, user, password) = (
        source.url.as_deref().unwrap_or_default(),
        source.user.as_deref().unwrap_or_default(),
        source.password.as_ref(),
    );
    let password = password
        .ok_or_else(|| Error::Config("source.password is required".into()))?
        .resolve()?;
    let started = Instant::now();
    let mut conn = Connection::connect(url, opts)?;
    conn.login(user, source.act_as.as_deref(), &password)?;
    let result = imap_folders(&mut conn, source, store);
    let traffic = conn.traffic();
    conn.logout();
    let (visited, all_mail, undelivered, hidden) = result?;
    // a folder that is gone at the source holds what a folder read to the end holds
    for id in store.folders_except(&visited)? {
        store.finish_folder(id)?;
        store.set_absent(id, u64::MAX, &HashSet::new())?;
    }
    let mut survey = Survey {
        source: "imap".into(),
        enumeration: if all_mail { "all-mail" } else { "folders" }.into(),
        folders: Vec::new(),
        labels: BTreeMap::new(),
        totals: Totals::default(),
        transfer: Some(transfer(traffic, started)),
        inventory: None,
        notes: Vec::new(),
        undelivered,
        hidden,
    };
    survey.notes.extend(survey.hidden.iter().cloned());
    if all_mail {
        survey.notes.push(
            "Gmail: one message under several labels is read once, through All Mail, and filed under every label it has; label folders show membership only"
                .into(),
        );
    }
    Ok((survey, visited))
}

fn transfer(t: Traffic, started: Instant) -> Transfer {
    Transfer {
        received_bytes: t.received,
        sent_bytes: t.sent,
        commands: t.commands,
        seconds: started.elapsed().as_secs(),
    }
}

/// Which folders of an IMAP source an import reads, and why the others are left out.
pub struct Plan {
    pub folders: Vec<Planned>,
    /// Gmail: every message is read once, through All Mail, and its labels are kept.
    pub all_mail: bool,
    /// Gmail: a line for each of Spam and Trash that IMAP is not shown.
    pub hidden: Vec<String>,
}

pub struct Planned {
    pub folder: Folder,
    pub why_not: Option<String>,
    /// Gmail: the label this folder stands for. Its messages are read through All Mail, not here.
    pub label: Option<String>,
}

/// The Gmail label a label folder shows: the system labels have fixed names, the others are the folder's own.
fn label_of(f: &Folder) -> String {
    match f.role {
        Some(Role::Inbox) => "\\Inbox".into(),
        Some(Role::Sent) => "\\Sent".into(),
        Some(Role::Drafts) => "\\Draft".into(),
        Some(Role::Important) => "\\Important".into(),
        Some(Role::Flagged) => "\\Starred".into(),
        _ => utf7::decode(&f.name),
    }
}

pub fn plan_imap(conn: &mut Connection, source: &Source) -> Result<Plan> {
    let filters = Filters::new(source)?;
    let mut listed: Vec<Folder> = conn.list()?;
    if conn.is_gmail() {
        // Gmail names the roles of its own folders; a label that is called like one is a label
        for f in listed.iter_mut().filter(|f| !f.role_declared) {
            f.role = None;
        }
    }
    let all_mail = conn.is_gmail()
        && listed
            .iter()
            .any(|f| f.selectable() && f.role == Some(Role::All));
    // without All Mail every label would be read as a folder, and labelled mail would arrive once per label
    if conn.is_gmail() && !all_mail {
        return Err(Error::Refused(
            "Gmail does not show All Mail to IMAP: in the Gmail settings, under Labels, set \"Show in IMAP\" for All Mail, and run again"
                .into(),
        ));
    }
    let hidden = [(Role::Junk, "Spam"), (Role::Trash, "Trash")]
        .into_iter()
        .filter(|(role, _)| {
            conn.is_gmail()
                && !listed
                    .iter()
                    .any(|f| f.selectable() && f.role == Some(*role))
        })
        .map(|(_, name)| {
            format!(
                "Gmail does not show {name} to IMAP: what is in it is not read (Settings, Labels, \"Show in IMAP\")"
            )
        })
        .collect();
    let mut folders = Vec::new();
    for f in listed.into_iter().filter(|f| f.selectable()) {
        let mut why_not = filters.verdict(&f.name, f.role);
        let mut label = None;
        if all_mail && !matches!(f.role, Some(Role::All | Role::Junk | Role::Trash)) {
            label = Some(label_of(&f));
            if why_not.is_none() {
                why_not = Some("a label: its messages are read through All Mail".into());
            }
        }
        folders.push(Planned {
            folder: f,
            why_not,
            label,
        });
    }
    Ok(Plan {
        folders,
        all_mail,
        hidden,
    })
}

/// How often a folder that changes while it is listed is listed again.
const LISTINGS: usize = 3;

/// Every uid of a folder, and only when the listing is whole: the same `UIDVALIDITY`, finished with OK, and as
/// many uids as the folder says it holds. Nothing is dropped from the inventory on anything less.
fn complete_listing(conn: &mut Connection, name: &str, uidvalidity: u64) -> Result<HashSet<u64>> {
    for _ in 0..LISTINGS {
        let now = conn.examine(name)?;
        if now.uidvalidity != uidvalidity {
            break;
        }
        let uids = conn.search_all(now.exists)?;
        if uids.len() as u64 == now.exists {
            return Ok(uids);
        }
    }
    Err(Error::Source(
        "the listing of a folder does not add up to what the folder holds: nothing was dropped from the inventory; run again".into(),
    ))
}

/// How often a message the folder lists and did not deliver is asked for by its uid.
const ASKS: usize = 2;
/// How many rounds of asking there are at most, where new mail keeps coming in between.
const ROUNDS: usize = 10;

/// Holds `held` against the uids the open folder lists and asks by uid for those it lacks; `add` gets what
/// comes. Returns the folder's own list and the uids it lists and never delivered.
pub(crate) fn whole_folder(
    conn: &mut Connection,
    name: &str,
    uidvalidity: u64,
    mut held: HashSet<u64>,
    add: &mut dyn FnMut(Vec<imap::client::Msg>) -> Result<()>,
) -> Result<(HashSet<u64>, Vec<u64>)> {
    let mut listed = complete_listing(conn, name, uidvalidity)?;
    let mut asked: HashMap<u64, usize> = HashMap::new();
    for _ in 0..=ROUNDS {
        let mut missing: Vec<u64> = listed.difference(&held).copied().collect();
        missing.sort_unstable();
        // one that came in since the last round has not been asked for yet
        if missing
            .iter()
            .all(|uid| asked.get(uid).is_some_and(|n| *n >= ASKS))
        {
            return Ok((listed, missing));
        }
        for uid in &missing {
            *asked.entry(*uid).or_default() += 1;
        }
        for part in missing.chunks(500) {
            let mut got = conn.inventory_of(&imap::client::uid_set(part))?;
            // an answer nobody asked for (new flags of another message) is not the message
            got.retain(|m| m.described() && part.binary_search(&m.uid).is_ok());
            got.sort_by_key(|m| m.uid);
            held.extend(got.iter().map(|m| m.uid));
            add(got)?;
        }
        // one removed meanwhile is not missing
        listed = complete_listing(conn, name, uidvalidity)?;
    }
    Err(Error::Source(
        "new mail keeps arriving in a folder while it is listed; run again".into(),
    ))
}

fn records(chunk: Vec<imap::client::Msg>, sent_folder: bool) -> Vec<Rec> {
    chunk
        .into_iter()
        .map(|m| {
            let labels: Vec<String> = m.labels.iter().map(|l| utf7::decode(l)).collect();
            Rec {
                uid: m.uid,
                size: m.size,
                received: m
                    .internal_date
                    .as_deref()
                    .and_then(dates::parse_internaldate),
                seen: m.seen(),
                flags: m.flags.join(" "),
                gm_msgid: m.gm_msgid,
                thread: m.thread,
                sent: written_by_owner(sent_folder, &labels),
                labels,
                header: m.header,
                jmap: None,
            }
        })
        .collect()
}

/// What one pass over the folders found: the folder ids it visited, whether All Mail was read, the folders not
/// delivered whole and the lines about folders IMAP is not shown.
type Walked = (Vec<i64>, bool, Vec<Undelivered>, Vec<String>);

/// Reads every folder of the plan into the inventory, continuing where an earlier run stopped.
fn imap_folders(conn: &mut Connection, source: &Source, store: &mut Store) -> Result<Walked> {
    let plan = plan_imap(conn, source)?;
    let all_mail = plan.all_mail;
    let mut visited = Vec::new();
    let mut undelivered = Vec::new();
    for Planned {
        folder: f,
        why_not,
        label,
    } in plan.folders
    {
        let info = FolderInfo {
            name: f.name.clone(),
            role: f.role.map(|r| r.name().to_owned()),
            read: label.is_none(),
            left_out: why_not,
            label: label.clone(),
            sent: f.role == Some(Role::Sent),
        };
        if label.is_some() {
            let state = store.begin_folder(&info, 0, 0, true)?;
            store.finish_folder(state.id)?;
            visited.push(state.id);
            continue;
        }
        let selected = conn.examine(&f.name)?;
        let state = store.begin_folder(&info, selected.uidvalidity, selected.exists, true)?;
        visited.push(state.id);
        // a folder that was gone and is there again: its messages are no longer marked
        store.set_absent(state.id, 0, &HashSet::new())?;
        // flags and labels of what was read before change at the source; where the server numbers its changes,
        // only those since the last visit are asked for. Gmail's labels are read whole.
        let since = if conn.is_gmail() || selected.modseq == 0 {
            0
        } else {
            state.modseq
        };
        let unchanged = since != 0 && since == selected.modseq;
        let last = if unchanged { 0 } else { state.last_uid };
        conn.states(selected.exists, last, since, &mut |chunk| {
            let all: Vec<_> = chunk
                .into_iter()
                .map(|m| {
                    let labels: Vec<String> = m.labels.iter().map(|l| utf7::decode(l)).collect();
                    let sent = written_by_owner(info.sent, &labels);
                    (m.uid, m.seen(), m.flags.join(" "), sent, labels)
                })
                .collect();
            store.refresh(state.id, &all)
        })?;
        conn.inventory(selected.exists, state.last_uid, &mut |chunk| {
            store.add_chunk(state.id, &records(chunk, info.sent))
        })?;
        // the source's own list against what is held: counts alone can agree while one message was left out
        // of an answer, also by an earlier run, and another has been removed since
        let (listed, missing) = whole_folder(
            conn,
            &f.name,
            selected.uidvalidity,
            store.uids(state.id)?,
            &mut |chunk| store.add_chunk(state.id, &records(chunk, info.sent)),
        )?;
        store.keep_uids(state.id, &listed)?;
        if !missing.is_empty() {
            undelivered.push(Undelivered {
                folder: utf7::decode(&f.name),
                id: state.id,
                uids: missing,
            });
            continue;
        }
        store.set_modseq(state.id, selected.modseq)?;
        store.finish_folder(state.id)?;
    }
    Ok((visited, all_mail, undelivered, plan.hidden))
}

pub fn walk_tree(dir: &Path, out: &mut Vec<std::path::PathBuf>) -> std::io::Result<()> {
    walk(dir, out)
}

fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) -> std::io::Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        // Links are not followed: a tree must not lead us out of itself, or in a circle.
        let Ok(kind) = e.file_type() else { continue };
        if kind.is_dir() {
            walk(&e.path(), out)?;
        } else if kind.is_file() {
            out.push(e.path());
        }
    }
    Ok(())
}

fn survey_takeout(source: &Source, store: &mut Store) -> Result<(Survey, Vec<i64>)> {
    let root = source.path.as_deref().unwrap_or(Path::new("."));
    let mut files = Vec::new();
    walk(root, &mut files)?;
    let filters = Filters::new(source)?;
    let mut visited = Vec::new();
    let mut notes = Vec::new();
    let mut other = 0u64;
    for path in files {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if ext != "mbox" {
            if ext == "ics" || ext == "vcf" {
                other += 1;
            }
            continue;
        }
        let name = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .into_owned();
        let info = FolderInfo {
            name: name.clone(),
            read: true,
            left_out: filters.verdict(&name, None),
            ..FolderInfo::default()
        };
        let state = store.begin_folder(&info, 0, 0, false)?;
        visited.push(state.id);
        let file = fs::File::open(&path)?;
        let mut recs: Vec<Rec> = Vec::new();
        let mut ordinal = 0u64;
        mbox::scan(std::io::BufReader::new(file), &mut |m| {
            ordinal += 1;
            let sent = written_by_owner(false, &m.labels);
            recs.push(Rec {
                uid: ordinal,
                size: m.size,
                seen: !m.labels.iter().any(|l| l == "Unread"),
                thread: headers::values(&m.header, "x-gm-thrid").into_iter().next(),
                sent,
                labels: m.labels,
                header: m.header,
                ..Rec::default()
            });
        })?;
        for chunk in recs.chunks(500) {
            store.add_chunk(state.id, chunk)?;
        }
        store.finish_folder(state.id)?;
    }
    if other > 0 {
        notes.push(format!("{other} calendar or contact files are in the tree; this tool imports mail only and leaves them"));
    }
    if visited.is_empty() {
        notes.push("no .mbox file was found under the path".into());
    }
    Ok((
        Survey {
            source: "takeout".into(),
            enumeration: "mbox files".into(),
            folders: Vec::new(),
            labels: BTreeMap::new(),
            totals: Totals::default(),
            transfer: None,
            inventory: None,
            notes,
            undelivered: Vec::new(),
            hidden: Vec::new(),
        },
        visited,
    ))
}

fn survey_jmap(source: &Source, store: &mut Store) -> Result<(Survey, Vec<i64>)> {
    let visited = account::survey(source, store)?;
    let mut notes = vec![
        "a message in several folders is counted once in the folder table, under one of them; the labels table counts every folder it is in".to_owned(),
    ];
    let lost: i64 = store
        .db()
        .query_row(
            "SELECT COUNT(*) FROM messages m JOIN folders f ON f.id = m.folder WHERE f.name = ?1",
            [account::NO_FOLDER],
            |r| r.get(0),
        )
        .map_err(|e| Error::Io(format!("the inventory: {e}")))?;
    if lost > 0 {
        notes.push(format!(
            "{lost} messages are in no folder of the account: `place` puts them where the table says"
        ));
    }
    Ok((
        Survey {
            source: "jmap".into(),
            enumeration: "account".into(),
            folders: Vec::new(),
            labels: BTreeMap::new(),
            totals: Totals::default(),
            transfer: None,
            inventory: None,
            notes,
            undelivered: Vec::new(),
            hidden: Vec::new(),
        },
        visited,
    ))
}

fn survey_maildir(source: &Source, store: &mut Store) -> Result<(Survey, Vec<i64>)> {
    let root = source.path.as_deref().unwrap_or(Path::new("."));
    let filters = Filters::new(source)?;
    let mut visited = Vec::new();
    for f in maildir::folders(root)? {
        let role = if f.name == "INBOX" {
            Some(Role::Inbox)
        } else {
            Role::from_name(&f.name)
        };
        let info = FolderInfo {
            name: f.name.clone(),
            role: role.map(|r| r.name().to_owned()),
            read: true,
            left_out: filters.verdict(&f.name, role),
            sent: role == Some(Role::Sent),
            ..FolderInfo::default()
        };
        let state = store.begin_folder(&info, 0, 0, false)?;
        visited.push(state.id);
        let mut recs: Vec<Rec> = Vec::new();
        let mut ordinal = 0u64;
        maildir::messages(&f.path, &mut |m| {
            ordinal += 1;
            recs.push(Rec {
                uid: ordinal,
                size: m.size,
                seen: m.seen,
                sent: info.sent,
                header: m.header,
                ..Rec::default()
            });
        })?;
        for chunk in recs.chunks(500) {
            store.add_chunk(state.id, chunk)?;
        }
        store.finish_folder(state.id)?;
    }
    let mut notes = Vec::new();
    if visited.is_empty() {
        notes.push(
            "no Maildir folder (a directory with cur or new) was found under the path".into(),
        );
    }
    Ok((
        Survey {
            source: "maildir".into(),
            enumeration: "folders".into(),
            folders: Vec::new(),
            labels: BTreeMap::new(),
            totals: Totals::default(),
            transfer: None,
            inventory: None,
            notes,
            undelivered: Vec::new(),
            hidden: Vec::new(),
        },
        visited,
    ))
}

/// A size for people: binary units, one decimal.
pub fn human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

/// The survey as text for the operator.
pub fn render(s: &Survey) -> String {
    let mut rows: Vec<Vec<String>> = vec![
        [
            "folder",
            "role",
            "read",
            "messages",
            "size",
            "unread",
            "no id",
            "repeated id",
            "too big",
        ]
        .map(String::from)
        .to_vec(),
    ];
    for f in &s.folders {
        rows.push(vec![
            f.name.clone(),
            f.role.clone().unwrap_or_default(),
            if f.imported {
                "yes".into()
            } else {
                "no".into()
            },
            f.messages.to_string(),
            human(f.bytes),
            f.unseen.to_string(),
            f.without_message_id.to_string(),
            f.repeated_message_id.to_string(),
            f.over_size_limit.to_string(),
        ]);
    }
    let mut out = table(&rows, &[3, 4, 5, 6, 7, 8]);
    let t = &s.totals;
    out.push_str(&format!(
        "\nsource {} ({}): {} messages, {} to read from {} folders, {} unread, {} mailboxes to create\n",
        s.source,
        s.enumeration,
        t.messages,
        human(t.bytes),
        t.folders_read,
        t.unseen,
        t.mailboxes_to_create
    ));
    if !s.labels.is_empty() {
        out.push_str("\nlabels (one message can carry several):\n");
        let rows: Vec<Vec<String>> =
            std::iter::once(vec!["label".to_owned(), "messages".to_owned()])
                .chain(s.labels.iter().map(|(l, n)| vec![l.clone(), n.to_string()]))
                .collect();
        out.push_str(&table(&rows, &[1]));
    }
    for (i, f) in s
        .folders
        .iter()
        .filter(|f| f.left_out_because.is_some())
        .enumerate()
    {
        if i == 0 {
            out.push_str("\nleft out:\n");
        }
        out.push_str(&format!(
            "  {}: {}\n",
            f.name,
            f.left_out_because.as_deref().unwrap_or_default()
        ));
    }
    if let Some(x) = &s.transfer {
        out.push_str(&format!(
            "\nthis run read {} from the source in {} commands over {} s (and sent {})\n",
            human(x.received_bytes),
            x.commands,
            x.seconds,
            human(x.sent_bytes)
        ));
    }
    if let Some(path) = &s.inventory {
        out.push_str(&format!(
            "inventory kept in {path}; read it with `cmli report`\n"
        ));
    }
    for n in &s.notes {
        out.push_str(&format!("note: {n}\n"));
    }
    out
}

/// A plain text table; the columns listed in `right` are right-aligned.
pub fn table(rows: &[Vec<String>], right: &[usize]) -> String {
    let cols = rows.iter().map(Vec::len).max().unwrap_or(0);
    let widths: Vec<usize> = (0..cols)
        .map(|c| {
            rows.iter()
                .map(|r| r.get(c).map_or(0, |s| s.chars().count()))
                .max()
                .unwrap_or(0)
        })
        .collect();
    let mut out = String::new();
    for (n, row) in rows.iter().enumerate() {
        let mut line = String::new();
        for (c, w) in widths.iter().enumerate() {
            let cell = row.get(c).map(String::as_str).unwrap_or("");
            let pad = w - cell.chars().count();
            if right.contains(&c) {
                line.push_str(&" ".repeat(pad));
                line.push_str(cell);
            } else {
                line.push_str(cell);
                line.push_str(&" ".repeat(pad));
            }
            line.push_str("  ");
        }
        out.push_str(line.trim_end());
        out.push('\n');
        if n == 0 {
            out.push_str(&"-".repeat(widths.iter().sum::<usize>() + 2 * cols.saturating_sub(1)));
            out.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_are_shown_in_binary_units() {
        assert_eq!(human(0), "0 B");
        assert_eq!(human(1023), "1023 B");
        assert_eq!(human(1536), "1.5 KiB");
        assert_eq!(human(26_214_400), "25.0 MiB");
    }

    #[test]
    fn filters_skip_roles_then_apply_includes_and_excludes() {
        let f = Filters {
            include: vec![Regex::new("^Work").unwrap()],
            exclude: vec![Regex::new("Old$").unwrap()],
            skip_roles: vec!["junk".into()],
        };
        assert!(
            f.verdict("Spam", Some(Role::Junk))
                .unwrap()
                .contains("junk")
        );
        assert!(f.verdict("Home", None).unwrap().contains("include"));
        assert!(f.verdict("Work/Old", None).unwrap().contains("exclude"));
        assert_eq!(f.verdict("Work/New", None), None);
    }

    #[test]
    fn a_table_aligns_numbers_on_the_right() {
        let t = table(
            &[
                vec!["a".into(), "n".into()],
                vec!["bb".into(), "7".into()],
                vec!["c".into(), "123".into()],
            ],
            &[1],
        );
        let lines: Vec<&str> = t.lines().collect();
        assert_eq!(lines[2], "bb    7");
        assert_eq!(lines[3], "c   123");
    }
}
