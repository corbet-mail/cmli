// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! The dry run: read the source without writing anything anywhere and report what an import would carry.
//! Bodies are never downloaded; an IMAP source is asked for headers and sizes only, so the survey costs
//! almost none of a provider's download allowance.

use crate::error::{Error, Result};
use crate::imap::{self, Connection, Folder, Role};
use crate::job::{Job, Limits, Source, SourceKind};
use crate::{maildir, mbox};
use regex::Regex;
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::Path;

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

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub struct Survey {
    pub source: String,
    /// How messages are enumerated: `folders`, or `all-mail` for Gmail (labels are metadata of one message).
    pub enumeration: String,
    pub folders: Vec<FolderStat>,
    /// Takeout only: label name to message count.
    pub labels: BTreeMap<String, u64>,
    pub totals: Totals,
    pub notes: Vec<String>,
}

/// Counts the messages of one folder as they pass by.
struct Acc {
    stat: FolderStat,
    seen_ids: HashSet<u64>,
    max_size: Option<u64>,
}

impl Acc {
    fn new(name: &str, role: Option<Role>, max_size: Option<u64>) -> Acc {
        Acc {
            stat: FolderStat {
                name: name.to_owned(),
                role: role.map(|r| r.name().to_owned()),
                ..FolderStat::default()
            },
            seen_ids: HashSet::new(),
            max_size,
        }
    }

    /// `message_id` is the header; `key` tells repeats apart (the server's own message id when it has one, else the header).
    fn add(&mut self, size: u64, seen: bool, message_id: Option<&str>, key: Option<&str>) {
        let s = &mut self.stat;
        s.messages += 1;
        s.bytes += size;
        s.largest = s.largest.max(size);
        if !seen {
            s.unseen += 1;
        }
        if self.max_size.is_some_and(|m| size > m) {
            s.over_size_limit += 1;
        }
        if message_id.is_none() {
            s.without_message_id += 1;
        }
        if let Some(key) = key {
            let mut h = DefaultHasher::new();
            key.hash(&mut h);
            if !self.seen_ids.insert(h.finish()) {
                s.repeated_message_id += 1;
            }
        }
    }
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

/// The same with the connection's patience set by the caller (a test waits milliseconds, not seconds).
pub fn run_with(job: &Job, opts: imap::Options) -> Result<Survey> {
    let mut survey = match job.source.kind {
        SourceKind::Imap => survey_imap(&job.source, &job.limits, opts)?,
        SourceKind::Takeout => survey_takeout(&job.source, &job.limits)?,
        SourceKind::Maildir => survey_maildir(&job.source, &job.limits)?,
    };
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

fn survey_imap(source: &Source, limits: &Limits, opts: imap::Options) -> Result<Survey> {
    let (url, user, password) = (
        source.url.as_deref().unwrap_or_default(),
        source.user.as_deref().unwrap_or_default(),
        source.password.as_ref(),
    );
    let password = password
        .ok_or_else(|| Error::Config("source.password is required".into()))?
        .resolve()?;
    let mut conn = Connection::connect(url, opts)?;
    conn.login(user, source.act_as.as_deref(), &password)?;
    let result = imap_folders(&mut conn, source, limits);
    conn.logout();
    result
}

/// Which folders of an IMAP source an import reads, and why the others are left out.
pub struct Plan {
    pub folders: Vec<Planned>,
    /// Gmail: every message is read once, through All Mail, and its labels are kept.
    pub all_mail: bool,
}

pub struct Planned {
    pub folder: Folder,
    pub why_not: Option<String>,
}

pub fn plan_imap(conn: &mut Connection, source: &Source) -> Result<Plan> {
    let filters = Filters::new(source)?;
    let listed: Vec<Folder> = conn.list()?;
    let all_mail = conn.is_gmail()
        && listed
            .iter()
            .any(|f| f.selectable() && f.role == Some(Role::All));
    let mut folders = Vec::new();
    for f in listed.into_iter().filter(|f| f.selectable()) {
        let mut why_not = filters.verdict(&f.name, f.role);
        if why_not.is_none()
            && all_mail
            && !matches!(f.role, Some(Role::All | Role::Junk | Role::Trash))
        {
            why_not = Some("a label: its messages are read through All Mail".into());
        }
        folders.push(Planned { folder: f, why_not });
    }
    Ok(Plan { folders, all_mail })
}

pub fn imap_folders(conn: &mut Connection, source: &Source, limits: &Limits) -> Result<Survey> {
    let plan = plan_imap(conn, source)?;
    let all_mail = plan.all_mail;
    let mut notes = Vec::new();
    let mut folders = Vec::new();
    for Planned { folder: f, why_not } in plan.folders {
        let selected = conn.examine(&f.name)?;
        let mut acc = Acc::new(&f.name, f.role, limits.max_message_size);
        acc.stat.uidvalidity = Some(selected.uidvalidity);
        acc.stat.imported = why_not.is_none();
        acc.stat.left_out_because = why_not;
        conn.listing(selected.exists, &mut |m| {
            let key = m.gm_msgid.as_deref().or(m.message_id.as_deref());
            acc.add(m.size, m.seen(), m.message_id.as_deref(), key);
        })?;
        folders.push(acc.stat);
    }
    if all_mail {
        notes.push(
            "Gmail: one message under several labels is read once, through All Mail, and filed under every label it has; label folders show membership only"
                .into(),
        );
    }
    Ok(Survey {
        source: "imap".into(),
        enumeration: if all_mail { "all-mail" } else { "folders" }.into(),
        folders,
        labels: BTreeMap::new(),
        totals: Totals::default(),
        notes,
    })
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

fn survey_takeout(source: &Source, limits: &Limits) -> Result<Survey> {
    let root = source.path.as_deref().unwrap_or(Path::new("."));
    let mut files = Vec::new();
    walk(root, &mut files)?;
    let filters = Filters::new(source)?;
    let mut folders = Vec::new();
    let mut labels: BTreeMap<String, u64> = BTreeMap::new();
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
        let mut acc = Acc::new(&name, None, limits.max_message_size);
        let file = fs::File::open(&path)?;
        mbox::scan(std::io::BufReader::new(file), &mut |m| {
            acc.add(
                m.size,
                !m.labels.iter().any(|l| l == "Unread"),
                m.message_id.as_deref(),
                m.message_id.as_deref(),
            );
            for l in &m.labels {
                *labels.entry(l.clone()).or_default() += 1;
            }
        })?;
        let why_not = filters.verdict(&name, None);
        acc.stat.imported = why_not.is_none();
        acc.stat.left_out_because = why_not;
        folders.push(acc.stat);
    }
    if other > 0 {
        notes.push(format!("{other} calendar or contact files are in the tree; this tool imports mail only and leaves them"));
    }
    if folders.is_empty() {
        notes.push("no .mbox file was found under the path".into());
    }
    Ok(Survey {
        source: "takeout".into(),
        enumeration: "mbox files".into(),
        folders,
        labels,
        totals: Totals::default(),
        notes,
    })
}

fn survey_maildir(source: &Source, limits: &Limits) -> Result<Survey> {
    let root = source.path.as_deref().unwrap_or(Path::new("."));
    let filters = Filters::new(source)?;
    let mut folders = Vec::new();
    for f in maildir::folders(root)? {
        let role = (f.name == "INBOX").then_some(Role::Inbox);
        let mut acc = Acc::new(&f.name, role, limits.max_message_size);
        maildir::messages(&f.path, &mut |m| {
            acc.add(
                m.size,
                m.seen,
                m.message_id.as_deref(),
                m.message_id.as_deref(),
            )
        })?;
        let why_not = filters.verdict(&f.name, role);
        acc.stat.imported = why_not.is_none();
        acc.stat.left_out_because = why_not;
        folders.push(acc.stat);
    }
    let mut notes = Vec::new();
    if folders.is_empty() {
        notes.push(
            "no Maildir folder (a directory with cur or new) was found under the path".into(),
        );
    }
    Ok(Survey {
        source: "maildir".into(),
        enumeration: "folders".into(),
        folders,
        labels: BTreeMap::new(),
        totals: Totals::default(),
        notes,
    })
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
    fn the_accumulator_counts_unread_repeated_and_oversize_messages() {
        let mut a = Acc::new("INBOX", Some(Role::Inbox), Some(100));
        a.add(10, true, Some("a"), Some("a"));
        a.add(200, false, Some("b"), Some("b"));
        a.add(20, false, Some("a"), Some("a"));
        a.add(5, true, None, None);
        let s = a.stat;
        assert_eq!((s.messages, s.bytes, s.unseen), (4, 235, 2));
        assert_eq!(
            (
                s.repeated_message_id,
                s.without_message_id,
                s.over_size_limit,
                s.largest
            ),
            (1, 1, 1, 200)
        );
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
