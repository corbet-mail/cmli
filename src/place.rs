// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! `place`: carries the sorter's outcomes out on the JMAP account the inventory was surveyed from. It moves
//! messages between folders and does nothing else: no message is destroyed, no flag changes.
//!
//! * without the confirmation phrase it only shows the plan and the phrase;
//! * only messages that were in or below the folders of `[place] from` at the survey are touched, and only
//!   those folders are taken away from them;
//! * a message whose folders changed since the survey is left alone and counted;
//! * before anything moves, every move is written to a journal (id, folders before, folders after), from which
//!   `--undo` restores the folders;
//! * a change is sent with the state the folders were read at (`ifInState`), so that nothing that changed in
//!   between is overwritten, and every moved message is read back;
//! * a run that was interrupted is finished by the same command again.

use crate::account;
use crate::engine;
use crate::error::{Error, Result};
use crate::inventory::Store;
use crate::jmap::{Client, TargetMailbox};
use crate::job::{Job, SourceKind};
use crate::sorting::Table;
use crate::survey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Write;
use std::path::{Path, PathBuf};

/// How often a batch is read and sent again because the account changed in between.
const ATTEMPTS: usize = 20;

const JOURNAL: &str = "cmli place";

type Folders = BTreeSet<String>;

/// The names a role folder gets when the account has none.
const ROLE_NAMES: &[(&str, &str)] = &[
    ("sent", "Sent Items"),
    ("drafts", "Drafts"),
    ("archive", "Archive"),
    ("trash", "Deleted Items"),
    ("junk", "Junk Mail"),
];

/// How a run proceeds; the defaults are the ones the command uses.
#[derive(Default)]
pub struct Options<'a> {
    /// Messages per change; the server's own limit when none.
    pub batch: Option<usize>,
    /// Called after every batch with the number moved so far. An error stops the run there.
    pub after_batch: Option<&'a mut dyn FnMut(u64) -> Result<()>>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Done {
    pub moved: u64,
    /// Already where they belong.
    pub in_place: u64,
    /// Their folders changed since the survey (or since the move that is undone): left alone.
    pub changed: u64,
    /// No longer in the account.
    pub gone: u64,
    pub folders_created: u64,
}

/// One message and the folders it goes from and to.
#[derive(Debug, Clone)]
struct Move {
    id: String,
    from: Folders,
    to: Folders,
}

/// Where an outcome sends a message.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Spec {
    Role(String),
    Path(Vec<String>),
}

impl Spec {
    fn of(kind: &str, folder: &str) -> Spec {
        match kind {
            "role" => Spec::Role(folder.to_owned()),
            _ if folder == "INBOX" => Spec::Role("inbox".into()),
            _ => Spec::Path(folder.split('/').map(str::to_owned).collect()),
        }
    }

    fn words(&self) -> String {
        match self {
            Spec::Role(r) if r == "inbox" => "INBOX".into(),
            Spec::Role(r) => format!("role {r}"),
            Spec::Path(p) => p.join("/"),
        }
    }
}

/// The folders of the account, as they are now.
struct Tree {
    all: Vec<TargetMailbox>,
    created: u64,
}

impl Tree {
    fn read(client: &Client) -> Result<Tree> {
        Ok(Tree {
            all: client.mailboxes()?,
            created: 0,
        })
    }

    fn child(&self, parent: Option<&str>, name: &str) -> Result<Option<&TargetMailbox>> {
        let here = |m: &&TargetMailbox| m.parent.as_deref() == parent;
        if let Some(m) = self.all.iter().filter(here).find(|m| m.name == name) {
            return Ok(Some(m));
        }
        let lower = name.to_lowercase();
        match self
            .all
            .iter()
            .filter(here)
            .find(|m| m.name.to_lowercase() == lower)
        {
            Some(other) => Err(Error::Refused(format!(
                "the account has a folder `{}` that differs only by case from `{name}`; the server treats them as one",
                other.name
            ))),
            None => Ok(None),
        }
    }

    fn add(
        &mut self,
        client: &Client,
        name: &str,
        parent: Option<&str>,
        role: Option<&str>,
    ) -> Result<String> {
        let id = client.create_mailbox(name, parent, role)?;
        self.all.push(TargetMailbox {
            id: id.clone(),
            name: name.to_owned(),
            parent: parent.map(str::to_owned),
            role: role.map(str::to_owned),
        });
        self.created += 1;
        Ok(id)
    }

    /// The folder of a destination. With a client, what is missing is created, parents first.
    fn find(&mut self, spec: &Spec, create: Option<&Client>) -> Result<Option<String>> {
        match spec {
            Spec::Role(role) => {
                if let Some(m) = self.all.iter().find(|m| m.role.as_deref() == Some(role)) {
                    return Ok(Some(m.id.clone()));
                }
                let Some((_, name)) = ROLE_NAMES.iter().find(|(r, _)| r == role) else {
                    return Err(Error::Refused(format!("the account has no {role} folder")));
                };
                if let Some(m) = self.child(None, name)? {
                    return Ok(Some(m.id.clone()));
                }
                create
                    .map(|c| self.add(c, name, None, Some(role)))
                    .transpose()
            }
            Spec::Path(levels) => {
                let mut parent: Option<String> = None;
                for level in levels {
                    let id = match self.child(parent.as_deref(), level)? {
                        Some(m) => m.id.clone(),
                        None => match create {
                            Some(c) => self.add(c, level, parent.as_deref(), None)?,
                            None => return Ok(None),
                        },
                    };
                    parent = Some(id);
                }
                Ok(parent)
            }
        }
    }

    /// The folders of `[place] from` and everything below them.
    fn scope(&self, from: &[String]) -> Result<Folders> {
        let paths = account::paths(&self.all);
        let inbox: Vec<&String> = self
            .all
            .iter()
            .filter(|m| m.role.as_deref() == Some("inbox"))
            .filter_map(|m| paths[&m.id].first())
            .collect();
        let mut scope = Folders::new();
        for folder in from {
            let mut levels: Vec<String> = folder.split('/').map(str::to_owned).collect();
            if levels[0].eq_ignore_ascii_case("inbox")
                && let Some(name) = inbox.first()
            {
                levels[0] = (*name).clone();
            }
            let below: Vec<&String> = paths
                .iter()
                .filter(|(_, p)| p.starts_with(&levels))
                .map(|(id, _)| id)
                .collect();
            if below.is_empty() {
                return Err(Error::Refused(format!(
                    "the account has no folder `{folder}` (named in [place] from)"
                )));
            }
            scope.extend(below.into_iter().cloned());
        }
        Ok(scope)
    }
}

/// The folders of the given messages as they are now, and the state they were read at.
fn read(client: &Client, ids: &[String]) -> Result<(String, HashMap<String, Folders>)> {
    let (state, list) = client.emails_by_id(ids, &["id", "mailboxIds"])?;
    let now = list
        .iter()
        .filter_map(|e| {
            let folders = e["mailboxIds"]
                .as_object()?
                .iter()
                .filter(|(_, v)| v.as_bool() == Some(true))
                .map(|(k, _)| k.clone())
                .collect();
            Some((e["id"].as_str()?.to_owned(), folders))
        })
        .collect();
    Ok((state, now))
}

fn read_all(client: &Client, ids: &[String]) -> Result<HashMap<String, Folders>> {
    let mut all = HashMap::new();
    for chunk in ids.chunks(client.batch()) {
        all.extend(read(client, chunk)?.1);
    }
    Ok(all)
}

/// Carries the moves out, batch by batch.
fn apply(client: &Client, moves: &[Move], opts: &mut Options, done: &mut Done) -> Result<()> {
    let size = opts.batch.unwrap_or(usize::MAX).min(client.batch()).max(1);
    let mut failed = 0u64;
    for chunk in moves.chunks(size) {
        let ids: Vec<String> = chunk.iter().map(|m| m.id.clone()).collect();
        let mut attempt = 0;
        loop {
            attempt += 1;
            let (state, now) = read(client, &ids)?;
            let mut updates = Vec::new();
            let (mut in_place, mut changed, mut gone) = (0, 0, 0);
            for m in chunk {
                match now.get(&m.id) {
                    None => gone += 1,
                    Some(f) if *f == m.to => in_place += 1,
                    Some(f) if *f == m.from => updates.push((m.id.as_str(), &m.to)),
                    Some(_) => changed += 1,
                }
            }
            let updated = if updates.is_empty() {
                Some(Vec::new())
            } else {
                client.set_mailboxes(&updates, &state)?
            };
            let Some(updated) = updated else {
                if attempt == ATTEMPTS {
                    return Err(Error::Target(
                        "the account changes too fast to move mail safely; run the same command again later".into(),
                    ));
                }
                continue;
            };
            let back = read_all(client, &updated)?;
            let moved = updates
                .iter()
                .filter(|(id, to)| back.get(*id) == Some(*to))
                .count() as u64;
            failed += updates.len() as u64 - moved;
            done.moved += moved;
            done.in_place += in_place;
            done.changed += changed;
            done.gone += gone;
            break;
        }
        if let Some(after) = opts.after_batch.as_mut() {
            after(done.moved)?;
        }
    }
    if failed > 0 {
        return Err(Error::Target(format!(
            "{failed} messages were not moved as asked (refused by the server, or not found there when read back); {} were",
            done.moved
        )));
    }
    Ok(())
}

#[derive(Debug, Serialize, Deserialize)]
struct Head {
    journal: String,
    url: String,
    account: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct Entry {
    id: String,
    before: Folders,
    after: Folders,
    /// The names of the folders before, to make one again that was removed since.
    before_paths: Vec<Vec<String>>,
}

/// A journal as it was read.
struct Journal {
    head: Head,
    entries: Vec<Entry>,
    /// Lines that are not a whole entry. One per interrupted writing is normal: a line that was cut off moved
    /// nothing, since moving starts after the journal is on disk. They are counted and shown, never just skipped.
    unread: u64,
}

fn read_journal(path: &Path) -> Result<Option<Journal>> {
    // as bytes: a line cut inside a character must not make the whole journal unreadable
    let text = match std::fs::read(path) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(Error::Io(format!(
                "cannot read the journal {}: {e}",
                path.display()
            )));
        }
    };
    let bad = || Error::Refused(format!("{} is not a journal of place", path.display()));
    let mut lines = text.split_inclusive('\n').filter(|l| l.ends_with('\n'));
    let Some(first) = lines.next() else {
        return Ok(None);
    };
    let head: Head = serde_json::from_str(first).map_err(|_| bad())?;
    if head.journal != JOURNAL {
        return Err(bad());
    }
    let mut journal = Journal {
        head,
        entries: Vec::new(),
        unread: 0,
    };
    for line in text.split_inclusive('\n').skip(1) {
        match serde_json::from_str(line) {
            Ok(entry) if line.ends_with('\n') => journal.entries.push(entry),
            _ => journal.unread += 1,
        }
    }
    Ok(Some(journal))
}

/// Per message: the folders to restore (those before the first move of the latest chain of moves) and
/// everything that chain left it in. A move that does not start where an earlier one ended begins a new chain:
/// somebody had moved the message since.
fn chains(entries: Vec<Entry>) -> BTreeMap<String, (Entry, Vec<Folders>)> {
    let mut by_id: BTreeMap<String, (Entry, Vec<Folders>)> = BTreeMap::new();
    for e in entries {
        let after = e.after.clone();
        match by_id.get_mut(&e.id) {
            Some((_, afters)) if afters.contains(&e.before) => afters.push(after),
            _ => {
                by_id.insert(e.id.clone(), (e, vec![after]));
            }
        }
    }
    by_id
}

/// Adds the entries that are not the last thing the journal says about their message, and has them on disk before it returns.
fn write_journal(path: &Path, head: Head, entries: Vec<Entry>) -> Result<()> {
    let io = |e: std::io::Error| Error::Io(format!("the journal {}: {e}", path.display()));
    let have = read_journal(path)?;
    if let Some(old) = &have
        && (old.head.url != head.url || old.head.account != head.account)
    {
        return Err(Error::Refused(format!(
            "the journal {} belongs to another account",
            path.display()
        )));
    }
    let mut text = String::new();
    let line = |v: serde_json::Result<String>| v.map_err(|e| Error::Io(e.to_string()));
    let fresh = have.is_none();
    if fresh {
        text.push_str(&line(serde_json::to_string(&head))?);
        text.push('\n');
    } else if std::fs::read(path)
        .map_err(io)?
        .last()
        .is_some_and(|b| *b != b'\n')
    {
        text.push('\n');
    }
    let last: HashMap<String, Entry> = have
        .map(|j| j.entries)
        .unwrap_or_default()
        .into_iter()
        .map(|e| (e.id.clone(), e))
        .collect();
    for e in &entries {
        if last.get(&e.id) != Some(e) {
            text.push_str(&line(serde_json::to_string(e))?);
            text.push('\n');
        }
    }
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(io)?;
    file.write_all(text.as_bytes()).map_err(io)?;
    file.sync_all().map_err(io)?;
    #[cfg(unix)]
    if fresh {
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        std::fs::File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(io)?;
    }
    Ok(())
}

fn digest(lines: impl IntoIterator<Item = String>) -> String {
    let mut hash = Sha256::new();
    for line in lines {
        hash.update(line.as_bytes());
        hash.update(b"\n");
    }
    hash.finalize()
        .iter()
        .take(6)
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn set(folders: &Folders) -> String {
    folders.iter().cloned().collect::<Vec<_>>().join(",")
}

fn jmap_job(job: &Job) -> Result<(String, String)> {
    if job.source.kind != SourceKind::Jmap {
        return Err(Error::Config(
            "place works on a jmap source: survey the account first".into(),
        ));
    }
    Ok((
        job.source.url.clone().unwrap_or_default(),
        job.source.account.clone().unwrap_or_default(),
    ))
}

pub fn default_journal(job: &Job) -> Result<PathBuf> {
    if let Some(path) = job.place.as_ref().and_then(|p| p.journal.clone()) {
        return Ok(path);
    }
    let mut name = job.inventory_path()?.as_os_str().to_owned();
    name.push(".place.journal");
    Ok(PathBuf::from(name))
}

/// Refuses a confirmation that is not the phrase of this plan. Returns whether to carry it out.
fn confirmed(confirm: Option<&str>, phrase: &str, out: &mut dyn Write) -> Result<bool> {
    match confirm {
        None => {
            writeln!(
                out,
                "\nnothing was changed. To carry it out, run the same command with --confirm \"{phrase}\""
            )?;
            Ok(false)
        }
        Some(c) if c == phrase => Ok(true),
        Some(_) => Err(Error::Refused(
            "the confirmation is not the phrase of this plan: nothing was changed (run without --confirm to see it)".into(),
        )),
    }
}

fn summary(done: &Done, out: &mut dyn Write) -> Result<()> {
    writeln!(
        out,
        "moved {} messages; {} were in place already, {} changed folders since and were left alone, {} are gone; {} folders created",
        done.moved, done.in_place, done.changed, done.gone, done.folders_created
    )?;
    Ok(())
}

/// Shows, and with the phrase carries out, the outcomes of the inventory on the account.
pub fn run(
    job: &Job,
    confirm: Option<&str>,
    mut opts: Options,
    out: &mut dyn Write,
) -> Result<Option<Done>> {
    let (url, account_name) = jmap_job(job)?;
    let from = job
        .place
        .as_ref()
        .map(|p| p.from.clone())
        .filter(|f| !f.is_empty())
        .ok_or_else(|| {
            Error::Config("place needs `[place] from = [folders]` in the job file".into())
        })?;
    let sorting = job.sorting()?;
    let table = Table::load(&sorting.table, &sorting.addresses)?;
    let store = Store::open_existing(job.inventory_path()?)?;
    if store.meta("identity")?.as_deref() != Some(survey::identity(&job.source).as_str()) {
        return Err(Error::Refused(
            "the inventory was surveyed from another source than this job names".into(),
        ));
    }
    engine::check_outcomes(&store, &table)?;
    let outcomes: Vec<(String, Folders, Spec)> = {
        let sql = |e: rusqlite::Error| Error::Io(format!("the inventory: {e}"));
        let mut st = store
            .db()
            .prepare(
                "SELECT j.id, j.mailboxes, o.kind, o.folder FROM jmap j JOIN outcomes o ON o.message = j.message
                 WHERE o.kind IN ('to', 'role') ORDER BY j.id",
            )
            .map_err(sql)?;
        let rows = st
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                ))
            })
            .map_err(sql)?;
        rows.map(|r| {
            r.map(|(id, folders, kind, folder)| {
                (
                    id,
                    folders.split(',').map(str::to_owned).collect(),
                    Spec::of(&kind, &folder),
                )
            })
        })
        .collect::<std::result::Result<_, _>>()
        .map_err(sql)?
    };

    let client = account::connect(&job.source)?;
    let mut tree = Tree::read(&client)?;
    let scope = tree.scope(&from)?;
    let mut targets: BTreeMap<Spec, Option<String>> = BTreeMap::new();
    let mut done = Done::default();
    let mut outside = 0u64;
    // what the inventory alone says has to move: the same after an interruption, so the phrase is too
    let mut planned: Vec<(String, Folders, Spec)> = Vec::new();
    for (id, before, spec) in outcomes {
        if before.is_disjoint(&scope) {
            outside += 1;
            continue;
        }
        if !targets.contains_key(&spec) {
            let found = tree.find(&spec, None)?;
            targets.insert(spec.clone(), found);
        }
        let stays: Folders = before.difference(&scope).cloned().collect();
        let already = targets[&spec].as_ref().is_some_and(|t| {
            let mut after = stays.clone();
            after.insert(t.clone());
            after == before
        });
        if already {
            done.in_place += 1;
        } else {
            planned.push((id, before, spec));
        }
    }
    let phrase = format!(
        "place {} messages of {account_name} ({})",
        planned.len(),
        digest(
            [url.clone(), account_name.clone(), table.hash.clone()]
                .into_iter()
                .chain(
                    planned
                        .iter()
                        .map(|(id, before, spec)| format!("{id} {} {spec:?}", set(before)))
                )
        )
    );

    // what the account says now
    let ids: Vec<String> = planned.iter().map(|p| p.0.clone()).collect();
    let now = read_all(&client, &ids)?;
    let after = |before: &Folders, target: &str| {
        let mut after: Folders = before.difference(&scope).cloned().collect();
        after.insert(target.to_owned());
        after
    };
    let mut todo: Vec<(String, Folders, Spec)> = Vec::new();
    for (id, before, spec) in planned {
        match now.get(&id) {
            None => done.gone += 1,
            Some(f) if *f == before => todo.push((id, before, spec)),
            Some(f)
                if targets[&spec]
                    .as_ref()
                    .is_some_and(|t| *f == after(&before, t)) =>
            {
                done.in_place += 1;
            }
            Some(_) => done.changed += 1,
        }
    }

    let mut per_target: BTreeMap<&Spec, u64> = BTreeMap::new();
    for (_, _, spec) in &todo {
        *per_target.entry(spec).or_default() += 1;
    }
    writeln!(out, "to move in the account {account_name}:")?;
    for (spec, n) in &per_target {
        let new = if targets[*spec].is_none() {
            " (to be created)"
        } else {
            ""
        };
        writeln!(out, "  {n:>8}  {}{new}", spec.words())?;
    }
    writeln!(
        out,
        "{} to move; {} in place already, {} changed folders since the survey (left alone), {} gone, {outside} outside [place] from",
        todo.len(),
        done.in_place,
        done.changed,
        done.gone
    )?;
    if !confirmed(confirm, &phrase, out)? {
        return Ok(None);
    }

    let mut moves = Vec::with_capacity(todo.len());
    for (id, before, spec) in todo {
        let target = match &targets[&spec] {
            Some(t) => t.clone(),
            None => {
                let made = tree
                    .find(&spec, Some(&client))?
                    .ok_or_else(|| Error::Target("a folder could not be created".into()))?;
                targets.insert(spec.clone(), Some(made.clone()));
                made
            }
        };
        moves.push(Move {
            to: after(&before, &target),
            from: before,
            id,
        });
    }
    done.folders_created = tree.created;
    if !moves.is_empty() {
        let paths = account::paths(&tree.all);
        let journal = default_journal(job)?;
        write_journal(
            &journal,
            Head {
                journal: JOURNAL.into(),
                url,
                account: account_name,
            },
            moves
                .iter()
                .map(|m| Entry {
                    id: m.id.clone(),
                    before: m.from.clone(),
                    after: m.to.clone(),
                    before_paths: m
                        .from
                        .iter()
                        .filter_map(|f| paths.get(f).cloned())
                        .collect(),
                })
                .collect(),
        )?;
        writeln!(out, "journal: {}", journal.display())?;
        apply(&client, &moves, &mut opts, &mut done)?;
    }
    summary(&done, out)?;
    Ok(Some(done))
}

/// Shows, and with the phrase carries out, the way back: every message of the journal that is still where
/// `place` put it goes back into the folders it was in before.
pub fn undo(
    job: &Job,
    journal: &Path,
    confirm: Option<&str>,
    mut opts: Options,
    out: &mut dyn Write,
) -> Result<Option<Done>> {
    let (url, account_name) = jmap_job(job)?;
    let Some(Journal {
        head,
        entries,
        unread,
    }) = read_journal(journal)?
    else {
        return Err(Error::Refused(format!(
            "there is no journal at {}",
            journal.display()
        )));
    };
    if head.url != url || head.account != account_name {
        return Err(Error::Refused(
            "the journal belongs to another account than this job names".into(),
        ));
    }
    let by_id = chains(entries);
    let phrase = format!(
        "undo {} messages of {account_name} ({})",
        by_id.len(),
        digest(by_id.values().map(|(e, afters)| format!(
            "{} {} {}",
            e.id,
            set(&e.before),
            afters.iter().map(set).collect::<Vec<_>>().join(";")
        )))
    );
    let client = account::connect(&job.source)?;
    let mut tree = Tree::read(&client)?;
    let ids: Vec<String> = by_id.keys().cloned().collect();
    let now = read_all(&client, &ids)?;
    let mut done = Done::default();
    let mut todo: Vec<(Entry, Folders)> = Vec::new();
    for (id, (entry, afters)) in by_id {
        match now.get(&id) {
            None => done.gone += 1,
            Some(f) if *f == entry.before => done.in_place += 1,
            Some(f) if afters.contains(f) => todo.push((entry, f.clone())),
            Some(_) => done.changed += 1,
        }
    }
    writeln!(
        out,
        "{} to move back in the account {account_name}; {} in place already, {} changed folders since (left alone), {} gone",
        todo.len(),
        done.in_place,
        done.changed,
        done.gone
    )?;
    unread_notice(unread, out)?;
    if !confirmed(confirm, &phrase, out)? {
        return Ok(None);
    }
    let existing: Folders = tree.all.iter().map(|m| m.id.clone()).collect();
    let mut moves = Vec::with_capacity(todo.len());
    for (entry, from) in todo {
        let to = if entry.before.is_subset(&existing) {
            entry.before
        } else {
            // a folder was removed since: it is made again under its old name
            let mut to = Folders::new();
            for path in entry.before_paths {
                to.extend(tree.find(&Spec::Path(path), Some(&client))?);
            }
            to
        };
        moves.push(Move {
            id: entry.id,
            from,
            to,
        });
    }
    done.folders_created = tree.created;
    apply(&client, &moves, &mut opts, &mut done)?;
    summary(&done, out)?;
    unread_notice(unread, out)?;
    Ok(Some(done))
}

/// Says how much of the journal could not be used.
fn unread_notice(unread: u64, out: &mut dyn Write) -> Result<()> {
    if unread > 0 {
        writeln!(
            out,
            "notice: {unread} lines of the journal could not be read and are not undone (one cut line per interrupted run is normal)"
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: &str) -> Entry {
        Entry {
            id: id.into(),
            before: ["a".into()].into(),
            after: ["b".into()].into(),
            before_paths: vec![vec!["Old".into()]],
        }
    }

    fn head(account: &str) -> Head {
        Head {
            journal: JOURNAL.into(),
            url: "u".into(),
            account: account.into(),
        }
    }

    #[test]
    fn a_journal_grows_without_repeats_survives_a_cut_line_and_keeps_to_its_account() {
        let dir = std::env::temp_dir().join(format!("cmli-journal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("j");
        assert!(read_journal(&path).unwrap().is_none());
        write_journal(&path, head("a"), vec![entry("1")]).unwrap();
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        file.write_all(b"{\"id\":\"9\",\"bef").unwrap();
        drop(file);
        write_journal(&path, head("a"), vec![entry("1"), entry("2")]).unwrap();
        let journal = read_journal(&path).unwrap().unwrap();
        assert_eq!(journal.entries, [entry("1"), entry("2")]);
        assert_eq!(journal.unread, 1, "the cut line is counted");
        // a damaged line, and one cut inside a character at the end
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        file.write_all(b"not an entry\n{\"id\":\"\xc3").unwrap();
        drop(file);
        let journal = read_journal(&path).unwrap().unwrap();
        assert_eq!((journal.entries.len(), journal.unread), (2, 3));
        assert!(write_journal(&path, head("other"), vec![entry("3")]).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        std::fs::write(&path, "something else\n").unwrap();
        assert!(read_journal(&path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_way_back_leads_to_before_the_latest_chain_of_moves() {
        let step = |before: &str, after: &str| Entry {
            id: "1".into(),
            before: [before.to_owned()].into(),
            after: [after.to_owned()].into(),
            before_paths: vec![],
        };
        let back = |entries: Vec<Entry>| chains(entries)["1"].0.before.clone();
        // moved on by a second place: back to the start
        assert_eq!(
            back(vec![step("a", "b"), step("b", "c")]),
            ["a".to_owned()].into()
        );
        // somebody moved it in between: back to where the later place found it
        assert_eq!(
            back(vec![step("a", "b"), step("x", "b")]),
            ["x".to_owned()].into()
        );
    }

    #[test]
    fn an_outcome_names_a_folder_of_the_account() {
        assert_eq!(Spec::of("to", "INBOX"), Spec::Role("inbox".into()));
        assert_eq!(Spec::of("role", "sent"), Spec::Role("sent".into()));
        assert_eq!(Spec::of("to", "a/b").words(), "a/b");
    }
}
