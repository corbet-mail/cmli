// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! `place`: carries the sorter's outcomes out on the JMAP account the inventory was surveyed from. Within that
//! account it moves messages between folders and nothing else: no message is destroyed, no flag changes. A
//! message that belongs to another account of the same server is copied there, proven and only then removed
//! where it was (see `transfer`).
//!
//! * without the confirmation phrase it only shows the plan and the phrase;
//! * only messages that were in or below the folders of `[place] from` at the survey are touched, and only
//!   those folders are taken away from them;
//! * every run surveys what is new and sorts before it plans; the phrase belongs to the job and the table, not
//!   to the list of messages, so new mail and a restart need no new one and a changed table does;
//! * a message the owner took back from where it was put stays there: a line in the journal says which moves
//!   are done;
//! * a message is followed by the id of its content when the server gives it another id;
//! * a message whose folders changed since the survey is left alone and counted;
//! * at the end every message handled is looked for again, and the run fails when one is in no folder;
//! * a message that goes to another account is also left alone when it is in a folder outside `[place] from`,
//!   since leaving the account would take it out of that folder too;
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
use crate::sorting;
use crate::sorting::Table;
use crate::survey;
use crate::transfer::{self, Expected, Mover, Step, Transfer, Wanted};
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

/// The folders one account may hold when the job names no limit: what the server allows by default.
const MAILBOXES: u64 = 250;

/// What is called at a point where a run can be cut off.
pub type Stop<'a> = dyn FnMut(&str) -> Result<()> + 'a;

/// How a run proceeds; the defaults are the ones the command uses.
#[derive(Default)]
pub struct Options<'a> {
    /// Messages per change; the server's own limit when none.
    pub batch: Option<usize>,
    /// Called after every batch with the number moved so far. An error stops the run there.
    pub after_batch: Option<&'a mut dyn FnMut(u64) -> Result<()>>,
    /// Called at every point of a transfer into another account where a run can be cut off, with the name of
    /// the point. An error stops the run there.
    pub step: Option<&'a mut Stop<'a>>,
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
    /// The other account holds the same email elsewhere already: the original stays.
    pub held: u64,
    /// The owner had taken it back from where `place` had put it: left alone.
    pub put_back: u64,
}

/// One message and the folders it goes from and to.
#[derive(Debug, Clone)]
struct Move {
    id: String,
    blob: String,
    from: Folders,
    to: Folders,
}

impl Move {
    /// What the journal names the message by.
    fn key(&self) -> &str {
        if self.blob.is_empty() {
            &self.id
        } else {
            &self.blob
        }
    }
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
            may_add: true,
            may_remove: true,
            may_create_child: true,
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

/// Carries the moves out, batch by batch. `renamed` hears of the moves whose message has another id now,
/// before they are carried out.
fn apply(
    client: &Client,
    moves: &mut [Move],
    opts: &mut Options,
    done: &mut Done,
    renamed: &mut dyn FnMut(&[Move]) -> Result<()>,
    moved: &mut dyn FnMut(Vec<String>) -> Result<()>,
    arrived: &mut Vec<Expected>,
) -> Result<()> {
    let size = opts.batch.unwrap_or(usize::MAX).min(client.batch()).max(1);
    let mut refused: Vec<String> = Vec::new();
    let mut index: Option<HashMap<String, String>> = None;
    for chunk in moves.chunks_mut(size) {
        let mut attempt = 0;
        loop {
            attempt += 1;
            let ids: Vec<String> = chunk.iter().map(|m| m.id.clone()).collect();
            let (state, mut now) = read(client, &ids)?;
            // a message that was in no folder: the folders are listed again right before it is filed
            if chunk.iter().any(|m| m.from.is_empty()) {
                let there: BTreeSet<String> =
                    client.mailboxes()?.into_iter().map(|m| m.id).collect();
                for m in chunk.iter().filter(|m| m.from.is_empty()) {
                    if let Some(folders) = now.get_mut(&m.id) {
                        folders.retain(|f| there.contains(f));
                    }
                }
            }
            // another id now: found again by its content
            if chunk.iter().any(|m| !now.contains_key(&m.id)) && attempt < ATTEMPTS {
                let index = match &index {
                    Some(i) => i,
                    None => index.insert(transfer::by_blob(client)?),
                };
                let mut other = Vec::new();
                for m in chunk.iter_mut().filter(|m| !now.contains_key(&m.id)) {
                    if let Some(id) = index.get(&m.blob).filter(|id| **id != m.id) {
                        m.id = id.clone();
                        other.push(m.clone());
                    }
                }
                if !other.is_empty() {
                    renamed(&other)?;
                    continue;
                }
            }
            let mut updates = Vec::new();
            let mut there = Vec::new();
            let (mut in_place, mut changed, mut gone) = (0, 0, 0);
            for m in chunk.iter() {
                match now.get(&m.id) {
                    None => gone += 1,
                    Some(f) if *f == m.to => {
                        in_place += 1;
                        there.push(m);
                    }
                    Some(f) if *f == m.from => updates.push((m.id.as_str(), &m.to)),
                    Some(_) => changed += 1,
                }
            }
            let updated = if updates.is_empty() {
                Some(Default::default())
            } else {
                client.set_mailboxes(&updates, &state)?
            };
            let Some(updated) = updated else {
                if attempt >= ATTEMPTS {
                    return Err(Error::Target(
                        "the account changes too fast to move mail safely; run the same command again later".into(),
                    ));
                }
                // the state moved: an id may have changed with it
                index = None;
                continue;
            };
            refused.extend(
                updated
                    .refused
                    .iter()
                    .map(|(id, why)| format!("{id}: {why}")),
            );
            // accepted: the check at the end looks where it is
            for m in chunk.iter() {
                if updated.changed.contains(&m.id) || there.iter().any(|t| t.id == m.id) {
                    arrived.push(Expected {
                        account: String::new(),
                        id: m.id.clone(),
                        blob: m.blob.clone(),
                    });
                }
            }
            // read back, and only then written down as done
            let sent: Vec<&Move> = chunk
                .iter()
                .filter(|m| updated.changed.contains(&m.id))
                .collect();
            let ids: Vec<String> = sent.iter().map(|m| m.id.clone()).collect();
            let back = read(client, &ids)?.1;
            let done_now: Vec<String> = sent
                .iter()
                .filter(|m| back.get(&m.id) == Some(&m.to))
                .copied()
                .chain(there.iter().copied())
                .map(|m| m.key().to_owned())
                .collect();
            if !done_now.is_empty() {
                moved(done_now)?;
            }
            done.moved += updated.changed.len() as u64;
            done.in_place += in_place;
            done.changed += changed;
            done.gone += gone;
            break;
        }
        if let Some(after) = opts.after_batch.as_mut() {
            after(done.moved)?;
        }
    }
    if !refused.is_empty() {
        let shown = refused.iter().take(10).cloned().collect::<Vec<_>>();
        return Err(Error::Target(format!(
            "{} messages were not moved, the server refused them (by id: {}); {} were moved",
            refused.len(),
            shown.join(", "),
            done.moved
        )));
    }
    Ok(())
}

/// Looks for every message that was handled, in a fresh listing: it lies in a folder of its account.
fn check_arrived(accounts: &BTreeMap<String, Client>, arrived: &[Expected]) -> Result<()> {
    let mut lost: Vec<&str> = Vec::new();
    for (name, client) in accounts {
        let its: Vec<&Expected> = arrived.iter().filter(|e| &e.account == name).collect();
        if its.is_empty() {
            continue;
        }
        let ids: Vec<String> = its.iter().map(|e| e.id.clone()).collect();
        let now = read_all(client, &ids)?;
        let tree: BTreeSet<String> = client.mailboxes()?.into_iter().map(|m| m.id).collect();
        let lies = |f: &Folders| f.iter().any(|f| tree.contains(f));
        let mut away: Vec<&Expected> = Vec::new();
        for e in its {
            match now.get(&e.id) {
                Some(f) if lies(f) => {}
                _ => away.push(e),
            }
        }
        if away.is_empty() {
            continue;
        }
        // the server gives ids anew after much mail has moved: ask again by content
        let index = transfer::by_blob(client)?;
        let ids: Vec<String> = away
            .iter()
            .filter_map(|e| index.get(&e.blob).cloned())
            .collect();
        let now = read_all(client, &ids)?;
        lost.extend(
            away.iter()
                .filter(|e| {
                    !index
                        .get(&e.blob)
                        .and_then(|id| now.get(id))
                        .is_some_and(lies)
                })
                .map(|e| e.id.as_str()),
        );
    }
    if !lost.is_empty() {
        return Err(Error::Target(format!(
            "{} of the messages handled are not in a folder of their account (by id: {}): survey again to see them",
            lost.len(),
            lost.iter().take(10).copied().collect::<Vec<_>>().join(", ")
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
    /// The id of the message's content: it stays when the message gets another id.
    #[serde(default)]
    blob: String,
    before: Folders,
    after: Folders,
    /// The names of the folders before, to make one again that was removed since.
    before_paths: Vec<Vec<String>>,
    /// The first move after a way back: it begins a new chain.
    #[serde(skip)]
    fresh: bool,
}

impl Entry {
    fn key(&self) -> &str {
        if self.blob.is_empty() {
            &self.id
        } else {
            &self.blob
        }
    }
}

/// The line a way back leaves: the chains of these messages have ended.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ended {
    ended: Vec<String>,
}

/// The line that follows a batch once it was read back: these moves are done. Only a move that is done counts
/// as taken back by the owner when the message is found elsewhere later.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Moved {
    moved: Vec<String>,
}

/// A journal as it was read.
struct Journal {
    head: Head,
    entries: Vec<Entry>,
    /// Messages whose chain has ended and that were not moved since.
    ended: BTreeSet<String>,
    /// Per message: where `place` last moved it, as far as that is known to be done.
    placed: BTreeMap<String, Folders>,
    /// Per message: the folders of its last entry that has no line saying it is done.
    open: BTreeMap<String, Folders>,
    /// The lines about transfers into other accounts.
    steps: Vec<Step>,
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
        ended: BTreeSet::new(),
        placed: BTreeMap::new(),
        open: BTreeMap::new(),
        steps: Vec::new(),
        unread: 0,
    };
    for line in text.split_inclusive('\n').skip(1) {
        // a line that parses whole counts also without its newline: a cut object never does
        if let Ok(mut entry) = serde_json::from_str::<Entry>(line) {
            entry.fresh = journal.ended.remove(entry.key());
            journal
                .open
                .insert(entry.key().to_owned(), entry.after.clone());
            journal.entries.push(entry);
        } else if let Ok(end) = serde_json::from_str::<Ended>(line) {
            for key in &end.ended {
                journal.placed.remove(key);
                journal.open.remove(key);
            }
            journal.ended.extend(end.ended);
        } else if let Ok(done) = serde_json::from_str::<Moved>(line) {
            for key in done.moved {
                if let Some(after) = journal.open.remove(&key) {
                    journal.placed.insert(key, after);
                }
            }
        } else if let Ok(step) = serde_json::from_str(line) {
            journal.steps.push(step);
        } else {
            journal.unread += 1;
        }
    }
    Ok(Some(journal))
}

/// Per message: the folders to restore (those before the first move of the latest chain of moves) and
/// everything that chain left it in. A move that does not start where an earlier one ended begins a new chain:
/// somebody had moved the message since.
fn chains(entries: Vec<Entry>) -> BTreeMap<String, (Entry, Vec<Folders>)> {
    let mut by_key: BTreeMap<String, (Entry, Vec<Folders>)> = BTreeMap::new();
    for e in entries {
        let after = e.after.clone();
        let key = e.key().to_owned();
        match by_key.get_mut(&key) {
            Some((first, afters)) if !e.fresh && afters.contains(&e.before) => {
                first.id = e.id;
                afters.push(after);
            }
            _ => {
                by_key.insert(key, (e, vec![after]));
            }
        }
    }
    by_key
}

/// Adds lines to the journal, which is made with its head line first, and has them on disk before it returns.
fn append(path: &Path, head: &Head, lines: &[String]) -> Result<()> {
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
    let fresh = have.is_none();
    if fresh {
        text.push_str(&json_line(head)?);
        // a file without a whole first line: the cut beginning of this very line is started anew, all else refused
        if let Ok(old) = std::fs::read(path) {
            if !text.as_bytes().starts_with(&old) {
                return Err(Error::Refused(format!(
                    "{} is not a journal of place",
                    path.display()
                )));
            }
            std::fs::remove_file(path).map_err(io)?;
        }
    } else if std::fs::read(path)
        .map_err(io)?
        .last()
        .is_some_and(|b| *b != b'\n')
    {
        text.push('\n');
    }
    for line in lines {
        text.push_str(line);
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

fn json_line(value: &impl Serialize) -> Result<String> {
    let mut line = serde_json::to_string(value).map_err(|e| Error::Io(e.to_string()))?;
    line.push('\n');
    Ok(line)
}

/// Adds the entries that are not the last thing the journal says about their message.
fn write_journal(path: &Path, head: &Head, entries: Vec<Entry>) -> Result<()> {
    let (before, ended) = read_journal(path)?
        .map(|j| (j.entries, j.ended))
        .unwrap_or_default();
    let last: HashMap<String, Entry> = before
        .into_iter()
        .map(|mut e| {
            e.fresh = false;
            (e.key().to_owned(), e)
        })
        .collect();
    let lines = entries
        .iter()
        .filter(|e| ended.contains(e.key()) || last.get(e.key()) != Some(*e))
        .map(json_line)
        .collect::<Result<Vec<_>>>()?;
    append(path, head, &lines)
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
    if done.held > 0 {
        writeln!(
            out,
            "{} messages are in the other account already, in another folder or for another copy: the original stays",
            done.held
        )?;
    }
    Ok(())
}

/// One message of the plan.
struct Planned {
    id: String,
    blob: String,
    before: Folders,
    account: String,
    spec: Spec,
    size: u64,
}

struct Outcome {
    id: String,
    blob: String,
    before: Folders,
    kind: String,
    row: Option<i64>,
    target: String,
    folder: String,
    size: u64,
}

fn outcomes(store: &Store) -> Result<Vec<Outcome>> {
    let sql = |e: rusqlite::Error| Error::Io(format!("the inventory: {e}"));
    let mut st = store
        .db()
        .prepare(
            "SELECT j.id, j.mailboxes, o.kind, o.row, o.target, o.folder, m.size, COALESCE(j.blob, '')
             FROM jmap j JOIN outcomes o ON o.message = j.message JOIN messages m ON m.id = j.message
             WHERE o.kind IN ('to', 'role') ORDER BY j.id",
        )
        .map_err(sql)?;
    let rows = st
        .query_map([], |r| {
            Ok(Outcome {
                id: r.get(0)?,
                before: r
                    .get::<_, String>(1)?
                    .split(',')
                    .filter(|f| !f.is_empty())
                    .map(str::to_owned)
                    .collect(),
                blob: r.get(7)?,
                kind: r.get(2)?,
                row: r.get(3)?,
                target: r.get(4)?,
                folder: r.get(5)?,
                size: r.get::<_, i64>(6)? as u64,
            })
        })
        .map_err(sql)?;
    rows.collect::<std::result::Result<_, _>>().map_err(sql)
}

impl Tree {
    /// The folders a destination lacks, as paths from the top, and the deepest folder above them that is there.
    fn missing(&mut self, spec: &Spec) -> Result<(Option<&TargetMailbox>, Vec<String>)> {
        let levels = match spec {
            Spec::Role(role) => {
                if self.find(spec, None)?.is_some() {
                    return Ok((None, Vec::new()));
                }
                let name = ROLE_NAMES.iter().find(|(r, _)| r == role).map(|x| x.1);
                return Ok((None, name.map(str::to_owned).into_iter().collect()));
            }
            Spec::Path(levels) => levels,
        };
        let mut parent: Option<String> = None;
        let mut depth = 0;
        for level in levels {
            match self.child(parent.as_deref(), level)? {
                Some(m) => parent = Some(m.id.clone()),
                None => break,
            }
            depth += 1;
        }
        let new = (depth..levels.len())
            .map(|n| levels[..=n].join("/"))
            .collect();
        let above = self.all.iter().find(|m| Some(&m.id) == parent.as_ref());
        Ok((above, new))
    }
}

/// The accounts of the run as clients of the one session.
fn clients<'a>(
    source: &Client,
    source_name: &str,
    names: impl IntoIterator<Item = &'a str>,
) -> Result<BTreeMap<String, Client>> {
    let mut all = BTreeMap::from([(source_name.to_owned(), source.clone())]);
    for name in names {
        if !all.contains_key(name) {
            all.insert(name.to_owned(), source.for_account(name)?);
        }
    }
    Ok(all)
}

/// Writes transfer steps to the journal.
fn writer<'a>(path: &'a Path, head: &'a Head) -> impl FnMut(&[Step]) -> Result<()> + 'a {
    move |steps| {
        let lines = steps.iter().map(json_line).collect::<Result<Vec<_>>>()?;
        append(path, head, &lines)
    }
}

fn stopper<'a, 'b>(
    step: &'a mut Option<&'b mut Stop<'b>>,
) -> impl FnMut(&str) -> Result<()> + use<'a, 'b> {
    move |at| step.as_mut().map_or(Ok(()), |f| f(at))
}

fn add_counts(done: &mut Done, counts: &transfer::Counts) {
    done.moved += counts.moved;
    done.changed += counts.changed;
    done.gone += counts.gone;
    done.held += counts.held;
}

fn not_moved(failed: u64, moved: u64) -> Result<()> {
    if failed > 0 {
        return Err(Error::Target(format!(
            "{failed} messages did not pass the proof or were refused by the server, and stay where they were; {moved} were moved"
        )));
    }
    Ok(())
}

/// Writes into the inventory which services have a folder in the accounts the table files into. Call it before
/// sorting and again after folders are made; `source` is a client of any account of the session, the one an
/// unnamed target account stands for.
pub fn record_found(store: &mut Store, table: &Table, source: &Client) -> Result<()> {
    let mut accounts: Vec<(&str, Client)> = Vec::new();
    for (name, _) in table.accounts() {
        accounts.push((name, source.for_account(name)?));
    }
    if accounts.is_empty() {
        accounts.push(("", source.clone()));
    }
    let mut there: Vec<(&str, String)> = Vec::new();
    for (name, client) in &accounts {
        let paths = account::paths(&client.mailboxes()?);
        there.extend(paths.into_values().map(|parts| (*name, parts.join("/"))));
    }
    sorting::record_folders(store, table, there.iter().map(|(a, p)| (*a, p.as_str())))
}

/// Shows, and with the phrase carries out, the outcomes of the inventory on the account.
pub fn run(
    job: &Job,
    confirm: Option<&str>,
    opts: Options,
    out: &mut dyn Write,
) -> Result<Option<Done>> {
    carry_out(job, confirm, opts, out).map_err(|e| e.without(&job.used_forms()))
}

fn carry_out(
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
    let table = Table::for_job(sorting)?;
    // what is new since the last time, then the table: nothing decided earlier is carried out
    survey::run(job)?;
    let mut store = Store::open_existing_rw(job.inventory_path()?)?;
    let source = account::connect(job)?;
    record_found(&mut store, &table, &source)?;
    sorting::record(&mut store, &table, &job.sort_limits())?;
    engine::check_outcomes(&store, &table)?;
    let outcomes = outcomes(&store)?;

    let journal = default_journal(job)?;
    let head = Head {
        journal: JOURNAL.into(),
        url: url.clone(),
        account: account_name.clone(),
    };
    let (mut transfers, mut placed, unsettled) = match read_journal(&journal)? {
        Some(j) if j.head.url != head.url || j.head.account != head.account => {
            return Err(Error::Refused(format!(
                "the journal {} belongs to another account",
                journal.display()
            )));
        }
        Some(j) => (transfer::replay(j.steps), j.placed, j.open),
        None => Default::default(),
    };
    // a batch that was cut off between the move and its line: what lies where it was to go is done
    let mut settled: Vec<String> = Vec::new();
    if !unsettled.is_empty() {
        for (key, folders) in lying(&store)? {
            if unsettled.get(&key) == Some(&folders) {
                placed.insert(key.clone(), folders);
                settled.push(key);
            }
        }
    }
    // every account the table may file into is in the session, used by this plan or not
    let names: Vec<&str> = table
        .accounts()
        .iter()
        .map(|a| a.0)
        .chain(
            transfers
                .values()
                .flat_map(|t| [t.intent.from.as_str(), t.intent.to.as_str()]),
        )
        .collect();
    let accounts = clients(&source, &account_name, names)?;
    transfer::follow(&accounts, &mut transfers)?;

    let open: Vec<&Transfer> = transfers.values().filter(|t| t.done.is_none()).collect();
    if open.iter().any(|t| t.intent.undo_of.is_some()) {
        return Err(Error::Refused(
            "an undo was interrupted: finish it first, with the same command with --undo".into(),
        ));
    }

    let mut trees: BTreeMap<String, Tree> = BTreeMap::new();
    trees.insert(account_name.clone(), Tree::read(&source)?);
    let scope = trees[&account_name].scope(&from)?;

    let mut targets: BTreeMap<(String, Spec), Option<String>> = BTreeMap::new();
    let mut done = Done::default();
    let (mut outside, mut elsewhere) = (0u64, 0u64);
    let mut arrived: Vec<Expected> = Vec::new();
    // messages that went to another account: one that is here again was brought back
    let sent_away: BTreeSet<String> = carried_over(&transfers)
        .iter()
        .filter(|t| !t.intent.blob.is_empty())
        .map(|t| t.intent.blob.clone())
        .collect();
    let mut planned: Vec<Planned> = Vec::new();
    for o in outcomes {
        // one that is in no folder goes where the table says
        if !o.before.is_empty() && o.before.is_disjoint(&scope) {
            outside += 1;
            continue;
        }
        let account = match o.kind.as_str() {
            "role" => o
                .row
                .and_then(|r| table.rows.get(usize::try_from(r - 1).ok()?))
                .and_then(|r| r.account.as_deref()),
            _ => table.account_of(&o.target),
        }
        .unwrap_or(&account_name)
        .to_owned();
        if account != account_name && !o.before.is_subset(&scope) {
            elsewhere += 1;
            continue;
        }
        if !trees.contains_key(&account) {
            trees.insert(account.clone(), Tree::read(&accounts[&account])?);
        }
        let spec = Spec::of(&o.kind, &o.folder);
        let key = (account.clone(), spec.clone());
        if !targets.contains_key(&key) {
            let found = trees
                .get_mut(&account)
                .expect("read above")
                .find(&spec, None)?;
            targets.insert(key.clone(), found);
        }
        let already = account == account_name
            && !o.before.is_empty()
            && targets[&key].as_ref().is_some_and(|t| {
                let mut after: Folders = o.before.difference(&scope).cloned().collect();
                after.insert(t.clone());
                after == o.before
            });
        if already {
            done.in_place += 1;
            arrived.push(Expected {
                account,
                id: o.id,
                blob: o.blob,
            });
        } else {
            // the owner took it from where `place` had put it: their choice stands
            let key = if o.blob.is_empty() { &o.id } else { &o.blob };
            if placed.get(key).is_some_and(|to| *to != o.before) || sent_away.contains(key) {
                done.put_back += 1;
                continue;
            }
            planned.push(Planned {
                blob: o.blob,
                id: o.id,
                before: o.before,
                account,
                spec,
                size: o.size,
            });
        }
    }
    // what the owner approves is the table and where it is applied
    let mut folders = from.clone();
    folders.sort();
    let phrase = format!(
        "place mail of {account_name} ({})",
        digest(
            [url.clone(), account_name.clone(), table.identity()]
                .into_iter()
                .chain(folders)
        )
    );

    // what the account says now
    let ids: Vec<String> = planned.iter().map(|p| p.id.clone()).collect();
    let mut now = read_all(&source, &ids)?;
    if planned.iter().any(|p| !now.contains_key(&p.id)) {
        let index = transfer::by_blob(&source)?;
        for p in planned.iter_mut().filter(|p| !now.contains_key(&p.id)) {
            if let Some(id) = index.get(&p.blob) {
                p.id = id.clone();
            }
        }
        let ids: Vec<String> = planned.iter().map(|p| p.id.clone()).collect();
        now = read_all(&source, &ids)?;
    }
    let after = |before: &Folders, target: &str| {
        let mut after: Folders = before.difference(&scope).cloned().collect();
        after.insert(target.to_owned());
        after
    };
    let open_ids: BTreeSet<&str> = open.iter().map(|t| t.intent.id.as_str()).collect();
    let carried: BTreeSet<&str> = transfers
        .values()
        .filter(|t| t.intent.undo_of.is_none() && t.done == Some(true))
        .map(|t| t.intent.id.as_str())
        .collect();
    let mut todo: Vec<Planned> = Vec::new();
    for p in planned {
        if open_ids.contains(p.id.as_str()) {
            todo.push(p);
            continue;
        }
        match now.get(&p.id) {
            None if carried.contains(p.id.as_str()) => done.in_place += 1,
            None => done.gone += 1,
            Some(f) if *f == p.before => todo.push(p),
            Some(f)
                if p.account == account_name
                    && targets[&(p.account.clone(), p.spec.clone())]
                        .as_ref()
                        .is_some_and(|t| *f == after(&p.before, t)) =>
            {
                done.in_place += 1;
            }
            Some(_) => done.changed += 1,
        }
    }

    // the plan, account by account
    let mut per_target: BTreeMap<&str, BTreeMap<&Spec, u64>> = BTreeMap::new();
    let mut bytes: BTreeMap<&str, u64> = BTreeMap::new();
    per_target.entry(&account_name).or_default();
    for p in &todo {
        *per_target
            .entry(&p.account)
            .or_default()
            .entry(&p.spec)
            .or_default() += 1;
        *bytes.entry(&p.account).or_default() += p.size;
    }
    let mut refusals: Vec<String> = Vec::new();
    for (account, specs) in &per_target {
        let own = *account == account_name;
        writeln!(
            out,
            "to move {} the account {account}:",
            if own { "in" } else { "into" }
        )?;
        let info = accounts[*account]
            .account(account)
            .expect("the client of an account of the session");
        let tree = trees.get_mut(*account).expect("read above");
        let have = tree.all.len();
        let mut new: BTreeSet<String> = BTreeSet::new();
        let mut there: BTreeSet<String> = BTreeSet::new();
        let mut messages = 0;
        for (spec, n) in specs {
            messages += n;
            let found = targets[&((*account).to_owned(), (*spec).clone())].clone();
            let mark = if found.is_none() {
                " (to be created)"
            } else {
                ""
            };
            writeln!(out, "  {n:>8}  {}{mark}", spec.words())?;
            if let Some(id) = found {
                if !own && !tree.all.iter().any(|m| m.id == id && m.may_add) {
                    refusals.push(format!(
                        "no right to add mail to `{}` of the account {account}",
                        spec.words()
                    ));
                }
                there.insert(id);
                continue;
            }
            let (above, missing) = tree.missing(spec)?;
            let allowed = above.map_or(info.may_create_top, |m| m.may_create_child);
            if !allowed {
                refusals.push(format!(
                    "no right to create `{}` in the account {account}",
                    spec.words()
                ));
            }
            new.extend(missing);
        }
        let limit = table
            .accounts()
            .into_iter()
            .find(|a| a.0 == *account)
            .and_then(|a| a.1)
            .or(job.sort_limits().max_mailboxes)
            .unwrap_or(MAILBOXES);
        writeln!(
            out,
            "  folders: {} of those needed are there, {} to be created, {} in the account then (limit {limit}); {messages} messages, {} bytes",
            there.len(),
            new.len(),
            have + new.len(),
            bytes.get(account).copied().unwrap_or(0)
        )?;
        if !new.is_empty() && (have + new.len()) as u64 > limit {
            refusals.push(format!(
                "the account {account} would hold {} folders, and {limit} are allowed",
                have + new.len()
            ));
        }
        if messages > 0 && info.read_only {
            refusals.push(format!("the account {account} is read only"));
        }
    }
    if todo.iter().any(|p| p.account != account_name) {
        let tree = &trees[&account_name];
        let kept = tree
            .all
            .iter()
            .filter(|m| !m.may_remove)
            .map(|m| &m.id)
            .collect::<BTreeSet<_>>();
        if todo
            .iter()
            .any(|p| p.account != account_name && p.before.iter().any(|f| kept.contains(f)))
        {
            refusals.push(format!(
                "no right to remove mail from the account {account_name}"
            ));
        }
    }
    writeln!(
        out,
        "{} to move; {} in place already, {} changed folders since the survey (left alone), {} gone, {outside} outside [place] from",
        todo.len(),
        done.in_place,
        done.changed,
        done.gone
    )?;
    if done.put_back > 0 {
        writeln!(
            out,
            "{} were taken back by hand after `place` had moved them: left alone",
            done.put_back
        )?;
    }
    if elsewhere > 0 {
        writeln!(
            out,
            "{elsewhere} belong to another account but are also in a folder outside [place] from: left alone"
        )?;
    }
    if !open.is_empty() {
        writeln!(
            out,
            "{} transfers of an interrupted run are finished first",
            open.len()
        )?;
    }
    if !refusals.is_empty() {
        return Err(Error::Refused(format!(
            "nothing was changed: {}",
            refusals.join("; ")
        )));
    }
    if !confirmed(confirm, &phrase, out)? {
        return Ok(None);
    }

    if !settled.is_empty() {
        append(&journal, &head, &[json_line(&Moved { moved: settled })?])?;
    }

    // the folders first
    for p in &todo {
        let key = (p.account.clone(), p.spec.clone());
        if targets[&key].is_none() {
            let made = trees
                .get_mut(&p.account)
                .expect("read above")
                .find(&p.spec, Some(&accounts[&p.account]))?
                .ok_or_else(|| Error::Target("a folder could not be created".into()))?;
            targets.insert(key, Some(made));
        }
    }
    done.folders_created = trees.values().map(|t| t.created).sum();
    record_found(&mut store, &table, &source)?;

    let paths = account::paths(&trees[&account_name].all);
    let path_of = |folders: &Folders| -> Vec<Vec<String>> {
        folders
            .iter()
            .filter_map(|f| paths.get(f).cloned())
            .collect()
    };
    let mut moves = Vec::new();
    let mut wanted: BTreeMap<String, Vec<Wanted>> = BTreeMap::new();
    let (mut resume, mut abandon) = (Vec::new(), Vec::new());
    let mut unfinished: HashMap<&str, &Transfer> =
        open.iter().map(|t| (t.intent.id.as_str(), *t)).collect();
    for p in todo {
        let target = targets[&(p.account.clone(), p.spec.clone())]
            .clone()
            .expect("created above");
        if let Some(t) = unfinished.remove(p.id.as_str()) {
            if t.intent.to == p.account && t.intent.to_folders == Folders::from([target.clone()]) {
                resume.push(t.clone());
                continue;
            }
            // the table sends it elsewhere now: take the interrupted transfer back and start over
            abandon.push(t.clone());
            if now.get(&p.id) != Some(&p.before) {
                continue;
            }
        }
        if p.account == account_name {
            moves.push(Move {
                to: after(&p.before, &target),
                from: p.before,
                blob: p.blob,
                id: p.id,
            });
        } else {
            wanted.entry(p.account.clone()).or_default().push(Wanted {
                from_paths: path_of(&p.before),
                id: p.id,
                from: account_name.clone(),
                to: p.account,
                from_folders: p.before,
                to_folders: [target].into(),
                undo_of: None,
                keep: false,
            });
        }
    }
    abandon.extend(unfinished.into_values().cloned());

    let transferring = !(wanted.is_empty() && resume.is_empty() && abandon.is_empty());
    if !moves.is_empty() || transferring {
        writeln!(out, "journal: {}", journal.display())?;
    }
    let entries = |moves: &[Move]| -> Vec<Entry> {
        moves
            .iter()
            .map(|m| Entry {
                id: m.id.clone(),
                blob: m.blob.clone(),
                before: m.from.clone(),
                after: m.to.clone(),
                before_paths: path_of(&m.from),
                fresh: false,
            })
            .collect()
    };
    if !moves.is_empty() {
        write_journal(&journal, &head, entries(&moves))?;
    }
    let mut failed = 0;
    if transferring {
        let batch = opts.batch.unwrap_or(usize::MAX).min(source.batch());
        let mut write = writer(&journal, &head);
        let mut stop = stopper(&mut opts.step);
        let mut mover = Mover::new(&accounts, &transfers, batch, &mut write, &mut stop);
        mover.abandon(abandon)?;
        mover.resume(resume)?;
        for (_, messages) in wanted {
            mover.carry(messages)?;
        }
        add_counts(&mut done, &mover.counts);
        failed = mover.counts.failed;
        arrived.append(&mut mover.arrived);
    }
    if !moves.is_empty() {
        let mut within = Vec::new();
        apply(
            &source,
            &mut moves,
            &mut opts,
            &mut done,
            &mut |other| write_journal(&journal, &head, entries(other)),
            &mut |moved| append(&journal, &head, &[json_line(&Moved { moved })?]),
            &mut within,
        )?;
        arrived.extend(within.into_iter().map(|e| Expected {
            account: account_name.clone(),
            ..e
        }));
    }
    summary(&done, out)?;
    not_moved(failed, done.moved)?;
    check_arrived(&accounts, &arrived)?;
    Ok(Some(done))
}

/// Where the last survey found each message: (what the journal names it by, its folders).
fn lying(store: &Store) -> Result<Vec<(String, Folders)>> {
    let sql = |e: rusqlite::Error| Error::Io(format!("the inventory: {e}"));
    let mut st = store
        .db()
        .prepare("SELECT COALESCE(NULLIF(blob, ''), id), mailboxes FROM jmap")
        .map_err(sql)?;
    let rows = st
        .query_map([], |r| {
            let folders: String = r.get(1)?;
            Ok((
                r.get(0)?,
                folders
                    .split(',')
                    .filter(|f| !f.is_empty())
                    .map(str::to_owned)
                    .collect(),
            ))
        })
        .map_err(sql)?;
    rows.collect::<std::result::Result<_, _>>().map_err(sql)
}

/// The folders to go back to. One that is still there is taken by its id, also when it was renamed; one that
/// was removed since is made again under its old name.
fn way_back(
    tree: &mut Tree,
    client: &Client,
    folders: &Folders,
    paths: &[Vec<String>],
) -> Result<Folders> {
    let existing: BTreeSet<&str> = tree.all.iter().map(|m| m.id.as_str()).collect();
    if folders.iter().all(|f| existing.contains(f.as_str())) {
        return Ok(folders.clone());
    }
    // the paths are in the order of the ids, when each folder had one
    let paired = folders.len() == paths.len();
    let mut kept = Folders::new();
    let mut again: Vec<&Vec<String>> = Vec::new();
    for (i, f) in folders.iter().enumerate() {
        if paired && existing.contains(f.as_str()) {
            kept.insert(f.clone());
        } else if paired {
            again.push(&paths[i]);
        }
    }
    if !paired {
        again = paths.iter().collect();
    }
    for path in again {
        kept.extend(tree.find(&Spec::Path(path.clone()), Some(client))?);
    }
    Ok(kept)
}

/// Where every message of a chain of moves within the account is now.
fn classify(
    chains: BTreeMap<String, (Entry, Vec<Folders>)>,
    now: &HashMap<String, Folders>,
    done: &mut Done,
) -> Vec<(Entry, Folders)> {
    let mut todo = Vec::new();
    for (id, (entry, afters)) in chains {
        match now.get(&id) {
            None => done.gone += 1,
            Some(f) if *f == entry.before => done.in_place += 1,
            Some(f) if afters.contains(f) => todo.push((entry, f.clone())),
            Some(_) => done.changed += 1,
        }
    }
    todo
}

/// The transfers that reached their target and have no way back yet.
fn carried_over(transfers: &BTreeMap<u64, Transfer>) -> Vec<&Transfer> {
    let back: BTreeSet<u64> = transfers
        .values()
        .filter(|t| t.done != Some(false))
        .filter_map(|t| t.intent.undo_of)
        .collect();
    transfers
        .values()
        .filter(|t| {
            t.intent.undo_of.is_none() && t.done == Some(true) && !back.contains(&t.intent.n)
        })
        .collect()
}

/// Shows, and with the phrase carries out, the way back: every message of the journal that is still where
/// `place` put it goes back into the folders, and the account, it was in before.
pub fn undo(
    job: &Job,
    journal: &Path,
    confirm: Option<&str>,
    opts: Options,
    out: &mut dyn Write,
) -> Result<Option<Done>> {
    carry_back(job, journal, confirm, opts, out).map_err(|e| e.without(&job.used_forms()))
}

fn carry_back(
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
        steps,
        unread,
        ..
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
    let mut by_id = chains(entries);
    let mut transfers = transfer::replay(steps);
    let key = |t: &Transfer| {
        if t.intent.blob.is_empty() {
            t.intent.id.clone()
        } else {
            t.intent.blob.clone()
        }
    };
    let forward = || transfers.values().filter(|t| t.intent.undo_of.is_none());
    let moved_away: BTreeSet<String> = forward().map(key).collect();
    let messages: BTreeSet<&str> = by_id
        .keys()
        .chain(&moved_away)
        .map(String::as_str)
        .collect();
    let phrase = format!(
        "undo {} messages of {account_name} ({})",
        messages.len(),
        digest(
            by_id
                .values()
                .map(|(e, afters)| format!(
                    "{} {} {}",
                    e.key(),
                    set(&e.before),
                    afters.iter().map(set).collect::<Vec<_>>().join(";")
                ))
                .chain(forward().map(|t| format!("{} {} {}", t.intent.n, key(t), t.intent.to)))
        )
    );

    let source = account::connect(job)?;
    let names: Vec<&str> = transfers
        .values()
        .flat_map(|t| [t.intent.from.as_str(), t.intent.to.as_str()])
        .collect();
    let accounts = clients(&source, &account_name, names)?;
    transfer::follow(&accounts, &mut transfers)?;
    let mut tree = Tree::read(&source)?;
    let mut done = Done::default();
    // the ids the messages have now
    let mut index: Option<HashMap<String, String>> = None;
    {
        let ids: Vec<String> = by_id.values().map(|(e, _)| e.id.clone()).collect();
        let now = read_all(&source, &ids)?;
        for (entry, _) in by_id.values_mut() {
            if now.contains_key(&entry.id) || moved_away.contains(entry.key()) {
                continue;
            }
            let index = match &index {
                Some(i) => i,
                None => index.insert(transfer::by_blob(&source)?),
            };
            if let Some(id) = index.get(entry.key()) {
                entry.id = id.clone();
            }
        }
    }

    // the plan: moves within the account as they are now, and the transfers to take back
    let within: BTreeMap<String, (Entry, Vec<Folders>)> = by_id
        .iter()
        .filter(|(key, _)| !moved_away.contains(*key))
        .map(|(_, (e, a))| (e.id.clone(), (e.clone(), a.clone())))
        .collect();
    let ids: Vec<String> = within.keys().cloned().collect();
    let count = classify(within, &read_all(&source, &ids)?, &mut done).len();
    let open = transfers.values().filter(|t| t.done.is_none()).count();
    let back = carried_over(&transfers).len();
    writeln!(
        out,
        "{} to move back in the account {account_name}; {} in place already, {} changed folders since (left alone), {} gone",
        count + back,
        done.in_place,
        done.changed,
        done.gone
    )?;
    if back + open > 0 {
        writeln!(
            out,
            "{back} of them come back from other accounts; {open} interrupted transfers are settled first"
        )?;
    }
    unread_notice(unread, out)?;
    if !confirmed(confirm, &phrase, out)? {
        return Ok(None);
    }
    done = Done::default();

    let mut failed = 0;
    let mut arrived: Vec<Expected> = Vec::new();
    if !transfers.is_empty() {
        let batch = opts.batch.unwrap_or(usize::MAX).min(source.batch());
        {
            let mut write = writer(journal, &head);
            let mut stop = stopper(&mut opts.step);
            let mut mover = Mover::new(&accounts, &transfers, batch, &mut write, &mut stop);
            let (backwards, onwards): (Vec<Transfer>, Vec<Transfer>) = transfers
                .values()
                .filter(|t| t.done.is_none())
                .cloned()
                .partition(|t| t.intent.undo_of.is_some());
            mover.abandon(onwards)?;
            mover.resume(backwards)?;
            add_counts(&mut done, &mover.counts);
            failed += mover.counts.failed;
            arrived.append(&mut mover.arrived);
        }
        // as the journal stands after settling
        let mut transfers = read_journal(journal)?
            .map(|j| transfer::replay(j.steps))
            .unwrap_or_default();
        transfer::follow(&accounts, &mut transfers)?;
        let mut wanted: BTreeMap<String, Vec<Wanted>> = BTreeMap::new();
        for t in carried_over(&transfers) {
            let i = &t.intent;
            let Some((new, existed)) = &t.copy else {
                continue;
            };
            let to_folders = way_back(&mut tree, &source, &i.from_folders, &i.from_paths)?;
            wanted.entry(i.to.clone()).or_default().push(Wanted {
                id: new.clone(),
                from: i.to.clone(),
                to: i.from.clone(),
                from_folders: i.to_folders.clone(),
                to_folders,
                undo_of: Some(i.n),
                keep: *existed,
                from_paths: Vec::new(),
            });
        }
        {
            let mut write = writer(journal, &head);
            let mut stop = stopper(&mut opts.step);
            let mut mover = Mover::new(&accounts, &transfers, batch, &mut write, &mut stop);
            for (_, messages) in wanted {
                mover.carry(messages)?;
            }
            add_counts(&mut done, &mover.counts);
            failed += mover.counts.failed;
            arrived.append(&mut mover.arrived);
        }
        // a message that was moved within the account before it left has a new id now
        let after = read_journal(journal)?
            .map(|j| transfer::replay(j.steps))
            .unwrap_or_default();
        for t in after.values().filter(|t| t.done == Some(true)) {
            let Some(n) = t.intent.undo_of else { continue };
            let (Some(first), Some((new, _))) = (after.get(&n), &t.copy) else {
                continue;
            };
            if let Some((mut entry, afters)) = by_id.remove(&key(first)) {
                entry.id = new.clone();
                entry.blob = t.copy_blob.clone();
                by_id.insert(entry.key().to_owned(), (entry, afters));
            }
        }
    }

    let ids: Vec<String> = by_id.values().map(|(e, _)| e.id.clone()).collect();
    let now = read_all(&source, &ids)?;
    // what has left the account is counted with the transfers, not here
    by_id.retain(|key, (e, _)| now.contains_key(&e.id) || !moved_away.contains(key));
    // what the way back ends: all that is where it was before, once this run is through
    let ending: Vec<(String, String, Folders)> = by_id
        .iter()
        .map(|(key, (e, _))| (key.clone(), e.id.clone(), e.before.clone()))
        .collect();
    let within: BTreeMap<String, (Entry, Vec<Folders>)> = by_id
        .into_values()
        .map(|(e, a)| (e.id.clone(), (e, a)))
        .collect();
    let todo = classify(within, &now, &mut done);
    let mut moves = Vec::with_capacity(todo.len());
    for (entry, from) in todo {
        let to = way_back(&mut tree, &source, &entry.before, &entry.before_paths)?;
        moves.push(Move {
            id: entry.id,
            blob: entry.blob,
            from,
            to,
        });
    }
    done.folders_created = tree.created;
    let mut within = Vec::new();
    apply(
        &source,
        &mut moves,
        &mut opts,
        &mut done,
        &mut |_| Ok(()),
        &mut |_| Ok(()),
        &mut within,
    )?;
    arrived.extend(within.into_iter().map(|e| Expected {
        account: account_name.clone(),
        ..e
    }));
    let after = read_all(
        &source,
        &ending.iter().map(|e| e.1.clone()).collect::<Vec<_>>(),
    )?;
    let ended: Vec<String> = ending
        .into_iter()
        .filter(|(_, id, before)| after.get(id) == Some(before))
        .map(|e| e.0)
        .collect();
    if !ended.is_empty() {
        append(journal, &head, &[json_line(&Ended { ended })?])?;
    }
    summary(&done, out)?;
    unread_notice(unread, out)?;
    not_moved(failed, done.moved)?;
    check_arrived(&accounts, &arrived)?;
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
            blob: String::new(),
            fresh: false,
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
        write_journal(&path, &head("a"), vec![entry("1")]).unwrap();
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        file.write_all(b"{\"id\":\"9\",\"bef").unwrap();
        drop(file);
        write_journal(&path, &head("a"), vec![entry("1"), entry("2")]).unwrap();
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
        assert!(write_journal(&path, &head("other"), vec![entry("3")]).is_err());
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
            blob: String::new(),
            fresh: false,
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
