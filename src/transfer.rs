// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! Carrying a message from one account of a server into another, for `place`. At every moment the message
//! has a verified copy: the original stays until the copy has been read back and found equal in size, SHA-256,
//! keywords, received date and folder.
//!
//! The order for every message, each step on disk in the journal before the next one that depends on it:
//! the intention; `Email/copy` (never with `onSuccessDestroyOriginal`); the new id; the proof; the removal of
//! the original, only while its folders and keywords are still the journaled ones; a read back; `done`.
//!
//! The way back is the same transfer in the other direction, so it has the same proof and the same journal.

use crate::error::{Error, Result};
use crate::jmap::{Client, Copied, CopyRequest};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

type Folders = BTreeSet<String>;

/// How often a batch is read and sent again because the account changed in between.
const ATTEMPTS: usize = 20;

const PROPERTIES: &[&str] = &[
    "id",
    "blobId",
    "size",
    "keywords",
    "receivedAt",
    "mailboxIds",
];

/// What one transfer sets out to do, and everything needed to prove it and to take it back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Intent {
    /// The number of this transfer in the journal.
    pub n: u64,
    /// For a way back: the transfer it takes back.
    pub undo_of: Option<u64>,
    /// The message's id in the account it leaves.
    pub id: String,
    /// Account names, as the session has them.
    pub from: String,
    pub to: String,
    pub from_folders: Folders,
    pub to_folders: Folders,
    pub keywords: Folders,
    pub received: String,
    pub size: u64,
    pub sha256: String,
    /// Emails with the same content that the target folders held before: never taken for this transfer's copy.
    pub had: Vec<String>,
    /// The source email was not made by `place` and stays (the way back of a message the account held already).
    pub keep: bool,
    /// The names of the folders it leaves, to make one again that was removed since.
    pub from_paths: Vec<Vec<String>>,
    /// The id of the original's content: it stays when the server gives the message another id.
    #[serde(default)]
    pub blob: String,
}

/// A line of the journal about a transfer.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "lowercase")]
#[allow(clippy::large_enum_variant)] // one line of a journal at a time
pub(crate) enum Step {
    Intend(Intent),
    /// `existed`: the server said the account holds this email already, so it is not this run's to remove.
    Copied {
        n: u64,
        new: String,
        existed: bool,
        /// The id of the copy's content in the account it is in.
        #[serde(default)]
        blob: String,
    },
    Done {
        n: u64,
    },
    /// Nothing moved: the original is where it was.
    Withdrawn {
        n: u64,
    },
}

#[derive(Debug, Clone)]
pub(crate) struct Transfer {
    pub intent: Intent,
    /// The copy's id and whether the account held it already.
    pub copy: Option<(String, bool)>,
    pub copy_blob: String,
    /// `Some(true)` done, `Some(false)` withdrawn, none while open.
    pub done: Option<bool>,
    /// Left open by an earlier run.
    pub resumed: bool,
}

/// The transfers of a journal by number.
pub(crate) fn replay(steps: Vec<Step>) -> BTreeMap<u64, Transfer> {
    let mut all: BTreeMap<u64, Transfer> = BTreeMap::new();
    for step in steps {
        match step {
            Step::Intend(intent) => {
                all.insert(
                    intent.n,
                    Transfer {
                        intent,
                        copy: None,
                        copy_blob: String::new(),
                        done: None,
                        resumed: false,
                    },
                );
            }
            Step::Copied {
                n,
                new,
                existed,
                blob,
            } => {
                if let Some(t) = all.get_mut(&n) {
                    t.copy = Some((new, existed));
                    t.copy_blob = blob;
                }
            }
            Step::Done { n } => {
                if let Some(t) = all.get_mut(&n) {
                    t.done = Some(true);
                }
            }
            Step::Withdrawn { n } => {
                if let Some(t) = all.get_mut(&n) {
                    t.done = Some(false);
                }
            }
        }
    }
    all
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Counts {
    pub moved: u64,
    pub changed: u64,
    pub gone: u64,
    /// The target account holds the same email elsewhere, so the original stays.
    pub held: u64,
    /// The copy did not pass the proof, or the server refused: the original stays.
    pub failed: u64,
}

/// An email as it is now.
#[derive(Debug, Clone)]
struct Now {
    folders: Folders,
    keywords: Folders,
    received: String,
    size: u64,
    blob: String,
}

fn truthy(value: &serde_json::Value) -> Folders {
    value
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, v)| v.as_bool() == Some(true))
        .map(|(k, _)| k.clone())
        .collect()
}

fn read(client: &Client, ids: &[String]) -> Result<(String, HashMap<String, Now>)> {
    let mut all = HashMap::new();
    let mut state = None;
    for chunk in ids.chunks(client.batch()) {
        let (at, list) = client.emails_by_id(chunk, PROPERTIES)?;
        state.get_or_insert(at);
        for e in list {
            let text = |key: &str| e[key].as_str().unwrap_or_default().to_owned();
            all.insert(
                text("id"),
                Now {
                    folders: truthy(&e["mailboxIds"]),
                    keywords: truthy(&e["keywords"]),
                    received: text("receivedAt"),
                    size: e["size"].as_u64().unwrap_or(0),
                    blob: text("blobId"),
                },
            );
        }
    }
    Ok((state.unwrap_or_default(), all))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// SHA-256 of each email's content, by email id.
fn digests(client: &Client, emails: &[(&String, &Now)]) -> Result<HashMap<String, String>> {
    let blobs: Vec<String> = emails.iter().map(|(_, n)| n.blob.clone()).collect();
    let by_blob = client.digests(&blobs)?;
    Ok(emails
        .iter()
        .filter_map(|(id, n)| Some(((*id).clone(), hex(by_blob.get(&n.blob)?))))
        .collect())
}

/// A message that was handled: at the end it lies in a folder of this account.
#[derive(Debug, Clone)]
pub(crate) struct Expected {
    pub account: String,
    pub id: String,
    pub blob: String,
}

/// The emails of an account by the id of their content.
pub(crate) fn by_blob(client: &Client) -> Result<HashMap<String, String>> {
    Ok(client
        .all_emails(&["id", "blobId"])?
        .iter()
        .filter_map(|e| {
            Some((
                e["blobId"].as_str()?.to_owned(),
                e["id"].as_str()?.to_owned(),
            ))
        })
        .collect())
}

/// Gives the transfers the ids their messages have now: an id the account no longer knows is looked up by the
/// id of the content.
pub(crate) fn follow(
    accounts: &BTreeMap<String, Client>,
    transfers: &mut BTreeMap<u64, Transfer>,
) -> Result<()> {
    for (name, client) in accounts {
        let mut held: Vec<(u64, bool, String, String)> = Vec::new();
        for (n, t) in transfers.iter().filter(|(_, t)| t.done != Some(false)) {
            if t.done.is_none() && &t.intent.from == name && !t.intent.blob.is_empty() {
                held.push((*n, false, t.intent.id.clone(), t.intent.blob.clone()));
            }
            if let Some((new, _)) = &t.copy
                && &t.intent.to == name
                && !t.copy_blob.is_empty()
            {
                held.push((*n, true, new.clone(), t.copy_blob.clone()));
            }
        }
        let ids: Vec<String> = held.iter().map(|h| h.2.clone()).collect();
        let (_, now) = read(client, &ids)?;
        held.retain(|h| !now.contains_key(&h.2));
        if held.is_empty() {
            continue;
        }
        let index = by_blob(client)?;
        for (n, copy, _, blob) in held {
            let (Some(id), Some(t)) = (index.get(&blob), transfers.get_mut(&n)) else {
                continue;
            };
            if !copy {
                t.intent.id = id.clone();
            } else if let Some(c) = &mut t.copy {
                c.0 = id.clone();
            }
        }
    }
    Ok(())
}

/// Writes steps to the journal and has them on disk before it returns.
pub(crate) type Writer<'a> = dyn FnMut(&[Step]) -> Result<()> + 'a;

/// Called at every point where a run can be cut off; an error stops it there.
pub(crate) type Stop<'a> = dyn FnMut(&str) -> Result<()> + 'a;

pub(crate) struct Mover<'a> {
    pub accounts: &'a BTreeMap<String, Client>,
    pub write: &'a mut Writer<'a>,
    pub stop: &'a mut Stop<'a>,
    /// Messages per request.
    pub batch: usize,
    /// The number of the next transfer.
    pub next: u64,
    /// Copies that belong to a transfer already, per account.
    pub claimed: HashSet<(String, String)>,
    pub counts: Counts,
    /// What was carried over, to be looked for once everything is done.
    pub arrived: Vec<Expected>,
    /// The emails of target folders as first seen, by account and folder.
    listed: HashMap<(String, String), HashMap<String, Now>>,
}

/// A message that is to be carried over.
pub(crate) struct Wanted {
    pub id: String,
    pub from: String,
    pub to: String,
    /// The folders it must still be in.
    pub from_folders: Folders,
    pub to_folders: Folders,
    pub undo_of: Option<u64>,
    pub keep: bool,
    pub from_paths: Vec<Vec<String>>,
}

impl<'a> Mover<'a> {
    pub fn new(
        accounts: &'a BTreeMap<String, Client>,
        journal: &BTreeMap<u64, Transfer>,
        batch: usize,
        write: &'a mut Writer<'a>,
        stop: &'a mut Stop<'a>,
    ) -> Mover<'a> {
        Mover {
            accounts,
            write,
            stop,
            batch: batch.max(1),
            next: journal.keys().next_back().map_or(1, |n| n + 1),
            claimed: journal
                .values()
                .filter(|t| t.done != Some(false))
                .filter_map(|t| Some((t.intent.to.clone(), t.copy.as_ref()?.0.clone())))
                .collect(),
            counts: Counts::default(),
            arrived: Vec::new(),
            listed: HashMap::new(),
        }
    }

    fn client(&self, account: &str) -> Result<&'a Client> {
        let accounts: &'a BTreeMap<String, Client> = self.accounts;
        accounts.get(account).ok_or_else(|| {
            Error::Refused(format!(
                "the journal names the account {account}, which this job does not file into"
            ))
        })
    }

    /// Emails of the target folders that have this size and content and belong to no transfer.
    fn same(
        &mut self,
        account: &str,
        folders: &Folders,
        size: u64,
        sha256: &str,
    ) -> Result<Vec<String>> {
        let client = self.client(account)?;
        let mut found = Vec::new();
        for folder in folders {
            let key = (account.to_owned(), folder.clone());
            if !self.listed.contains_key(&key) {
                let ids = client.emails_in(folder)?;
                let (_, all) = read(client, &ids)?;
                self.listed.insert(key.clone(), all);
            }
            let same: Vec<(&String, &Now)> = self.listed[&key]
                .iter()
                .filter(|(id, n)| {
                    n.size == size && !self.claimed.contains(&(account.to_owned(), (*id).clone()))
                })
                .collect();
            if same.is_empty() {
                continue;
            }
            let digests = digests(client, &same)?;
            found.extend(
                digests
                    .into_iter()
                    .filter(|(_, d)| d == sha256)
                    .map(|(id, _)| id),
            );
        }
        found.sort();
        Ok(found)
    }

    /// Carries the wanted messages over, batch by batch. All go from one account into one other.
    pub fn carry(&mut self, wanted: Vec<Wanted>) -> Result<()> {
        let mut wanted = wanted.into_iter().peekable();
        while wanted.peek().is_some() {
            let chunk: Vec<Wanted> = wanted.by_ref().take(self.batch).collect();
            let from = self.client(&chunk[0].from)?;
            let ids: Vec<String> = chunk.iter().map(|w| w.id.clone()).collect();
            let (_, now) = read(from, &ids)?;
            let here: Vec<(&String, &Now)> = now.iter().collect();
            let digests = digests(from, &here)?;
            let mut open = Vec::new();
            for w in chunk {
                let Some(n) = now.get(&w.id) else {
                    self.counts.gone += 1;
                    continue;
                };
                if n.folders != w.from_folders {
                    self.counts.changed += 1;
                    continue;
                }
                let Some(sha256) = digests.get(&w.id) else {
                    self.counts.failed += 1;
                    continue;
                };
                let had = self.same(&w.to, &w.to_folders, n.size, sha256)?;
                let intent = Intent {
                    n: self.next,
                    undo_of: w.undo_of,
                    id: w.id,
                    from: w.from,
                    to: w.to,
                    from_folders: w.from_folders,
                    to_folders: w.to_folders,
                    keywords: n.keywords.clone(),
                    received: n.received.clone(),
                    size: n.size,
                    sha256: sha256.clone(),
                    had,
                    keep: w.keep,
                    from_paths: w.from_paths,
                    blob: n.blob.clone(),
                };
                self.next += 1;
                open.push(Transfer {
                    intent,
                    copy: None,
                    copy_blob: String::new(),
                    done: None,
                    resumed: false,
                });
            }
            if open.is_empty() {
                continue;
            }
            let steps: Vec<Step> = open
                .iter()
                .map(|t| Step::Intend(t.intent.clone()))
                .collect();
            (self.write)(&steps)?;
            (self.stop)("intended")?;
            self.finish(open)?;
        }
        Ok(())
    }

    /// Looks for the copies an interrupted run made and did not write down.
    fn adopt(&mut self, open: &mut [Transfer]) -> Result<()> {
        let mut steps = Vec::new();
        for t in open.iter_mut().filter(|t| t.copy.is_none()) {
            let i = &t.intent;
            let same = self.same(&i.to, &i.to_folders, i.size, &i.sha256)?;
            // its content, size and arrival date, and nobody's yet: an identical message that arrived at
            // another time is another one
            let dated = |id: &String| {
                i.to_folders.iter().any(|folder| {
                    self.listed
                        .get(&(i.to.clone(), folder.clone()))
                        .and_then(|all| all.get(id))
                        .is_some_and(|n| n.received == i.received)
                })
            };
            let new = same.into_iter().find(|id| !i.had.contains(id) && dated(id));
            if let Some(new) = new {
                self.claimed.insert((i.to.clone(), new.clone()));
                let (to, n) = (i.to.clone(), i.n);
                let blob = read(self.client(&to)?, std::slice::from_ref(&new))?
                    .1
                    .get(&new)
                    .map(|c| c.blob.clone())
                    .unwrap_or_default();
                steps.push(Step::Copied {
                    n,
                    new: new.clone(),
                    existed: false,
                    blob: blob.clone(),
                });
                t.copy = Some((new, false));
                t.copy_blob = blob;
            }
        }
        if !steps.is_empty() {
            (self.write)(&steps)?;
        }
        Ok(())
    }

    /// Whether the copy is, in everything that is compared, the message that was journaled.
    fn proven(&self, intent: &Intent, copy: &Now, sha256: Option<&String>) -> bool {
        copy.size == intent.size
            && sha256 == Some(&intent.sha256)
            && copy.keywords == intent.keywords
            && copy.received == intent.received
            && copy.folders == intent.to_folders
    }

    fn read_copies(
        &self,
        to: &Client,
        open: &[Transfer],
    ) -> Result<(HashMap<String, Now>, HashMap<String, String>)> {
        let ids: Vec<String> = open
            .iter()
            .filter_map(|t| Some(t.copy.as_ref()?.0.clone()))
            .collect();
        let (_, now) = read(to, &ids)?;
        let all: Vec<(&String, &Now)> = now.iter().collect();
        let digests = digests(to, &all)?;
        Ok((now, digests))
    }

    /// Copies what is not copied yet, proves every copy, removes the originals. All of `open` go from one
    /// account into one other.
    fn finish(&mut self, mut open: Vec<Transfer>) -> Result<()> {
        let Some(first) = open.first() else {
            return Ok(());
        };
        let from = self.client(&first.intent.from)?;
        let to = self.client(&first.intent.to)?;

        // copy
        let ids: Vec<String> = open.iter().map(|t| t.intent.id.clone()).collect();
        let (_, now) = read(from, &ids)?;
        let mut withdrawn = Vec::new();
        let mut ask = Vec::new();
        for (k, t) in open.iter().enumerate() {
            if t.copy.is_some() {
                continue;
            }
            match now.get(&t.intent.id) {
                None => {
                    self.counts.gone += 1;
                    withdrawn.push(k);
                }
                Some(n)
                    if n.folders != t.intent.from_folders || n.keywords != t.intent.keywords =>
                {
                    self.counts.changed += 1;
                    withdrawn.push(k);
                }
                Some(_) => ask.push(k),
            }
        }
        if !ask.is_empty() {
            let requests: Vec<CopyRequest> = ask
                .iter()
                .map(|&k| {
                    let i = &open[k].intent;
                    CopyRequest {
                        id: &i.id,
                        mailboxes: &i.to_folders,
                        keywords: &i.keywords,
                        received: &i.received,
                    }
                })
                .collect();
            let answers = to.copy(from, &requests)?;
            (self.stop)("copy sent")?;
            let mut steps = Vec::new();
            for (&k, answer) in ask.iter().zip(answers) {
                let n = open[k].intent.n;
                let (new, existed) = match answer {
                    Copied::New(new) => (new, false),
                    Copied::Exists(new)
                        if !self
                            .claimed
                            .contains(&(open[k].intent.to.clone(), new.clone())) =>
                    {
                        // after an interruption, one that was not there before and has the message's
                        // arrival date is the copy that run made
                        let ours = open[k].resumed
                            && !open[k].intent.had.contains(&new)
                            && read(to, std::slice::from_ref(&new))?
                                .1
                                .get(&new)
                                .is_some_and(|c| c.received == open[k].intent.received);
                        (new, !ours)
                    }
                    Copied::Exists(_) => {
                        self.counts.held += 1;
                        withdrawn.push(k);
                        continue;
                    }
                    Copied::Refused(why) => {
                        eprintln!(
                            "cmli: the server did not copy message {}: {why}",
                            open[k].intent.id
                        );
                        self.counts.failed += 1;
                        withdrawn.push(k);
                        continue;
                    }
                };
                // an email the account held already counts only if it is where the copy was to be
                if existed {
                    let mut one = vec![open[k].clone()];
                    one[0].copy = Some((new.clone(), true));
                    let (copies, sums) = self.read_copies(to, &one)?;
                    if !copies
                        .get(&new)
                        .is_some_and(|c| self.proven(&open[k].intent, c, sums.get(&new)))
                    {
                        self.counts.held += 1;
                        withdrawn.push(k);
                        continue;
                    }
                }
                self.claimed
                    .insert((open[k].intent.to.clone(), new.clone()));
                let blob = read(to, std::slice::from_ref(&new))?
                    .1
                    .get(&new)
                    .map(|c| c.blob.clone())
                    .unwrap_or_default();
                steps.push(Step::Copied {
                    n,
                    new: new.clone(),
                    existed,
                    blob: blob.clone(),
                });
                open[k].copy_blob = blob;
                open[k].copy = Some((new, existed));
            }
            if !steps.is_empty() {
                (self.write)(&steps)?;
            }
            (self.stop)("copied")?;
        }
        if !withdrawn.is_empty() {
            let steps: Vec<Step> = withdrawn
                .iter()
                .map(|&k| Step::Withdrawn {
                    n: open[k].intent.n,
                })
                .collect();
            (self.write)(&steps)?;
        }
        let mut k = 0;
        open.retain(|_| {
            k += 1;
            !withdrawn.contains(&(k - 1))
        });

        // prove
        let (copies, sums) = self.read_copies(to, &open)?;
        let before = open.len();
        open.retain(|t| {
            t.copy.as_ref().is_some_and(|(new, _)| {
                copies
                    .get(new)
                    .is_some_and(|c| self.proven(&t.intent, c, sums.get(new)))
            })
        });
        self.counts.failed += (before - open.len()) as u64;
        (self.stop)("proven")?;

        // remove the originals
        let mut removed: Vec<Transfer> = Vec::new();
        let mut kept: Vec<Transfer> = Vec::new();
        open.retain(|t| {
            if t.intent.keep {
                kept.push(t.clone());
            }
            !t.intent.keep
        });
        let mut attempt = 0;
        while !open.is_empty() {
            attempt += 1;
            let ids: Vec<String> = open.iter().map(|t| t.intent.id.clone()).collect();
            let (state, now) = read(from, &ids)?;
            let mut remove = Vec::new();
            let mut changed = Vec::new();
            for t in &open {
                match now.get(&t.intent.id) {
                    None => {}
                    Some(n)
                        if n.folders == t.intent.from_folders
                            && n.keywords == t.intent.keywords =>
                    {
                        remove.push(t.intent.id.clone());
                    }
                    Some(_) => changed.push(t.clone()),
                }
            }
            if !changed.is_empty() {
                // the original is not what was copied any more: the copy goes, the original stays
                self.take_back(&changed)?;
                self.counts.changed += changed.len() as u64;
                open.retain(|t| !changed.iter().any(|c| c.intent.n == t.intent.n));
            }
            if remove.is_empty() {
                removed.append(&mut open);
                break;
            }
            let destroyed = from.destroy(&remove, &state)?;
            (self.stop)("removal sent")?;
            let (gone, still): (Vec<Transfer>, Vec<Transfer>) = match &destroyed {
                Some(d) => open
                    .into_iter()
                    .partition(|t| d.contains(&t.intent.id) || !remove.contains(&t.intent.id)),
                None => (Vec::new(), open),
            };
            removed.extend(gone);
            open = still;
            let refused = destroyed.is_some_and(|d| d.is_empty());
            if (refused || attempt >= ATTEMPTS) && !open.is_empty() {
                self.counts.failed += open.len() as u64;
                break;
            }
        }

        // read back, then done (a kept source was not removed, its copy is read back all the same)
        let ids: Vec<String> = removed.iter().map(|t| t.intent.id.clone()).collect();
        let (_, originals) = read(from, &ids)?;
        removed.append(&mut kept);
        let (copies, sums) = self.read_copies(to, &removed)?;
        let mut steps = Vec::new();
        for t in &removed {
            let there = t.copy.as_ref().is_some_and(|(new, _)| {
                copies
                    .get(new)
                    .is_some_and(|c| self.proven(&t.intent, c, sums.get(new)))
            });
            if there && (t.intent.keep || !originals.contains_key(&t.intent.id)) {
                steps.push(Step::Done { n: t.intent.n });
                self.counts.moved += 1;
                if let Some((new, _)) = &t.copy {
                    self.arrived.push(Expected {
                        account: t.intent.to.clone(),
                        id: new.clone(),
                        blob: copies.get(new).map(|c| c.blob.clone()).unwrap_or_default(),
                    });
                }
            } else {
                self.counts.failed += 1;
            }
        }
        if !steps.is_empty() {
            (self.write)(&steps)?;
        }
        (self.stop)("done")
    }

    /// Removes copies that are still as they were made and marks their transfers withdrawn.
    fn take_back(&mut self, open: &[Transfer]) -> Result<()> {
        let Some(first) = open.first() else {
            return Ok(());
        };
        let to = self.client(&first.intent.to)?;
        let ours: Vec<&Transfer> = open
            .iter()
            .filter(|t| t.copy.as_ref().is_some_and(|c| !c.1))
            .collect();
        for attempt in 1.. {
            let ids: Vec<String> = ours
                .iter()
                .filter_map(|t| Some(t.copy.as_ref()?.0.clone()))
                .collect();
            let (state, now) = read(to, &ids)?;
            let remove: Vec<String> = ours
                .iter()
                .filter_map(|t| {
                    let new = &t.copy.as_ref()?.0;
                    let n = now.get(new)?;
                    (n.folders == t.intent.to_folders && n.keywords == t.intent.keywords)
                        .then(|| new.clone())
                })
                .collect();
            if remove.is_empty() || to.destroy(&remove, &state)?.is_some() {
                break;
            }
            if attempt == ATTEMPTS {
                return Err(Error::Target(
                    "the account changes too fast to move mail safely; run the same command again later".into(),
                ));
            }
        }
        let steps: Vec<Step> = open
            .iter()
            .map(|t| Step::Withdrawn { n: t.intent.n })
            .collect();
        (self.write)(&steps)
    }

    /// Finishes transfers that an earlier run left open.
    pub fn resume(&mut self, open: Vec<Transfer>) -> Result<()> {
        for mut group in by_accounts(open) {
            group.iter_mut().for_each(|t| t.resumed = true);
            self.adopt(&mut group)?;
            while !group.is_empty() {
                let rest = group.split_off(group.len().min(self.batch));
                self.finish(group)?;
                group = rest;
            }
        }
        Ok(())
    }

    /// Ends open transfers without going on with them: where the original is still there its copy goes;
    /// where it is not, the transfer had happened.
    pub fn abandon(&mut self, open: Vec<Transfer>) -> Result<Vec<Transfer>> {
        let mut happened = Vec::new();
        for mut group in by_accounts(open) {
            self.adopt(&mut group)?;
            let from = self.client(&group[0].intent.from)?;
            let to = self.client(&group[0].intent.to)?;
            let ids: Vec<String> = group.iter().map(|t| t.intent.id.clone()).collect();
            let (_, originals) = read(from, &ids)?;
            let (here, gone): (Vec<Transfer>, Vec<Transfer>) = group
                .into_iter()
                .partition(|t| originals.contains_key(&t.intent.id));
            self.take_back(&here)?;
            let (copies, sums) = self.read_copies(to, &gone)?;
            let mut steps = Vec::new();
            for mut t in gone {
                let proven = t.copy.as_ref().is_some_and(|(new, _)| {
                    copies
                        .get(new)
                        .is_some_and(|c| self.proven(&t.intent, c, sums.get(new)))
                });
                if proven {
                    steps.push(Step::Done { n: t.intent.n });
                    t.done = Some(true);
                    happened.push(t);
                } else {
                    self.counts.gone += 1;
                    steps.push(Step::Withdrawn { n: t.intent.n });
                }
            }
            if !steps.is_empty() {
                (self.write)(&steps)?;
            }
        }
        Ok(happened)
    }
}

/// The transfers grouped by the two accounts they go between.
fn by_accounts(open: Vec<Transfer>) -> Vec<Vec<Transfer>> {
    let mut groups: BTreeMap<(String, String), Vec<Transfer>> = BTreeMap::new();
    for t in open {
        groups
            .entry((t.intent.from.clone(), t.intent.to.clone()))
            .or_default()
            .push(t);
    }
    groups.into_values().collect()
}
