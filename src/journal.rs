// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! What `empty` moved or removed at a source, beside the receipt. It is the record that does not depend on
//! the inventory: each line names the message at the source and the content the target was proven to hold.
//! One JSON line per message and step, appended and flushed before the step that depends on it. A last line
//! without its line end was never acted on and is dropped; anything else that cannot be read stops the tool.

use crate::error::{Error, Result};
use crate::job::Job;
use crate::receipt::Place;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// About to be moved or removed.
    Moving,
    /// Seen to have left.
    Moved,
}

/// One message, as `empty` knew it when it took it from the source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// Gmail's `X-GM-MSGID`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gm: Option<u64>,
    /// Where it was: folder, `UIDVALIDITY` and uid.
    pub folder: String,
    pub uidvalidity: u64,
    pub uid: u64,
    /// Of the content the target was proven to hold, as hex.
    pub sha256: String,
    /// `RFC822.SIZE` at the source.
    pub size: u64,
    /// The target server and account it was proven at.
    pub server: String,
    pub account: String,
}

/// What names a message at the source: Gmail's id, else its place.
type Name = (Option<u64>, String, u64, u64);

impl Record {
    fn name(&self) -> Name {
        match self.gm {
            Some(gm) => (Some(gm), String::new(), 0, 0),
            None => (None, self.folder.clone(), self.uidvalidity, self.uid),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct Line {
    /// The source and login, as in the receipt.
    source: Place,
    state: State,
    #[serde(flatten)]
    record: Record,
}

/// The Gmail messages of the journal, by Gmail id.
#[derive(Debug, Default)]
pub struct Known {
    /// Seen to have left after a move.
    pub moved: BTreeMap<u64, Record>,
    /// Announced, and never seen to have left: a run stopped during the move.
    pub moving: BTreeMap<u64, Record>,
}

pub struct Journal {
    path: PathBuf,
    source: Place,
    /// The inventory of a sorted job: it is told that this journal exists, so that its loss is noticed.
    inventory: Option<PathBuf>,
}

/// Kept in the inventory from the first move on.
const MARK: &str = "CREATE TABLE IF NOT EXISTS journalled(at INTEGER PRIMARY KEY)";

/// Whether the inventory says that `empty` has taken mail from this source.
pub(crate) fn marked(db: &rusqlite::Connection) -> Result<bool> {
    db.query_row(
        "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'journalled'",
        [],
        |r| r.get::<_, i64>(0),
    )
    .map(|n| n > 0)
    .map_err(|e| Error::Io(format!("the inventory: {e}")))
}

/// The job's inventory, when an older form of this tool wrote it. One by which `empty` has taken mail is refused
/// outright: what it knew of that mail cannot be had from the target.
pub(crate) fn older_inventory(job: &Job) -> Result<Option<PathBuf>> {
    let Some(path) = &job.inventory.path else {
        return Ok(None);
    };
    if crate::inventory::older_form(path)?.is_none() {
        return Ok(None);
    }
    if job.sorting.is_some() {
        let db = rusqlite::Connection::open(path)
            .map_err(|e| Error::Io(format!("the inventory: {e}")))?;
        if marked(&db)? || job.receipt_path().is_ok() && !records(job)?.is_empty() {
            return Err(Error::Refused(format!(
                "the inventory at {} was written by an older form of this tool, and empty has taken mail \
                 since: it is not made anew, and nothing is done with it",
                path.display()
            )));
        }
    }
    Ok(Some(path.clone()))
}

/// What a command that only reads says of an inventory of an older form.
pub(crate) fn refuse_older_inventory(job: &Job) -> Result<()> {
    match older_inventory(job)? {
        None => Ok(()),
        Some(path) => Err(Error::Refused(format!(
            "the inventory at {} was written by an older form of this tool: `cmli run` keeps it beside a new \
             one and takes what lies at the target for what was imported",
            path.display()
        ))),
    }
}

/// Every message `empty` ever announced or took from this job's source, once each. `verify` asks the target
/// for all of them, whatever the inventory knows. No journal gives an empty list.
pub fn records(job: &Job) -> Result<Vec<Record>> {
    let mut out: BTreeMap<Name, Record> = BTreeMap::new();
    for (_, record) in Journal::of(job)?.read()? {
        out.entry(record.name()).or_insert(record);
    }
    Ok(out.into_values().collect())
}

impl Journal {
    pub fn of(job: &Job) -> Result<Journal> {
        let mut path = job.receipt_path()?.into_os_string();
        path.push(".journal");
        Ok(Journal {
            path: path.into(),
            source: Place::source(&job.source),
            inventory: job
                .sorting
                .as_ref()
                .and_then(|_| job.inventory_path().ok())
                .map(Into::into),
        })
    }

    fn io(&self, e: std::io::Error) -> Error {
        Error::Io(format!("the journal {}: {e}", self.path.display()))
    }

    fn bytes(&self) -> Result<Vec<u8>> {
        match std::fs::read(&self.path) {
            Ok(b) => Ok(b),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(self.io(e)),
        }
    }

    /// Every finished line.
    fn read(&self) -> Result<Vec<(State, Record)>> {
        let bytes = self.bytes()?;
        let finished = &bytes[..finished(&bytes)];
        let mut out = Vec::new();
        for (n, text) in finished.split(|b| *b == b'\n').enumerate() {
            if text.is_empty() {
                continue;
            }
            let line: Line = serde_json::from_slice(text).map_err(|_| {
                Error::Refused(format!(
                    "the journal {} is damaged at line {}: it says what left the source, so nothing is done \
                     until it is whole again",
                    self.path.display(),
                    n + 1
                ))
            })?;
            if line.source != self.source {
                return Err(Error::Refused(format!(
                    "the journal {} belongs to another source or login",
                    self.path.display()
                )));
            }
            out.push((line.state, line.record));
        }
        Ok(out)
    }

    pub fn known(&self) -> Result<Known> {
        let mut out = Known::default();
        for (state, record) in self.read()? {
            let Some(gm) = record.gm else { continue };
            match state {
                State::Moved => out.moved.insert(gm, record),
                State::Moving => out.moving.insert(gm, record),
            };
        }
        out.moving.retain(|gm, _| !out.moved.contains_key(gm));
        Ok(out)
    }

    /// Records one step for these messages and returns only when it is on disk.
    pub fn record(&self, state: State, records: &[Record]) -> Result<()> {
        // Before the first line: an inventory that knows of a journal that is not there stops `verify`.
        if let Some(path) = self.inventory.as_ref().filter(|p| p.is_file()) {
            rusqlite::Connection::open(path)
                .and_then(|db| db.execute_batch(MARK))
                .map_err(|e| Error::Io(format!("the inventory {}: {e}", path.display())))?;
        }
        let mut text = Vec::new();
        for record in records {
            let line = Line {
                source: self.source.clone(),
                state,
                record: record.clone(),
            };
            serde_json::to_writer(&mut text, &line).map_err(|e| Error::Io(e.to_string()))?;
            text.push(b'\n');
        }
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options.open(&self.path).map_err(|e| self.io(e))?;
        // Jobs with inventories of their own can share this file: the length is read and the lines are added by
        // one of them at a time. The lock goes with the file.
        f.lock().map_err(|e| self.io(e))?;
        // A line cut short by an earlier stop must not end up in the middle of the file.
        let whole = finished(&self.bytes()?);
        f.set_len(whole as u64)
            .and_then(|()| std::io::Seek::seek(&mut f, std::io::SeekFrom::End(0)))
            .and_then(|_| f.write_all(&text))
            .and_then(|()| f.sync_all())
            .map_err(|e| self.io(e))
    }
}

/// The length of the lines that have their line end.
fn finished(bytes: &[u8]) -> usize {
    bytes.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_jobs_adding_to_one_journal_lose_no_line() {
        let path = std::env::temp_dir().join(format!("cmli-two-writers-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let journal = || Journal {
            path: path.clone(),
            source: Place {
                url: "imaps://mail.example.org".into(),
                who: "a".into(),
                act_as: None,
            },
            inventory: None,
        };
        std::thread::scope(|scope| {
            for job in 0..4 {
                let journal = journal();
                scope.spawn(move || {
                    for uid in 0..100 {
                        let record = Record {
                            gm: None,
                            folder: format!("job {job}"),
                            uidvalidity: 1,
                            uid,
                            sha256: "00".repeat(32),
                            size: 1,
                            server: "s".into(),
                            account: "a".into(),
                        };
                        journal.record(State::Moving, &[record]).unwrap();
                    }
                });
            }
        });
        assert_eq!(journal().read().unwrap().len(), 400);
        std::fs::remove_file(&path).unwrap();
    }
}
