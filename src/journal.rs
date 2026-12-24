// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! What `empty` moved into Gmail's Trash folder, so that a message the owner takes back out of it is left
//! alone from then on. One JSON line per message and step, appended and flushed; a half-written line is ignored.

use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// About to be moved into the Trash folder.
    Moving,
    /// Seen to have arrived there.
    Moved,
}

#[derive(Debug, Serialize, Deserialize)]
struct Line {
    url: String,
    user: String,
    gm: u64,
    state: State,
    /// `moving`: the UIDVALIDITY of All Mail and the uid it had there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    from: Option<(u64, u64)>,
}

/// This account's messages, by Gmail id.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Known {
    /// Seen in the Trash folder after a move.
    pub moved: BTreeSet<u64>,
    /// Announced, and never seen there: a run stopped during the move.
    pub moving: BTreeMap<u64, Option<(u64, u64)>>,
}

pub struct Journal {
    path: PathBuf,
    url: String,
    user: String,
}

impl Journal {
    pub fn new(path: PathBuf, url: &str, user: &str) -> Journal {
        Journal {
            path,
            url: url.to_owned(),
            user: user.to_owned(),
        }
    }

    fn io(&self, e: std::io::Error) -> Error {
        Error::Io(format!("the journal {}: {e}", self.path.display()))
    }

    pub fn read(&self) -> Result<Known> {
        let text = match std::fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Known::default()),
            Err(e) => return Err(self.io(e)),
        };
        let mut out = Known::default();
        for l in text
            .lines()
            .filter_map(|l| serde_json::from_str::<Line>(l).ok())
            .filter(|l| l.url == self.url && l.user == self.user)
        {
            match l.state {
                State::Moved => {
                    out.moved.insert(l.gm);
                }
                State::Moving => {
                    out.moving.insert(l.gm, l.from);
                }
            }
        }
        out.moving.retain(|gm, _| !out.moved.contains(gm));
        Ok(out)
    }

    /// Records one step for these messages and returns only when it is on disk.
    pub fn record(&self, state: State, ids: &[(u64, Option<(u64, u64)>)]) -> Result<()> {
        // A line cut short by an earlier stop must not swallow the first new one.
        let mut text = String::from("\n");
        for (gm, from) in ids {
            let line = Line {
                url: self.url.clone(),
                user: self.user.clone(),
                gm: *gm,
                state,
                from: *from,
            };
            text.push_str(&serde_json::to_string(&line).map_err(|e| Error::Io(e.to_string()))?);
            text.push('\n');
        }
        let mut options = std::fs::OpenOptions::new();
        options.append(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options.open(&self.path).map_err(|e| self.io(e))?;
        f.write_all(text.as_bytes())
            .and_then(|()| f.sync_all())
            .map_err(|e| self.io(e))
    }
}
