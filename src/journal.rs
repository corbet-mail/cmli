// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! What `empty` itself moved into Gmail's Trash folder, so that a later run removes from there only those
//! messages and never what the owner put there. One JSON line per message and step, appended and flushed
//! before the step it announces; a half-written last line is ignored.

use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// About to be moved into the Trash folder.
    Moving,
    /// Seen to have arrived there, under the uid recorded with it.
    Moved,
    /// Removed from the Trash folder.
    Removed,
}

#[derive(Debug, Serialize, Deserialize)]
struct Line {
    url: String,
    user: String,
    gm: u64,
    size: u64,
    state: State,
    /// The Trash folder's UIDVALIDITY and the uid there (`moved` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    at: Option<(u64, u64)>,
}

/// One message as the journal knows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub gm: u64,
    pub size: u64,
    /// Where it arrived in the Trash folder; unknown when a run stopped during the move.
    pub at: Option<(u64, u64)>,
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

    /// This account's messages that were moved (or about to be) and not yet removed, by Gmail id.
    pub fn pending(&self) -> Result<BTreeMap<u64, Entry>> {
        let text = match std::fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(e) => return Err(self.io(e)),
        };
        let mut out = BTreeMap::new();
        for l in text
            .lines()
            .filter_map(|l| serde_json::from_str::<Line>(l).ok())
            .filter(|l| l.url == self.url && l.user == self.user)
        {
            let entry = Entry {
                gm: l.gm,
                size: l.size,
                at: l.at,
            };
            match l.state {
                State::Moving | State::Moved => out.insert(l.gm, entry),
                State::Removed => out.remove(&l.gm),
            };
        }
        Ok(out)
    }

    /// Records one step for these messages and returns only when it is on disk.
    pub fn record(&self, state: State, messages: &[Entry]) -> Result<()> {
        // A line cut short by an earlier stop must not swallow the first new one.
        let mut text = String::from("\n");
        for m in messages {
            let line = Line {
                url: self.url.clone(),
                user: self.user.clone(),
                gm: m.gm,
                size: m.size,
                state,
                at: m.at,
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
