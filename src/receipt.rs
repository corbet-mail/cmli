// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! The receipt: what `verify` proved, in a form `empty` can rely on. Written only when everything
//! the import should have brought is proven to be at the target.

use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const VERSION: u32 = 3;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub version: u32,
    /// Seconds since the epoch.
    pub created: u64,
    pub source: Place,
    pub target: Place,
    pub folders: Vec<Folder>,
    /// The largest message the target accepts, as `verify` knew it.
    #[serde(default)]
    pub target_limit: Option<u64>,
    /// Source messages larger than that. They are in no folder list here, so `empty` never touches them.
    #[serde(default)]
    pub too_large: u64,
    /// A sorted run: the messages the source listed, and why those in no folder list here stay.
    #[serde(default)]
    pub listed: u64,
    #[serde(default)]
    pub stays: BTreeMap<String, u64>,
    /// The job, the table and the filters `verify` ran with. Receipts of older versions have none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Place {
    pub url: String,
    /// The login for a source, the account name for a target.
    pub who: String,
    /// A source signed in to as a master user: whose mail the login opens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act_as: Option<String>,
}

impl Place {
    /// The source a job names, with everything that says whose mail it is.
    pub fn source(s: &crate::job::Source) -> Place {
        Place {
            url: s.url.clone().unwrap_or_default(),
            who: s.user.clone().unwrap_or_default(),
            act_as: s.act_as.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Folder {
    pub name: String,
    pub uidvalidity: u64,
    /// `[uid, size]` of every message proven to be at the target.
    pub messages: Vec<(u64, u64)>,
    /// Gmail: `X-GM-MSGID` by uid. A receipt without them cannot empty a Gmail source.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub gm_msgids: BTreeMap<u64, u64>,
    /// By uid: the copy at the target that proves the message. `empty` asks for it again before it moves.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub arrived: BTreeMap<u64, Arrived>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Arrived {
    /// The account of the target that holds it.
    pub account: String,
    /// The blob id of the email there.
    pub blob: String,
    /// The SHA-256 of its content, as hex.
    pub sha256: String,
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl Receipt {
    pub fn total(&self) -> u64 {
        self.folders.iter().map(|f| f.messages.len() as u64).sum()
    }

    pub fn write(&self, path: &Path) -> Result<()> {
        let text = serde_json::to_string(self).map_err(|e| Error::Io(e.to_string()))?;
        // Written whole or not at all: a half-written receipt must never be readable.
        let part = path.with_extension("part");
        std::fs::write(&part, text)
            .and_then(|()| std::fs::rename(&part, path))
            .map_err(|e| {
                Error::Io(format!(
                    "the receipt could not be written to {}: {e}",
                    path.display()
                ))
            })
    }

    pub fn read(path: &Path) -> Result<Receipt> {
        let text = std::fs::read_to_string(path).map_err(|e| {
            Error::Refused(format!(
                "there is no usable receipt at {}: {e}; run verify first",
                path.display()
            ))
        })?;
        let r: Receipt = serde_json::from_str(&text).map_err(|e| {
            Error::Refused(format!(
                "the receipt at {} is unreadable: {e}",
                path.display()
            ))
        })?;
        if r.version != VERSION {
            return Err(Error::Refused(format!(
                "the receipt has version {}, this tool reads {VERSION}",
                r.version
            )));
        }
        // Two messages on one copy: the second would leave the source on a copy that stands for the first.
        let mut named = std::collections::HashSet::new();
        if r.folders
            .iter()
            .flat_map(|f| f.arrived.values())
            .any(|a| !named.insert((&a.account, &a.blob)))
        {
            return Err(Error::Refused(format!(
                "the receipt at {} names one copy at the target for two messages: run verify again",
                path.display()
            )));
        }
        Ok(r)
    }

    /// Removes a receipt that no longer describes the truth. Only a file this tool wrote is touched.
    /// A receipt that stays usable is a failure: `empty` would act on it.
    pub fn discard(path: &Path) -> Result<()> {
        match std::fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(Error::Io(format!(
                "the earlier receipt {} cannot be removed: {e}",
                path.display()
            ))),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Receipt {
        Receipt {
            version: VERSION,
            created: 1,
            source: Place {
                url: "imaps://imap.example.org".into(),
                who: "person".into(),
                act_as: None,
            },
            target: Place {
                url: "https://mail.example.net".into(),
                who: "person".into(),
                act_as: None,
            },
            folders: vec![Folder {
                name: "INBOX".into(),
                uidvalidity: 7,
                messages: vec![(1, 100), (2, 200)],
                gm_msgids: BTreeMap::new(),
                arrived: BTreeMap::new(),
            }],
            target_limit: None,
            too_large: 0,
            listed: 0,
            stays: BTreeMap::new(),
            fingerprint: None,
        }
    }

    #[test]
    fn a_receipt_survives_a_round_trip_and_counts_its_messages() {
        let dir = std::env::temp_dir().join(format!("cmli-receipt-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("r.json");
        let r = sample();
        r.write(&path).unwrap();
        assert_eq!(Receipt::read(&path).unwrap(), r);
        assert_eq!(r.total(), 2);
        Receipt::discard(&path).unwrap();
        Receipt::discard(&path).unwrap();
        // what cannot be removed is said
        assert!(Receipt::discard(&dir).is_err());
        assert!(Receipt::read(&path).is_err());
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn a_receipt_of_another_version_is_refused() {
        let dir = std::env::temp_dir().join(format!("cmli-receipt-v-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("r.json");
        let mut r = sample();
        r.version = 99;
        r.write(&path).unwrap();
        assert!(matches!(Receipt::read(&path), Err(Error::Refused(_))));
        Receipt::discard(&path).unwrap();
        let _ = std::fs::remove_dir(&dir);
    }
}
