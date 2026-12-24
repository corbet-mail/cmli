// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! Reads the engine's archive, a local SQLite file, without changing it. cmli never trusts the
//! engine's own bookkeeping for a verdict: it hashes the stored messages itself.

use crate::error::{Error, Result};
use crate::headers;
use rusqlite::{Connection, OpenFlags};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct Mailbox {
    pub name: String,
    pub parent: Option<i64>,
    pub role: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Email {
    pub size: u64,
    pub sha256: [u8; 32],
    pub message_id: Option<String>,
    /// Local mailbox ids.
    pub mailboxes: Vec<i64>,
}

/// A message the target refused, as the engine recorded it.
#[derive(Debug, Clone)]
pub struct Refused {
    pub local_id: i64,
    pub reason: String,
}

/// An IMAP message's place in the source: folder, UIDVALIDITY, UID.
pub type ImapKey = (String, u64, u64);

#[derive(Debug, Default)]
pub struct Archive {
    pub mailboxes: BTreeMap<i64, Mailbox>,
    pub emails: BTreeMap<i64, Email>,
    /// Which archived email came from which IMAP message.
    pub imap: HashMap<ImapKey, i64>,
    pub refused: Vec<Refused>,
}

fn db(e: rusqlite::Error) -> Error {
    Error::Io(format!("the archive could not be read: {e}"))
}

/// What the engine could not export and will try again: the object type and its local id.
pub fn export_failures(path: &Path) -> Result<Vec<(String, i64)>> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(db)?;
    let mut st = conn
        .prepare("SELECT type_name, local_id FROM export_retry")
        .map_err(db)?;
    let rows = st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(db)?;
    rows.collect::<std::result::Result<_, _>>().map_err(db)
}

/// The header block of a message: everything up to the first empty line, at most 64 KiB.
pub fn header_block(data: &[u8]) -> &[u8] {
    let head = &data[..data.len().min(64 * 1024)];
    let end = head
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .or_else(|| head.windows(2).position(|w| w == b"\n\n").map(|p| p + 2))
        .unwrap_or(head.len());
    &head[..end]
}

impl Archive {
    pub fn open(path: &Path) -> Result<Archive> {
        if !path.is_file() {
            return Err(Error::Config(format!(
                "there is no archive at {}: run the job first",
                path.display()
            )));
        }
        let conn =
            Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(db)?;
        let mut a = Archive::default();

        let mut st = conn
            .prepare("SELECT id, name, parent_id, role FROM mailboxes")
            .map_err(db)?;
        let rows = st
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    Mailbox {
                        name: r.get(1)?,
                        parent: r.get(2)?,
                        role: r.get(3)?,
                    },
                ))
            })
            .map_err(db)?;
        for row in rows {
            let (id, m) = row.map_err(db)?;
            a.mailboxes.insert(id, m);
        }

        let mut st = conn
            .prepare(
                "SELECT e.id, e.mailbox_ids, b.data FROM emails e JOIN blobs b ON b.id = e.blob_id",
            )
            .map_err(db)?;
        let mut rows = st.query([]).map_err(db)?;
        while let Some(r) = rows.next().map_err(db)? {
            let id: i64 = r.get(0).map_err(db)?;
            let ids: String = r.get(1).map_err(db)?;
            let data =
                r.get_ref(2).map_err(db)?.as_blob().map_err(|e| {
                    Error::Io(format!("the archive holds an unreadable message: {e}"))
                })?;
            let mailboxes: Vec<i64> = serde_json::from_str(&ids).map_err(|e| {
                Error::Io(format!("the archive holds an unreadable mailbox list: {e}"))
            })?;
            a.emails.insert(
                id,
                Email {
                    size: data.len() as u64,
                    sha256: Sha256::digest(data).into(),
                    message_id: headers::message_id(header_block(data)),
                    mailboxes,
                },
            );
        }

        let mut st = conn
            .prepare("SELECT folder, uidvalidity, uid, local_id FROM sync_id_imap WHERE type_name = 'email'")
            .map_err(db)?;
        let rows = st
            .query_map([], |r| {
                Ok((
                    (
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)? as u64,
                        r.get::<_, i64>(2)? as u64,
                    ),
                    r.get::<_, i64>(3)?,
                ))
            })
            .map_err(db)?;
        for row in rows {
            let (key, local) = row.map_err(db)?;
            a.imap.insert(key, local);
        }

        let mut st = conn
            // The engine writes the JMAP type name (`Email`) into its export tables.
            .prepare("SELECT local_id, reason FROM export_refused WHERE type_name = 'email' COLLATE NOCASE")
            .map_err(db)?;
        let rows = st
            .query_map([], |r| {
                Ok(Refused {
                    local_id: r.get(0)?,
                    reason: r.get(1)?,
                })
            })
            .map_err(db)?;
        for row in rows {
            a.refused.push(row.map_err(db)?);
        }
        Ok(a)
    }

    /// `Parent/Child` for a mailbox, from the archive's own tree.
    pub fn path(&self, id: i64) -> String {
        let mut parts = Vec::new();
        let mut at = Some(id);
        let mut guard = 0;
        while let Some(i) = at {
            let Some(m) = self.mailboxes.get(&i) else {
                break;
            };
            parts.push(m.name.clone());
            at = m.parent;
            guard += 1;
            if guard > 64 {
                break;
            }
        }
        parts.reverse();
        parts.join("/")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_header_block_ends_at_the_first_empty_line() {
        assert_eq!(
            header_block(b"A: 1\r\nB: 2\r\n\r\nbody"),
            b"A: 1\r\nB: 2\r\n\r\n"
        );
        assert_eq!(header_block(b"A: 1\n\nbody"), b"A: 1\n\n");
        assert_eq!(header_block(b"A: 1"), b"A: 1");
    }
}
