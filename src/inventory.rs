// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! The inventory: one local SQLite file that holds, for every message of an old mailbox, the facts a sorter
//! decides on and nothing of the message's body: who sent it, to which of our addresses (plus part included),
//! when, how big, under which labels, in which conversation, whether it looks like a list or an automatic
//! message, and whether the owner ever wrote to that sender.
//!
//! The survey fills it from the source (headers only, never the body), `report` reads it back, and a sorter's
//! dry run can be replayed from it without the network. A run that was interrupted continues where it stopped.
//! The file holds the addresses of the owner's correspondents: it is private data and stays on the machine.

use crate::dates;
use crate::error::{Error, Result};
use crate::headers;
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// The form of the file. One written by an older form is never read: what it says of mail that arrived or
/// left may be wrong, and it is set aside and made anew.
const SCHEMA_VERSION: i64 = 2;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta(
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS folders(
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  role TEXT,
  uidvalidity INTEGER NOT NULL DEFAULT 0,
  last_uid INTEGER NOT NULL DEFAULT 0,
  exists_count INTEGER NOT NULL DEFAULT 0,
  done INTEGER NOT NULL DEFAULT 0,
  read INTEGER NOT NULL DEFAULT 1,
  left_out TEXT,
  label TEXT,
  sent INTEGER NOT NULL DEFAULT 0,
  -- the folder's change number up to which the flags of its messages were read
  modseq INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS messages(
  id INTEGER PRIMARY KEY,
  folder INTEGER NOT NULL REFERENCES folders(id),
  uid INTEGER NOT NULL,
  size INTEGER NOT NULL,
  received INTEGER,
  year INTEGER,
  seen INTEGER NOT NULL,
  flags TEXT NOT NULL DEFAULT '',
  message_id TEXT,
  in_reply_to TEXT,
  gm_msgid TEXT,
  thread TEXT,
  from_addr TEXT,
  from_domain TEXT,
  from_group TEXT,
  list_id TEXT,
  list_unsub INTEGER NOT NULL DEFAULT 0,
  precedence TEXT,
  auto_submitted TEXT,
  bulk INTEGER NOT NULL DEFAULT 0,
  auto INTEGER NOT NULL DEFAULT 0,
  sent INTEGER NOT NULL DEFAULT 0,
  -- decoded; NULL only for a message stored before subjects were kept
  subject TEXT,
  -- the sender's display name, decoded; NULL only for a message stored before names were kept
  from_name TEXT,
  UNIQUE(folder, uid)
);
CREATE INDEX IF NOT EXISTS messages_from ON messages(from_addr);
CREATE INDEX IF NOT EXISTS messages_group ON messages(from_group);
CREATE INDEX IF NOT EXISTS messages_thread ON messages(thread);
CREATE INDEX IF NOT EXISTS messages_reply ON messages(in_reply_to);

CREATE TABLE IF NOT EXISTS recipients(
  message INTEGER NOT NULL,
  field TEXT NOT NULL,
  address TEXT NOT NULL,
  base TEXT NOT NULL,
  tag TEXT,
  grp TEXT NOT NULL,
  name TEXT,
  PRIMARY KEY(message, field, address)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS recipients_address ON recipients(address);

CREATE TABLE IF NOT EXISTS labels(
  message INTEGER NOT NULL,
  label TEXT NOT NULL,
  PRIMARY KEY(message, label)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS labels_label ON labels(label);

-- What the owner sent, kept for good: who he wrote to and his conversations stay known after the sent mail
-- has left the inventory. `own` = an address sent from, `wrote` = a recipient (with its registrable domain),
-- `thread` and `msgid` = of a sent message.
CREATE TABLE IF NOT EXISTS his(
  kind TEXT NOT NULL,
  value TEXT NOT NULL,
  grp TEXT,
  PRIMARY KEY(kind, value)
) WITHOUT ROWID;

CREATE TRIGGER IF NOT EXISTS his_from_new AFTER INSERT ON messages WHEN new.sent = 1 BEGIN
  INSERT OR IGNORE INTO his(kind, value) SELECT 'own', new.from_addr WHERE new.from_addr IS NOT NULL;
  INSERT OR IGNORE INTO his(kind, value) SELECT 'thread', new.thread WHERE new.thread IS NOT NULL;
  INSERT OR IGNORE INTO his(kind, value) SELECT 'msgid', new.message_id WHERE new.message_id IS NOT NULL;
END;

CREATE TRIGGER IF NOT EXISTS his_to_new AFTER INSERT ON recipients
WHEN new.field IN ('to', 'cc', 'bcc') AND (SELECT sent FROM messages WHERE id = new.message) = 1 BEGIN
  INSERT OR IGNORE INTO his(kind, value, grp) VALUES('wrote', new.address, new.grp);
END;

CREATE TRIGGER IF NOT EXISTS his_on_change AFTER UPDATE OF sent ON messages WHEN new.sent = 1 BEGIN
  INSERT OR IGNORE INTO his(kind, value) SELECT 'own', new.from_addr WHERE new.from_addr IS NOT NULL;
  INSERT OR IGNORE INTO his(kind, value) SELECT 'thread', new.thread WHERE new.thread IS NOT NULL;
  INSERT OR IGNORE INTO his(kind, value) SELECT 'msgid', new.message_id WHERE new.message_id IS NOT NULL;
  INSERT OR IGNORE INTO his(kind, value, grp)
    SELECT 'wrote', address, grp FROM recipients WHERE message = new.id AND field IN ('to', 'cc', 'bcc');
END;

-- an inventory written before `his` was kept
INSERT OR IGNORE INTO his(kind, value)
  SELECT 'own', from_addr FROM messages WHERE sent = 1 AND from_addr IS NOT NULL;
INSERT OR IGNORE INTO his(kind, value)
  SELECT 'thread', thread FROM messages WHERE sent = 1 AND thread IS NOT NULL;
INSERT OR IGNORE INTO his(kind, value)
  SELECT 'msgid', message_id FROM messages WHERE sent = 1 AND message_id IS NOT NULL;
INSERT OR IGNORE INTO his(kind, value, grp)
  SELECT 'wrote', r.address, r.grp FROM recipients r JOIN messages m ON m.id = r.message
  WHERE m.sent = 1 AND r.field IN ('to', 'cc', 'bcc');

-- The addresses the owner sent from.
DROP VIEW IF EXISTS written_groups;
DROP VIEW IF EXISTS written_to;
DROP VIEW IF EXISTS own_addresses;
DROP VIEW IF EXISTS his_threads;
DROP VIEW IF EXISTS his_message_ids;
CREATE VIEW own_addresses AS SELECT value AS address FROM his WHERE kind = 'own';

-- The addresses the owner wrote to (not counting the owner's own), and their registrable domains.
CREATE VIEW written_to AS
  SELECT value AS address FROM his WHERE kind = 'wrote' AND value NOT IN (SELECT address FROM own_addresses);
CREATE VIEW written_groups AS
  SELECT DISTINCT grp FROM his WHERE kind = 'wrote' AND value NOT IN (SELECT address FROM own_addresses);

-- Conversations the owner took part in, and messages the owner answered or was answered in.
CREATE VIEW his_threads AS SELECT value AS thread FROM his WHERE kind = 'thread';
CREATE VIEW his_message_ids AS SELECT value AS message_id FROM his WHERE kind = 'msgid';

-- A service that has a folder of its own somewhere: it keeps it, however few messages are left.
CREATE TABLE IF NOT EXISTS own_folders(
  name TEXT PRIMARY KEY
) WITHOUT ROWID;

-- What a sorted run has fetched: one file per message in the staging tree, kept with its digest so that the
-- target can be checked against it. `gone` marks a message the source no longer had when it was asked for.
CREATE TABLE IF NOT EXISTS fetched(
  message INTEGER PRIMARY KEY,
  state TEXT NOT NULL,
  dir TEXT,
  file TEXT,
  size INTEGER,
  sha256 TEXT,
  uidvalidity INTEGER
);

-- For a JMAP account: the id of a message and the ids of the folders it is in (comma separated).
CREATE TABLE IF NOT EXISTS jmap(
  message INTEGER PRIMARY KEY,
  id TEXT NOT NULL UNIQUE,
  mailboxes TEXT NOT NULL,
  -- the id of the content: it stays when the server gives the message another id
  blob TEXT
);

-- The sorter's decision for every message: which table row took it and where it goes.
-- messages of the inventory that the source no longer had when it was last surveyed
CREATE TABLE IF NOT EXISTS absent(message INTEGER PRIMARY KEY);
-- the first and the last survey that saw a message at this place: whether two places were ever there at once
CREATE TABLE IF NOT EXISTS sighted(
  folder TEXT NOT NULL,
  uidvalidity INTEGER NOT NULL,
  uid INTEGER NOT NULL,
  first INTEGER NOT NULL,
  last INTEGER NOT NULL,
  PRIMARY KEY(folder, uidvalidity, uid)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS outcomes(
  message INTEGER PRIMARY KEY,
  row INTEGER,
  kind TEXT NOT NULL,
  target TEXT NOT NULL,
  folder TEXT
);
";

/// The header lines the inventory reads, as one block, for sources that hold whole messages.
pub const FIELDS: &[&str] = &[
    "message-id",
    "in-reply-to",
    "date",
    "from",
    "to",
    "cc",
    "bcc",
    "delivered-to",
    "x-original-to",
    "envelope-to",
    "list-id",
    "list-unsubscribe",
    "precedence",
    "auto-submitted",
    "subject",
];

/// The recipient fields that are kept, in the words the store uses.
const RECIPIENT_FIELDS: &[&str] = &[
    "to",
    "cc",
    "bcc",
    "delivered-to",
    "x-original-to",
    "envelope-to",
];

/// One message as a source gives it to the inventory.
#[derive(Debug, Clone, Default)]
pub struct Rec {
    /// The server's uid, or the position in the file or folder for a local source.
    pub uid: u64,
    pub size: u64,
    /// The date the mail arrived (seconds since 1970), when the source knows it.
    pub received: Option<i64>,
    pub seen: bool,
    pub flags: String,
    pub gm_msgid: Option<String>,
    pub thread: Option<String>,
    /// Labels as text (already decoded).
    pub labels: Vec<String>,
    /// The raw header lines; only the fields in [`FIELDS`] are looked at.
    pub header: Vec<u8>,
    /// The owner wrote this message (it is in a sent folder or carries the sent label).
    pub sent: bool,
    /// For a JMAP account: the message's id and the ids of its folders (comma separated).
    pub jmap: Option<(String, String)>,
}

/// What the header says, reduced to what the sorter decides on.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Facts {
    pub message_id: Option<String>,
    pub in_reply_to: Option<String>,
    pub date: Option<i64>,
    pub from: Vec<String>,
    /// `(field, address)` for every recipient field kept.
    pub recipients: Vec<(&'static str, String)>,
    /// The display names, one for each of `recipients`, and the sender's. Private.
    pub recipient_names: Vec<String>,
    pub from_name: String,
    pub list_id: Option<String>,
    pub list_unsub: bool,
    pub precedence: Option<String>,
    pub auto_submitted: Option<String>,
    /// Decoded; empty when the message has none. Private: never in a log or an error text.
    pub subject: String,
}

fn angle(value: &str) -> String {
    match (value.find('<'), value.rfind('>')) {
        (Some(a), Some(b)) if a < b => value[a + 1..b].trim().to_owned(),
        _ => value.trim().to_owned(),
    }
}

impl Facts {
    pub fn from_header(block: &[u8]) -> Facts {
        let first = |name: &str| headers::values(block, name).into_iter().next();
        let mut facts = Facts {
            message_id: headers::message_id(block),
            in_reply_to: first("in-reply-to")
                .map(|v| angle(&v))
                .filter(|v| !v.is_empty()),
            date: first("date").and_then(|d| dates::parse_rfc2822(&d)),
            list_id: first("list-id")
                .map(|v| angle(&v))
                .filter(|v| !v.is_empty()),
            list_unsub: !headers::values(block, "list-unsubscribe").is_empty(),
            precedence: first("precedence").map(|v| v.to_ascii_lowercase()),
            auto_submitted: first("auto-submitted").map(|v| v.to_ascii_lowercase()),
            subject: headers::subject(block),
            ..Facts::default()
        };
        let from = headers::mailboxes(block, "from");
        facts.from_name = from.first().map(|f| f.1.clone()).unwrap_or_default();
        facts.from = from.into_iter().map(|f| f.0).collect();
        for field in RECIPIENT_FIELDS {
            for (address, name) in headers::mailboxes(block, field) {
                if !facts.recipients.contains(&(*field, address.clone())) {
                    facts.recipients.push((field, address));
                    facts.recipient_names.push(name);
                }
            }
        }
        facts
    }

    /// Mail that says it was sent in bulk (`Precedence: bulk|list|junk`).
    pub fn bulk(&self) -> bool {
        matches!(self.precedence.as_deref(), Some("bulk" | "list" | "junk"))
    }

    /// Mail that says a machine wrote it (`Auto-Submitted` other than `no`).
    pub fn auto(&self) -> bool {
        self.auto_submitted
            .as_deref()
            .is_some_and(|v| !v.starts_with("no"))
    }
}

/// What the inventory needs to know about a folder before its messages arrive.
#[derive(Debug, Clone, Default)]
pub struct FolderInfo {
    /// The name as the source gives it (an IMAP folder name stays exactly as the server wrote it).
    pub name: String,
    pub role: Option<String>,
    /// Messages are read from this folder (false for a Gmail label, whose messages are read through All Mail).
    pub read: bool,
    /// Why the import leaves the folder out, when it does.
    pub left_out: Option<String>,
    /// The label a not-read folder stands for.
    pub label: Option<String>,
    /// Everything in the folder was written by the owner.
    pub sent: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct FolderState {
    pub id: i64,
    /// The highest uid already in the inventory (0 for a folder not seen before or one that was renumbered).
    pub last_uid: u64,
    /// The change number up to which flags were read (0: none, read them all).
    pub modseq: u64,
}

/// A commit is on the disk when it returns, also through a power failure: the inventory records what was
/// sent to the target and moved there, and a row lost would file a message twice.
const DURABLE: &str = "PRAGMA synchronous = FULL; PRAGMA foreign_keys = OFF;";

/// The form of the file at `path`, when it is older than the one written here.
pub(crate) fn older_form(path: &Path) -> Result<Option<i64>> {
    if !path.is_file() {
        return Ok(None);
    }
    let db = Connection::open(path).map_err(sql)?;
    let version: i64 = db
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(sql)?;
    Ok((1..SCHEMA_VERSION).contains(&version).then_some(version))
}

/// Where a file of an older form is kept.
fn kept_as(path: &Path, version: i64) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".form{version}"));
    name.into()
}

/// Whether the file at `path` was made anew beside an older one.
pub(crate) fn has_older_beside(path: &Path) -> bool {
    (1..SCHEMA_VERSION).any(|v| kept_as(path, v).exists())
}

/// Keeps a file of an older form beside the place of the new one.
pub(crate) fn set_aside(path: &Path) -> Result<()> {
    let Some(version) = older_form(path)? else {
        return Ok(());
    };
    let kept = kept_as(path, version);
    if kept.exists() {
        return Err(Error::Refused(format!(
            "{} is there already: move it away",
            kept.display()
        )));
    }
    let db = Connection::open(path).map_err(sql)?;
    // what lies in the write-ahead log goes into the file, or it would be left behind
    let mode: String = db
        .query_row("PRAGMA journal_mode = DELETE", [], |r| r.get(0))
        .map_err(sql)?;
    if !mode.eq_ignore_ascii_case("delete") {
        return Err(Error::Refused(
            "the inventory is in use by another program".into(),
        ));
    }
    drop(db);
    std::fs::rename(path, kept)?;
    Ok(())
}

pub struct Store {
    db: Connection,
    in_memory: bool,
}

fn sql(e: rusqlite::Error) -> Error {
    Error::Io(format!("the inventory: {e}"))
}

impl Store {
    /// Opens (or creates) the inventory at `path`, or a private in-memory one when there is no path.
    /// An existing file must belong to the same source: `identity` names it (never a secret).
    pub fn open(path: Option<&Path>, identity: &str) -> Result<Store> {
        let db = match path {
            Some(p) => {
                let db = Connection::open(p).map_err(sql)?;
                // The file names the owner's correspondents: only its owner may read it.
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600))?;
                }
                db
            }
            None => Connection::open_in_memory().map_err(sql)?,
        };
        let in_memory = path.is_none();
        if !in_memory {
            // A reader (the report) may look while a survey is still writing.
            let _: String = db
                .query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))
                .map_err(sql)?;
        }
        db.execute_batch(DURABLE).map_err(sql)?;
        let version: i64 = db
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(sql)?;
        if version != 0 && version != SCHEMA_VERSION {
            return Err(Error::Refused(format!(
                "the inventory file has schema {version}; this tool writes schema {SCHEMA_VERSION}"
            )));
        }
        db.execute_batch(SCHEMA).map_err(sql)?;
        add_missing_columns(&db)?;
        db.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION}"))
            .map_err(sql)?;
        let store = Store { db, in_memory };
        match store.meta("identity")? {
            Some(have) if have != identity => {
                return Err(Error::Refused(
                    "the inventory file belongs to another source; use another file, or move this one away".into(),
                ));
            }
            Some(_) => {}
            None => store.set_meta("identity", identity)?,
        }
        if store.meta("subjects")?.is_none() {
            // Messages stored before subjects were kept are read once more: their folders start over, and
            // every row is replaced where it stands.
            store
                .db
                .execute(
                    "UPDATE folders SET last_uid = 0 WHERE id IN (SELECT folder FROM messages WHERE subject IS NULL)",
                    [],
                )
                .map_err(sql)?;
            store.set_meta("subjects", "1")?;
        }
        if store.meta("names")?.is_none() {
            // the same for display names; a message the source no longer has stays as it is
            store
                .db
                .execute(
                    "UPDATE folders SET last_uid = 0 WHERE id IN (SELECT folder FROM messages WHERE from_name IS NULL)",
                    [],
                )
                .map_err(sql)?;
            store.set_meta("names", "1")?;
        }
        if store.meta("created")?.is_none() {
            store.set_meta("created", &now().to_string())?;
        }
        Ok(store)
    }

    /// Opens an existing inventory for reading and writing (the sorter records its outcomes in it).
    pub fn open_existing_rw(path: &Path) -> Result<Store> {
        if !path.is_file() {
            return Err(Error::Config(format!(
                "there is no inventory at {}; run the survey first",
                path.display()
            )));
        }
        let db = Connection::open(path).map_err(sql)?;
        let version: i64 = db
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(sql)?;
        if version != SCHEMA_VERSION {
            return Err(Error::Refused(format!(
                "the file at {} is not an inventory this tool writes (schema {version})",
                path.display()
            )));
        }
        db.execute_batch(DURABLE).map_err(sql)?;
        // An older file gains the tables and columns added since (all additive).
        db.execute_batch(SCHEMA).map_err(sql)?;
        add_missing_columns(&db)?;
        Ok(Store {
            db,
            in_memory: false,
        })
    }

    /// Opens an existing inventory for reading only.
    pub fn open_existing(path: &Path) -> Result<Store> {
        if !path.is_file() {
            return Err(Error::Config(format!(
                "there is no inventory at {}; run the survey with an [inventory] path first",
                path.display()
            )));
        }
        let db = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(sql)?;
        let version: i64 = db
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(sql)?;
        if version != SCHEMA_VERSION {
            return Err(Error::Refused(format!(
                "the file at {} is not an inventory this tool reads (schema {version})",
                path.display()
            )));
        }
        Ok(Store {
            db,
            in_memory: false,
        })
    }

    pub fn is_in_memory(&self) -> bool {
        self.in_memory
    }

    pub fn db(&self) -> &Connection {
        &self.db
    }

    pub fn db_mut(&mut self) -> &mut Connection {
        &mut self.db
    }

    pub fn meta(&self, key: &str) -> Result<Option<String>> {
        self.db
            .query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
            .optional()
            .map_err(sql)
    }

    pub fn set_meta(&self, key: &str, value: &str) -> Result<()> {
        self.db
            .execute(
                "INSERT INTO meta(key, value) VALUES(?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )
            .map_err(sql)?;
        Ok(())
    }

    /// Registers a folder before its messages are read. With `resume` a folder that was read before with the
    /// same `uidvalidity` keeps what it has and says where to go on; otherwise it starts empty.
    pub fn begin_folder(
        &mut self,
        info: &FolderInfo,
        uidvalidity: u64,
        exists: u64,
        resume: bool,
    ) -> Result<FolderState> {
        let tx = self.db.transaction().map_err(sql)?;
        let known: Option<(i64, i64, i64, i64)> = tx
            .query_row(
                "SELECT id, uidvalidity, last_uid, modseq FROM folders WHERE name = ?1",
                [&info.name],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(sql)?;
        let (id, last_uid, modseq) = match known {
            Some((id, validity, last, modseq)) if resume && validity as u64 == uidvalidity => {
                (id, last, modseq)
            }
            Some((id, ..)) => {
                clear_folder(&tx, id)?;
                (id, 0, 0)
            }
            None => {
                tx.execute("INSERT INTO folders(name) VALUES(?1)", [&info.name])
                    .map_err(sql)?;
                (tx.last_insert_rowid(), 0, 0)
            }
        };
        tx.execute(
            "UPDATE folders SET role = ?2, uidvalidity = ?3, last_uid = ?4, exists_count = ?5, done = 0, read = ?6, left_out = ?7, label = ?8, sent = ?9, modseq = ?10 WHERE id = ?1",
            params![
                id,
                info.role,
                uidvalidity as i64,
                last_uid,
                exists as i64,
                info.read,
                info.left_out,
                info.label,
                info.sent,
                modseq
            ],
        )
        .map_err(sql)?;
        tx.commit().map_err(sql)?;
        Ok(FolderState {
            id,
            last_uid: last_uid as u64,
            modseq: modseq as u64,
        })
    }

    /// How many messages of the folder are in the inventory.
    pub fn count(&self, folder: i64) -> Result<u64> {
        let n: i64 = self
            .db
            .query_row(
                "SELECT COUNT(*) FROM messages WHERE folder = ?1",
                [folder],
                |r| r.get(0),
            )
            .map_err(sql)?;
        Ok(n.max(0) as u64)
    }

    /// The uids of the folder's messages that are in the inventory.
    pub fn uids(&self, folder: i64) -> Result<HashSet<u64>> {
        let mut st = self
            .db
            .prepare("SELECT uid FROM messages WHERE folder = ?1")
            .map_err(sql)?;
        st.query_map([folder], |r| r.get::<_, i64>(0).map(|u| u as u64))
            .map_err(sql)?
            .collect::<std::result::Result<_, _>>()
            .map_err(sql)
    }

    /// Forgets the folder's messages that the source no longer holds. One that a sorted run has fetched stays:
    /// its copy is still to be proven.
    pub fn keep_uids(&mut self, folder: i64, present: &HashSet<u64>) -> Result<()> {
        let mut gone = Vec::new();
        {
            let mut st = self
                .db
                .prepare(
                    "SELECT id, uid FROM messages WHERE folder = ?1
                     AND id NOT IN (SELECT message FROM fetched WHERE state = 'kept')",
                )
                .map_err(sql)?;
            let rows = st
                .query_map([folder], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))
                .map_err(sql)?;
            for row in rows {
                let (id, uid) = row.map_err(sql)?;
                if !present.contains(&(uid as u64)) {
                    gone.push(id);
                }
            }
        }
        for id in gone {
            self.forget(id)?;
        }
        // also what is listed and was not described: it is there, beside the others
        self.db
            .execute_batch("CREATE TEMP TABLE IF NOT EXISTS listed(folder INTEGER, uid INTEGER)")
            .map_err(sql)?;
        let tx = self.db.transaction().map_err(sql)?;
        {
            let mut add = tx
                .prepare("INSERT INTO listed(folder, uid) VALUES(?1, ?2)")
                .map_err(sql)?;
            for uid in present {
                add.execute(params![folder, *uid as i64]).map_err(sql)?;
            }
        }
        tx.commit().map_err(sql)
    }

    /// Notes up to which change number the folder's flags are now read.
    pub fn set_modseq(&mut self, folder: i64, modseq: u64) -> Result<()> {
        self.db
            .execute(
                "UPDATE folders SET modseq = ?2 WHERE id = ?1",
                params![folder, modseq as i64],
            )
            .map_err(sql)?;
        Ok(())
    }

    /// Stores a chunk of messages and moves the folder's resume point past them, in one transaction:
    /// an interruption leaves either all of the chunk or none of it.
    pub fn add_chunk(&mut self, folder: i64, recs: &[Rec]) -> Result<()> {
        let tx = self.db.transaction().map_err(sql)?;
        let mut highest = 0u64;
        // a message id is never given out twice: what is recorded about a message stays with it or with none
        let mut next: i64 = tx
            .query_row(
                "SELECT MAX(COALESCE((SELECT CAST(value AS INTEGER) FROM meta WHERE key = 'next_message'), 1),
                            COALESCE((SELECT MAX(id) FROM messages), 0) + 1)",
                [],
                |r| r.get(0),
            )
            .map_err(sql)?;
        {
            let mut message = tx
                .prepare_cached(
                    "INSERT INTO messages(folder, uid, size, received, year, seen, flags, message_id, in_reply_to, gm_msgid, thread, from_addr, from_domain, from_group, list_id, list_unsub, precedence, auto_submitted, bulk, auto, sent, subject, id, from_name) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24)",
                )
                .map_err(sql)?;
            let mut recipient = tx
                .prepare_cached(
                    "INSERT OR IGNORE INTO recipients(message, field, address, base, tag, grp, name) VALUES(?1,?2,?3,?4,?5,?6,?7)",
                )
                .map_err(sql)?;
            let mut label = tx
                .prepare_cached("INSERT OR IGNORE INTO labels(message, label) VALUES(?1,?2)")
                .map_err(sql)?;
            for rec in recs {
                highest = highest.max(rec.uid);
                // A message stored before (the same uid) is replaced with its detail rows.
                let old: Option<i64> = tx
                    .query_row(
                        "SELECT id FROM messages WHERE folder = ?1 AND uid = ?2",
                        params![folder, rec.uid as i64],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(sql)?;
                if let Some(old) = old {
                    for statement in [
                        "DELETE FROM recipients WHERE message = ?1",
                        "DELETE FROM labels WHERE message = ?1",
                        "DELETE FROM messages WHERE id = ?1",
                    ] {
                        tx.execute(statement, [old]).map_err(sql)?;
                    }
                }
                let id = old.unwrap_or_else(|| {
                    next += 1;
                    next - 1
                });
                let facts = Facts::from_header(&rec.header);
                let received = rec.received.or(facts.date);
                let from = facts.from.first().cloned();
                let from_domain = from.as_deref().map(|a| headers::domain(a).to_owned());
                let from_group = from_domain.as_deref().map(headers::registrable);
                message
                    .execute(params![
                        folder,
                        rec.uid as i64,
                        rec.size as i64,
                        received,
                        received.map(dates::year),
                        rec.seen,
                        rec.flags,
                        facts.message_id,
                        facts.in_reply_to,
                        rec.gm_msgid,
                        rec.thread,
                        from,
                        from_domain,
                        from_group,
                        facts.list_id,
                        facts.list_unsub,
                        facts.precedence,
                        facts.auto_submitted,
                        facts.bulk(),
                        facts.auto(),
                        rec.sent,
                        facts.subject,
                        id,
                        facts.from_name
                    ])
                    .map_err(sql)?;
                for ((field, address), name) in facts.recipients.iter().zip(&facts.recipient_names)
                {
                    let (base, tag) = headers::split_plus(address);
                    let grp = headers::registrable(headers::domain(address));
                    recipient
                        .execute(params![id, field, address, base, tag, grp, name])
                        .map_err(sql)?;
                }
                for l in &rec.labels {
                    label.execute(params![id, l]).map_err(sql)?;
                }
                if let Some((jmap_id, mailboxes)) = &rec.jmap {
                    tx.execute(
                        "INSERT OR REPLACE INTO jmap(message, id, mailboxes) VALUES(?1, ?2, ?3)",
                        params![id, jmap_id, mailboxes],
                    )
                    .map_err(sql)?;
                }
            }
        }
        tx.execute(
            "UPDATE folders SET last_uid = MAX(last_uid, ?2) WHERE id = ?1",
            params![folder, highest as i64],
        )
        .map_err(sql)?;
        tx.execute(
            "INSERT INTO meta(key, value) VALUES('next_message', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [next.to_string()],
        )
        .map_err(sql)?;
        tx.commit().map_err(sql)
    }

    /// Brings flags and labels of messages read before up to date: `(uid, seen, flags, sent, labels)`. What was
    /// decided about one that changed no longer counts.
    pub fn refresh(
        &mut self,
        folder: i64,
        all: &[(u64, bool, String, bool, Vec<String>)],
    ) -> Result<()> {
        let tx = self.db.transaction().map_err(sql)?;
        for (uid, seen, flags, sent, labels) in all {
            let known: Option<(i64, bool, String, bool)> = tx
                .query_row(
                    "SELECT id, seen, flags, sent FROM messages WHERE folder = ?1 AND uid = ?2",
                    params![folder, *uid as i64],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()
                .map_err(sql)?;
            let Some((id, was_seen, was_flags, was_sent)) = known else {
                continue;
            };
            let had: std::collections::BTreeSet<String> = {
                let mut st = tx
                    .prepare_cached("SELECT label FROM labels WHERE message = ?1")
                    .map_err(sql)?;
                st.query_map([id], |r| r.get(0))
                    .map_err(sql)?
                    .collect::<std::result::Result<_, _>>()
                    .map_err(sql)?
            };
            let has: std::collections::BTreeSet<String> = labels.iter().cloned().collect();
            if (was_seen, &was_flags, was_sent, &had) == (*seen, flags, *sent, &has) {
                continue;
            }
            tx.execute(
                "UPDATE messages SET seen = ?2, flags = ?3, sent = ?4 WHERE id = ?1",
                params![id, seen, flags, sent],
            )
            .map_err(sql)?;
            tx.execute("DELETE FROM labels WHERE message = ?1", [id])
                .map_err(sql)?;
            for label in &has {
                tx.execute(
                    "INSERT INTO labels(message, label) VALUES(?1, ?2)",
                    params![id, label],
                )
                .map_err(sql)?;
            }
            tx.execute("DELETE FROM outcomes WHERE message = ?1", [id])
                .map_err(sql)?;
        }
        tx.commit().map_err(sql)
    }

    /// Notes which messages of a folder, up to this uid, the source no longer has: all but these.
    pub fn set_absent(
        &mut self,
        folder: i64,
        last_uid: u64,
        there: &std::collections::HashSet<u64>,
    ) -> Result<()> {
        let known: Vec<(i64, i64)> = {
            let mut st = self
                .db
                .prepare("SELECT id, uid FROM messages WHERE folder = ?1 AND uid <= ?2")
                .map_err(sql)?;
            st.query_map(
                params![folder, i64::try_from(last_uid).unwrap_or(i64::MAX)],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(sql)?
            .collect::<std::result::Result<_, _>>()
            .map_err(sql)?
        };
        let tx = self.db.transaction().map_err(sql)?;
        // ids are used again, so what stood for a message that was dropped goes too
        tx.execute(
            "DELETE FROM absent WHERE message NOT IN (SELECT id FROM messages WHERE folder != ?1)",
            [folder],
        )
        .map_err(sql)?;
        for (id, uid) in known {
            if !there.contains(&(uid.max(0) as u64)) {
                tx.execute("INSERT INTO absent(message) VALUES(?1)", [id])
                    .map_err(sql)?;
            }
        }
        tx.commit().map_err(sql)
    }

    /// Writes down, at the end of a survey, that it saw every message held now at its place, and every uid a
    /// folder listed.
    pub fn sight(&self) -> Result<()> {
        let survey = self
            .meta("surveys")?
            .and_then(|n| n.parse::<i64>().ok())
            .unwrap_or(0)
            + 1;
        self.db
            .execute_batch("CREATE TEMP TABLE IF NOT EXISTS listed(folder INTEGER, uid INTEGER)")
            .map_err(sql)?;
        // (`WHERE true` is what lets SQLite read the `ON CONFLICT` after a `SELECT`)
        self.db
            .execute(
                "INSERT INTO sighted(folder, uidvalidity, uid, first, last)
                 SELECT name, uidvalidity, uid, ?1, ?1 FROM (
                     SELECT f.name, f.uidvalidity, m.uid FROM messages m JOIN folders f ON f.id = m.folder
                     WHERE m.id NOT IN (SELECT message FROM absent)
                     UNION SELECT f.name, f.uidvalidity, l.uid FROM listed l JOIN folders f ON f.id = l.folder)
                 WHERE true
                 ON CONFLICT(folder, uidvalidity, uid) DO UPDATE SET last = ?1",
                [survey],
            )
            .map_err(sql)?;
        self.set_meta("surveys", &survey.to_string())
    }

    /// Fills the display names of a message stored before they were kept.
    pub fn set_names(&mut self, message: i64, header: &[u8]) -> Result<()> {
        let facts = Facts::from_header(header);
        let tx = self.db.transaction().map_err(sql)?;
        tx.execute(
            "UPDATE messages SET from_name = ?2 WHERE id = ?1",
            params![message, facts.from_name],
        )
        .map_err(sql)?;
        for ((field, address), name) in facts.recipients.iter().zip(&facts.recipient_names) {
            tx.execute(
                "UPDATE recipients SET name = ?4 WHERE message = ?1 AND field = ?2 AND address = ?3",
                params![message, field, address, name],
            )
            .map_err(sql)?;
        }
        tx.commit().map_err(sql)
    }

    pub fn finish_folder(&self, folder: i64) -> Result<()> {
        // A folder read over for the subjects can still hold a row without one: the answer was partial. No row
        // is dropped for that (what left the source is dropped by the listing, `keep_uids`), and the next
        // survey asks again from the first of them. One a sorted run has fetched is left as it is.
        for statement in [
            "UPDATE messages SET subject = '' WHERE folder = ?1 AND subject IS NULL AND id IN (SELECT message FROM fetched WHERE state = 'kept')",
            "UPDATE folders SET last_uid = COALESCE((SELECT MIN(uid) - 1 FROM messages WHERE folder = ?1 AND subject IS NULL), last_uid) WHERE id = ?1",
        ] {
            self.db.execute(statement, [folder]).map_err(sql)?;
        }
        self.db
            .execute("UPDATE folders SET done = 1 WHERE id = ?1", [folder])
            .map_err(sql)?;
        Ok(())
    }

    /// Drops a message the source no longer holds, with everything recorded about it.
    pub fn forget(&mut self, message: i64) -> Result<()> {
        let tx = self.db.transaction().map_err(sql)?;
        for statement in [
            "DELETE FROM recipients WHERE message = ?1",
            "DELETE FROM labels WHERE message = ?1",
            "DELETE FROM outcomes WHERE message = ?1",
            "DELETE FROM fetched WHERE message = ?1",
            "DELETE FROM jmap WHERE message = ?1",
            "DELETE FROM absent WHERE message = ?1",
            "DELETE FROM messages WHERE id = ?1",
        ] {
            tx.execute(statement, [message]).map_err(sql)?;
        }
        tx.commit().map_err(sql)
    }

    /// The ids of the folders that are not among these.
    pub fn folders_except(&self, ids: &[i64]) -> Result<Vec<i64>> {
        let mut st = self.db.prepare("SELECT id FROM folders").map_err(sql)?;
        let all: Vec<i64> = st
            .query_map([], |r| r.get(0))
            .map_err(sql)?
            .collect::<std::result::Result<_, _>>()
            .map_err(sql)?;
        Ok(all.into_iter().filter(|id| !ids.contains(id)).collect())
    }

    /// Drops the folders that hold nothing and are not among `keep` (they are gone at the source).
    pub fn drop_folders_except(&self, keep: &[i64]) -> Result<()> {
        let mut st = self
            .db
            .prepare("SELECT id FROM folders WHERE id NOT IN (SELECT folder FROM messages)")
            .map_err(sql)?;
        let empty: Vec<i64> = st
            .query_map([], |r| r.get(0))
            .map_err(sql)?
            .collect::<std::result::Result<_, _>>()
            .map_err(sql)?;
        for id in empty.iter().filter(|id| !keep.contains(id)) {
            self.db
                .execute("DELETE FROM folders WHERE id = ?1", [id])
                .map_err(sql)?;
        }
        Ok(())
    }

    /// Notes that a pass over the source ended, and when.
    pub fn finish_pass(&self) -> Result<()> {
        self.set_meta("updated", &now().to_string())
    }
}

/// Whether the file's messages carry a subject column (a file from before has none until it is written again).
pub(crate) fn has_subjects(db: &Connection) -> Result<bool> {
    db.query_row(
        "SELECT COUNT(*) FROM pragma_table_info('messages') WHERE name = 'subject'",
        [],
        |r| r.get::<_, i64>(0),
    )
    .map(|n| n > 0)
    .map_err(sql)
}

fn add_missing_columns(db: &Connection) -> Result<()> {
    let blobs: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM pragma_table_info('jmap') WHERE name = 'blob'",
            [],
            |r| r.get(0),
        )
        .map_err(sql)?;
    if blobs == 0 {
        db.execute_batch("ALTER TABLE jmap ADD COLUMN blob TEXT")
            .map_err(sql)?;
    }
    for (table, column) in [("messages", "from_name"), ("recipients", "name")] {
        let has: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info(?1) WHERE name = ?2",
                [table, column],
                |r| r.get(0),
            )
            .map_err(sql)?;
        if has == 0 {
            db.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} TEXT"))
                .map_err(sql)?;
        }
    }
    let numbered: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM pragma_table_info('folders') WHERE name = 'modseq'",
            [],
            |r| r.get(0),
        )
        .map_err(sql)?;
    if numbered == 0 {
        db.execute_batch("ALTER TABLE folders ADD COLUMN modseq INTEGER NOT NULL DEFAULT 0")
            .map_err(sql)?;
    }
    if !has_subjects(db)? {
        db.execute_batch("ALTER TABLE messages ADD COLUMN subject TEXT")
            .map_err(sql)?;
    }
    Ok(())
}

fn clear_folder(tx: &rusqlite::Transaction<'_>, id: i64) -> Result<()> {
    for statement in [
        "DELETE FROM recipients WHERE message IN (SELECT id FROM messages WHERE folder = ?1)",
        "DELETE FROM labels WHERE message IN (SELECT id FROM messages WHERE folder = ?1)",
        "DELETE FROM outcomes WHERE message IN (SELECT id FROM messages WHERE folder = ?1)",
        "DELETE FROM fetched WHERE message IN (SELECT id FROM messages WHERE folder = ?1)",
        "DELETE FROM jmap WHERE message IN (SELECT id FROM messages WHERE folder = ?1)",
        "DELETE FROM absent WHERE message IN (SELECT id FROM messages WHERE folder = ?1)",
        "DELETE FROM messages WHERE folder = ?1",
    ] {
        tx.execute(statement, [id]).map_err(sql)?;
    }
    Ok(())
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_written_survives_a_power_failure() {
        let path = std::env::temp_dir().join(format!("cmli-durable-{}", std::process::id()));
        let full = |s: &Store| {
            s.db()
                .query_row("PRAGMA synchronous", [], |r| r.get::<_, i64>(0))
                .unwrap()
        };
        assert_eq!(full(&Store::open(Some(&path), "x").unwrap()), 2);
        assert_eq!(full(&Store::open_existing_rw(&path).unwrap()), 2);
        for end in ["", "-wal", "-shm"] {
            let mut p = path.clone().into_os_string();
            p.push(end);
            let _ = std::fs::remove_file(p);
        }
    }

    #[test]
    fn what_is_remembered_for_good_stays_when_a_message_is_dropped() {
        let mut store = Store::open(None, "imap:test").unwrap();
        let info = FolderInfo {
            name: "Sent".into(),
            read: true,
            sent: true,
            ..FolderInfo::default()
        };
        let folder = store.begin_folder(&info, 7, 1, true).unwrap().id;
        let sent = Rec {
            uid: 1,
            sent: true,
            thread: Some("t1".into()),
            header: HEADER.to_vec(),
            ..Rec::default()
        };
        store.add_chunk(folder, &[sent]).unwrap();
        store
            .db()
            .execute("INSERT INTO own_folders(name) VALUES('shop')", [])
            .unwrap();
        let kept = |store: &Store| -> Vec<i64> {
            [
                "written_to",
                "his_threads",
                "his_message_ids",
                "own_folders",
            ]
            .iter()
            .map(|t| {
                store
                    .db()
                    .query_row(&format!("SELECT COUNT(*) FROM {t}"), [], |r| r.get(0))
                    .unwrap()
            })
            .collect()
        };
        let before = kept(&store);
        assert!(before.iter().all(|n| *n > 0), "{before:?}");
        store.keep_uids(folder, &HashSet::new()).unwrap();
        assert_eq!(store.count(folder).unwrap(), 0);
        assert_eq!(kept(&store), before);
    }

    #[test]
    fn a_message_id_is_not_given_out_twice_and_takes_its_records_with_it() {
        let mut store = Store::open(None, "imap:test").unwrap();
        let info = FolderInfo {
            name: "INBOX".into(),
            read: true,
            ..FolderInfo::default()
        };
        let rec = |uid| Rec {
            uid,
            header: HEADER.to_vec(),
            ..Rec::default()
        };
        let folder = store.begin_folder(&info, 7, 2, true).unwrap().id;
        store.add_chunk(folder, &[rec(1), rec(2)]).unwrap();
        store
            .db()
            .execute_batch(
                "INSERT INTO fetched(message, state) VALUES(1, 'kept');
                 INSERT INTO outcomes(message, row, kind, target) VALUES(1, 1, 'leave', '')",
            )
            .unwrap();
        // a new UIDVALIDITY starts the folder again
        store.begin_folder(&info, 8, 1, true).unwrap();
        store.add_chunk(folder, &[rec(1)]).unwrap();
        let one = |sql: &str| -> i64 { store.db().query_row(sql, [], |r| r.get(0)).unwrap() };
        assert_eq!(one("SELECT id FROM messages"), 3);
        assert_eq!(one("SELECT COUNT(*) FROM fetched"), 0);
        assert_eq!(one("SELECT COUNT(*) FROM outcomes"), 0);
        // nor after the last one is forgotten
        store.forget(3).unwrap();
        store.add_chunk(folder, &[rec(2)]).unwrap();
        let id: i64 = store
            .db()
            .query_row("SELECT id FROM messages", [], |r| r.get(0))
            .unwrap();
        assert_eq!(id, 4);
    }

    const HEADER: &[u8] = b"Message-ID: <m1@example.org>\r\nIn-Reply-To: <m0@example.org>\r\nDate: Mon, 18 Mar 2024 12:00:00 +0000\r\nFrom: \"Shop\" <News@Shop.Example.com>\r\nTo: me+shop@example.org, other@example.org\r\nCc: cc@example.net\r\nDelivered-To: me@example.org\r\nList-Id: <news.shop.example.com>\r\nList-Unsubscribe: <mailto:u@shop.example.com>\r\nPrecedence: Bulk\r\nAuto-Submitted: auto-generated\r\n\r\n";

    #[test]
    fn the_header_is_reduced_to_the_facts_a_sorter_decides_on() {
        let f = Facts::from_header(HEADER);
        assert_eq!(f.message_id.as_deref(), Some("m1@example.org"));
        assert_eq!(f.in_reply_to.as_deref(), Some("m0@example.org"));
        assert_eq!(f.from, ["news@shop.example.com"]);
        assert!(f.recipients.contains(&("to", "me+shop@example.org".into())));
        assert!(f.recipients.contains(&("cc", "cc@example.net".into())));
        assert!(
            f.recipients
                .contains(&("delivered-to", "me@example.org".into()))
        );
        assert_eq!(f.list_id.as_deref(), Some("news.shop.example.com"));
        assert!(f.list_unsub && f.bulk() && f.auto());
        assert_eq!(dates::day(f.date.unwrap()), "2024-03-18");
    }

    #[test]
    fn a_plain_message_is_neither_bulk_nor_automatic() {
        let f = Facts::from_header(
            b"From: a@example.org\r\nPrecedence: first-class\r\nAuto-Submitted: no\r\n\r\n",
        );
        assert!(!f.bulk() && !f.auto() && !f.list_unsub);
        assert_eq!(f.list_id, None);
    }

    fn info(name: &str) -> FolderInfo {
        FolderInfo {
            name: name.into(),
            read: true,
            ..FolderInfo::default()
        }
    }

    fn rec(uid: u64, sent: bool) -> Rec {
        Rec {
            uid,
            size: 100,
            received: Some(1_700_000_000),
            header: HEADER.to_vec(),
            sent,
            labels: vec!["\\Inbox".into()],
            ..Rec::default()
        }
    }

    #[test]
    fn a_folder_resumes_after_its_last_uid_and_starts_over_when_it_was_renumbered() {
        let mut s = Store::open(None, "x").unwrap();
        let st = s.begin_folder(&info("INBOX"), 7, 2, true).unwrap();
        assert_eq!(st.last_uid, 0);
        s.add_chunk(st.id, &[rec(1, false), rec(2, false)]).unwrap();
        let again = s.begin_folder(&info("INBOX"), 7, 3, true).unwrap();
        assert_eq!((again.id, again.last_uid), (st.id, 2));
        let renumbered = s.begin_folder(&info("INBOX"), 8, 3, true).unwrap();
        assert_eq!(renumbered.last_uid, 0);
        let n: i64 = s
            .db()
            .query_row("SELECT COUNT(*) FROM messages", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0, "the old numbering means nothing under a new one");
        let labels: i64 = s
            .db()
            .query_row("SELECT COUNT(*) FROM labels", [], |r| r.get(0))
            .unwrap();
        assert_eq!(labels, 0);
    }

    #[test]
    fn a_folder_read_without_resume_is_rebuilt_and_a_stored_row_is_replaced_not_doubled() {
        let mut s = Store::open(None, "x").unwrap();
        let st = s.begin_folder(&info("F"), 0, 1, false).unwrap();
        s.add_chunk(st.id, &[rec(1, false)]).unwrap();
        s.add_chunk(st.id, &[rec(1, false)]).unwrap();
        let (m, r): (i64, i64) = s
            .db()
            .query_row(
                "SELECT (SELECT COUNT(*) FROM messages), (SELECT COUNT(*) FROM recipients)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(m, 1);
        assert_eq!(r, 4, "to x2, cc, delivered-to");
        let st = s.begin_folder(&info("F"), 0, 1, false).unwrap();
        assert_eq!(st.last_uid, 0);
    }

    #[test]
    fn recipients_keep_the_plus_part_apart() {
        let mut s = Store::open(None, "x").unwrap();
        let st = s.begin_folder(&info("F"), 0, 1, false).unwrap();
        s.add_chunk(st.id, &[rec(1, false)]).unwrap();
        let (base, tag): (String, Option<String>) = s
            .db()
            .query_row(
                "SELECT base, tag FROM recipients WHERE address = 'me+shop@example.org'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(
            (base.as_str(), tag.as_deref()),
            ("me@example.org", Some("shop"))
        );
    }

    #[test]
    fn the_owners_sent_mail_tells_whom_he_wrote_to_but_not_himself() {
        let mut s = Store::open(None, "x").unwrap();
        let st = s.begin_folder(&info("Sent"), 0, 1, false).unwrap();
        let mut mine = rec(1, true);
        mine.header = b"From: me@example.org\r\nTo: friend@example.net, me@example.org\r\nMessage-ID: <s1@example.org>\r\n\r\n".to_vec();
        s.add_chunk(st.id, &[mine]).unwrap();
        let wrote: Vec<String> = s
            .db()
            .prepare("SELECT address FROM written_to ORDER BY address")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .flatten()
            .collect();
        assert_eq!(wrote, ["friend@example.net"]);
        let own: Vec<String> = s
            .db()
            .prepare("SELECT address FROM own_addresses")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .flatten()
            .collect();
        assert_eq!(own, ["me@example.org"]);
    }

    #[cfg(unix)]
    #[test]
    fn the_file_is_readable_by_its_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("cmli-inv-{}-mode", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("inventory.sqlite");
        let mut s = Store::open(Some(&path), "x").unwrap();
        let st = s.begin_folder(&info("F"), 0, 1, false).unwrap();
        s.add_chunk(st.id, &[rec(1, false)]).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_belongs_to_one_source() {
        let dir = std::env::temp_dir().join(format!("cmli-inv-{}-id", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("inventory.sqlite");
        drop(Store::open(Some(&path), "imap:one").unwrap());
        assert!(Store::open(Some(&path), "imap:one").is_ok());
        let err = Store::open(Some(&path), "imap:two").err().unwrap();
        assert!(matches!(err, Error::Refused(_)), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
