// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! The direct import of a sorted run: read from the source, upload, `Email/import` into the account and folder
//! the sorting chose, read back and compare the digest the server computes. No local copy of the mail.
//!
//! Every message is written down as `open` before it is imported and as `done` once it is proven. A run that
//! stops at any point looks for what is open among the emails made since, by content, and goes on with what is
//! missing. A message is known by its content, never by the server's id alone.

use crate::error::{Error, Result};
use crate::headers;
use crate::imap::{Connection, Options};
use crate::inventory::Store;
use crate::job::Job;
use crate::stage;
use cmll::{AccountId, Client, Login, Secret, Set, Value, mail};
use rusqlite::params;
use serde_json::{Map, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write;
use std::sync::mpsc;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

/// Messages on their way or being imported hold at most this much; a larger one travels alone.
const BUDGET: u64 = 64 * 1024 * 1024;
/// One import call takes at most this much, so that the next batch can be read meanwhile.
const BATCH_BYTES: u64 = 16 * 1024 * 1024;
const BATCH_MESSAGES: usize = 100;
/// A server that asks for a longer wait ends the run; the next one goes on.
const LONGEST_WAIT: Duration = Duration::from_secs(300);

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS arrived(
  message INTEGER NOT NULL,
  uidvalidity INTEGER NOT NULL,
  -- open (about to be imported), done (proven), bad (arrived otherwise than sent), gone (no longer at the source)
  state TEXT NOT NULL,
  sha256 TEXT NOT NULL DEFAULT '',
  account TEXT NOT NULL DEFAULT '',
  -- `path:a/b` or `role:sent`
  target TEXT NOT NULL DEFAULT '',
  mailbox TEXT NOT NULL DEFAULT '',
  -- the account's email state before the import
  since TEXT NOT NULL DEFAULT '',
  email TEXT NOT NULL DEFAULT '',
  size INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(message, uidvalidity)
);
";

// The seam: what the sorting hands to the import.
#[derive(Debug, Clone, Default)]
pub struct Work {
    pub accounts: Vec<AccountWork>,
    pub messages: Vec<Item>,
}

#[derive(Debug, Clone, Default)]
pub struct AccountWork {
    /// The account's name in the JMAP session.
    pub name: String,
    /// Folder paths (`a/b`) its messages need.
    pub folders: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Item {
    pub message: i64,
    /// The source folder as the server wrote it.
    pub folder: String,
    pub uidvalidity: u64,
    pub uid: u64,
    pub size: u64,
    pub received: Option<i64>,
    pub flags: String,
    pub message_id: Option<String>,
    pub account: usize,
    /// Index into the account's folders; unused with a role.
    pub target: usize,
    pub role: Option<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Summary {
    /// Proven to be at the target after this run, earlier runs included.
    pub arrived: u64,
    /// Imported by this run.
    pub imported: u64,
    pub bytes: u64,
    /// Found at the target from an interrupted run.
    pub adopted: u64,
    pub vanished: u64,
    /// The target refused these.
    pub refused: u64,
    /// Arrived otherwise than sent.
    pub bad: u64,
    pub left_to_do: u64,
    /// Keywords of the source that are not carried, with the number of messages.
    pub not_carried: BTreeMap<String, u64>,
    /// Time spent reading from the source, uploading, and importing with the reading back.
    pub read_time: Duration,
    pub upload_time: Duration,
    pub import_time: Duration,
}

fn sql(e: rusqlite::Error) -> Error {
    Error::Io(format!("the inventory: {e}"))
}

/// A failure of the target in this tool's terms: a wait that was asked for is a wall.
fn target(e: cmll::Error) -> Error {
    match e {
        e @ cmll::Error::Status {
            status: 429 | 503, ..
        } => Error::Wall(format!(
            "the target asked for a pause: {e}; run again later, it goes on"
        )),
        cmll::Error::Partial { cause, .. } => target(*cause),
        e => Error::Target(e.to_string()),
    }
}

/// Repeats what may be repeated while the server asks for a short pause.
fn patient<T>(mut once: impl FnMut() -> cmll::Result<T>) -> cmll::Result<T> {
    let mut waited = Duration::ZERO;
    loop {
        match once() {
            Err(cmll::Error::Status {
                status: status @ (429 | 503),
                problem,
                retry_after,
            }) => {
                let wait = retry_after.unwrap_or(Duration::from_secs(5));
                if waited + wait > LONGEST_WAIT {
                    return Err(cmll::Error::Status {
                        status,
                        problem,
                        retry_after,
                    });
                }
                std::thread::sleep(wait);
                waited += wait;
            }
            other => return other,
        }
    }
}

/// Flags a server sets on its own; nothing is lost with them.
fn server_made(flag: &str) -> bool {
    ["\\recent", "$hasattachment", "$hasnoattachment"]
        .iter()
        .any(|f| flag.eq_ignore_ascii_case(f))
}

pub fn keyword(flag: &str) -> Option<&'static str> {
    match flag.to_ascii_lowercase().as_str() {
        "\\seen" => Some("$seen"),
        "\\answered" => Some("$answered"),
        "\\flagged" => Some("$flagged"),
        "\\draft" => Some("$draft"),
        "$forwarded" => Some("$forwarded"),
        _ => None,
    }
}

fn keywords(flags: &str) -> Map<String, Value> {
    flags
        .split_whitespace()
        .filter_map(keyword)
        .map(|k| (k.to_owned(), Value::Bool(true)))
        .collect()
}

/// `2024-03-18T12:00:00Z`.
fn utc(epoch: i64) -> String {
    let (y, m, d) = crate::dates::civil_from_days(epoch.div_euclid(86_400));
    let s = epoch.rem_euclid(86_400);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The target of the job, signed in once, with the accounts of the work.
pub struct Target {
    pub client: Client,
    pub accounts: Vec<AccountId>,
}

impl Target {
    pub fn connect(job: &Job, names: &[String]) -> Result<Target> {
        let t = job.target()?;
        let password = t.password.resolve()?;
        // Every request goes to the address the job names, whatever name the server calls itself by.
        let login = Login::basic(&t.url, &t.user, Secret::new(password.expose())).keep_origin();
        let client = Client::connect(&login).map_err(target)?;
        let mut accounts = Vec::new();
        for name in names {
            let id = client.account(name).map_err(|_| {
                Error::Config(format!(
                    "the login sees no single account of the name of entry {} of the table",
                    accounts.len() + 1
                ))
            })?;
            if client
                .accounts()
                .iter()
                .any(|a| a.id == id && a.is_read_only)
            {
                return Err(Error::Refused(format!(
                    "the login may only read account {} of the table",
                    accounts.len() + 1
                )));
            }
            accounts.push(id);
        }
        Ok(Target { client, accounts })
    }
}

/// The mailbox of every target of one account, by `path:a/b` or `role:x`; missing ones are made.
fn folders(client: &Client, a: &AccountId, wanted: &[String]) -> Result<HashMap<String, String>> {
    let mut held = mail::folders(client, a).map_err(target)?;
    let mut out = HashMap::new();
    for key in wanted {
        let id = if let Some(role) = key.strip_prefix("role:") {
            match held.by_role(role) {
                Some(f) => f.id.clone(),
                None => {
                    let name = role[..1].to_ascii_uppercase() + &role[1..];
                    make(client, a, &name, None, Some(role))?
                }
            }
        } else {
            let path = key.strip_prefix("path:").unwrap_or(key);
            if path.eq_ignore_ascii_case("inbox") {
                held.by_role("inbox")
                    .map(|f| f.id.clone())
                    .ok_or_else(|| Error::Target("an account without an inbox".into()))?
            } else {
                let levels: Vec<&str> = path.split('/').collect();
                let mut parent: Option<String> = None;
                for level in &levels {
                    let found = held
                        .list
                        .iter()
                        .find(|f| f.parent == parent && f.name.eq_ignore_ascii_case(level))
                        .map(|f| f.id.clone());
                    parent = Some(match found {
                        Some(id) => id,
                        None => {
                            let id = make(client, a, level, parent.as_deref(), None)?;
                            held.list.push(mail::Folder {
                                id: id.clone(),
                                name: (*level).to_owned(),
                                parent: parent.clone(),
                                role: None,
                                path: Vec::new(),
                            });
                            id
                        }
                    });
                }
                parent.unwrap_or_default()
            }
        };
        out.insert(key.clone(), id);
    }
    Ok(out)
}

fn make(
    client: &Client,
    a: &AccountId,
    name: &str,
    parent: Option<&str>,
    role: Option<&str>,
) -> Result<String> {
    let mut new = json!({"name": name, "parentId": parent, "isSubscribed": true});
    if let Some(role) = role {
        new["role"] = json!(role);
    }
    let change = Set {
        create: [("new".to_owned(), new)].into_iter().collect(),
        ..Set::default()
    };
    let answer = client.set(a, "Mailbox", change).map_err(target)?;
    answer.created_id("new").map(str::to_owned).ok_or_else(|| {
        let why = answer
            .not_created
            .get("new")
            .map_or("no reason given", |r| r.kind.as_str());
        Error::Target(format!("a folder could not be created: {why}"))
    })
}

fn target_key(work: &Work, item: &Item) -> Result<String> {
    if let Some(role) = &item.role {
        return Ok(format!("role:{role}"));
    }
    work.accounts
        .get(item.account)
        .and_then(|a| a.folders.get(item.target))
        .map(|f| format!("path:{f}"))
        .ok_or_else(|| Error::Io("the sorting names a folder it did not list".into()))
}

/// What the target holds of one account: every email with its mailboxes and the digest of its content.
struct Held {
    email: String,
    mailboxes: HashSet<String>,
    sha: String,
}

fn held(client: &Client, a: &AccountId, ids: &[String]) -> Result<Vec<Held>> {
    let got =
        patient(|| client.get(a, "Email", ids, &["id", "blobId", "mailboxIds"])).map_err(target)?;
    let blob = |e: &Value| e["blobId"].as_str().unwrap_or_default().to_owned();
    let blobs: Vec<String> = got.list.iter().map(blob).collect();
    let digests = patient(|| mail::digests(client, a, &blobs)).map_err(target)?;
    got.list
        .iter()
        .map(|e| {
            let sha = digests
                .get(&blob(e))
                .map(|d| hex(d))
                .ok_or_else(|| Error::Target("an email came without its content".into()))?;
            Ok(Held {
                email: e["id"].as_str().unwrap_or_default().to_owned(),
                mailboxes: e["mailboxIds"]
                    .as_object()
                    .map(|m| m.keys().cloned().collect())
                    .unwrap_or_default(),
                sha,
            })
        })
        .collect()
}

/// What is about to be imported when a run is interrupted.
struct Open {
    message: i64,
    uidvalidity: i64,
    account: String,
    mailbox: String,
    since: String,
    sha: String,
}

/// The open rows of an interrupted run: where the target holds one email more with that content in that
/// folder than is accounted for, it is adopted; the rest is taken up again.
///
/// Emails made since the row's state are looked at first. A server may give an old email a new id, so where
/// the same content has arrived there before, every email of the account is counted instead.
fn resume(store: &mut Store, t: &Target) -> Result<u64> {
    let open: Vec<Open> = {
        let mut st = store
            .db()
            .prepare(
                "SELECT message, uidvalidity, account, mailbox, since, sha256 FROM arrived WHERE state = 'open'",
            )
            .map_err(sql)?;
        st.query_map([], |r| {
            Ok(Open {
                message: r.get(0)?,
                uidvalidity: r.get(1)?,
                account: r.get(2)?,
                mailbox: r.get(3)?,
                since: r.get(4)?,
                sha: r.get(5)?,
            })
        })
        .map_err(sql)?
        .collect::<std::result::Result<_, _>>()
        .map_err(sql)?
    };
    let mut new: HashMap<(String, String), Vec<Held>> = HashMap::new();
    let mut all: HashMap<String, Vec<Held>> = HashMap::new();
    let mut taken: HashSet<String> = HashSet::new();
    let mut adopted = 0;
    for o in open {
        let a = t.client.account(&o.account).map_err(|_| {
            Error::Refused(
                "an interrupted run was importing into an account the login no longer sees".into(),
            )
        })?;
        let (done, done_ids) = {
            let mut st = store
                .db()
                .prepare(
                    "SELECT email FROM arrived WHERE state != 'open' AND account = ?1 AND mailbox = ?2 AND sha256 = ?3",
                )
                .map_err(sql)?;
            let ids: Vec<String> = st
                .query_map(params![o.account, o.mailbox, o.sha], |r| r.get(0))
                .map_err(sql)?
                .collect::<std::result::Result<_, _>>()
                .map_err(sql)?;
            (ids.len(), ids.into_iter().collect::<HashSet<String>>())
        };
        let fits = |h: &&Held| h.sha == o.sha && h.mailboxes.contains(&o.mailbox);
        let found = if done == 0 {
            let key = (o.account.clone(), o.since.clone());
            if !new.contains_key(&key) {
                let ids = match patient(|| t.client.changes(&a, "Email", &o.since)) {
                    Ok(changes) => changes.created,
                    // The server no longer knows the state: look at everything.
                    Err(cmll::Error::Method(_)) => every_email(t, &a)?,
                    Err(e) => return Err(target(e)),
                };
                new.insert(key.clone(), held(&t.client, &a, &ids)?);
            }
            new[&key]
                .iter()
                .filter(fits)
                .find(|h| !taken.contains(&h.email))
                .map(|h| h.email.clone())
        } else {
            if !all.contains_key(&o.account) {
                let ids = every_email(t, &a)?;
                all.insert(o.account.clone(), held(&t.client, &a, &ids)?);
            }
            let there: Vec<&Held> = all[&o.account].iter().filter(fits).collect();
            if there.len() > done {
                there
                    .iter()
                    .find(|h| !taken.contains(&h.email) && !done_ids.contains(&h.email))
                    .map(|h| h.email.clone())
            } else {
                None
            }
        };
        match found {
            Some(email) => {
                store
                    .db()
                    .execute(
                        "UPDATE arrived SET state = 'done', email = ?3 WHERE message = ?1 AND uidvalidity = ?2",
                        params![o.message, o.uidvalidity, email],
                    )
                    .map_err(sql)?;
                taken.insert(email);
                adopted += 1;
            }
            None => {
                store
                    .db()
                    .execute(
                        "DELETE FROM arrived WHERE message = ?1 AND uidvalidity = ?2",
                        params![o.message, o.uidvalidity],
                    )
                    .map_err(sql)?;
            }
        }
    }
    Ok(adopted)
}

fn every_email(t: &Target, a: &AccountId) -> Result<Vec<String>> {
    patient(|| t.client.ids(a, "Email", Value::Null, Value::Null)).map_err(target)
}

/// A message that arrived under another number (the source renumbered or moved the folder) is not brought
/// again: a proven row that no message of the work has any more is taken over by one with the same content.
fn taken_over(
    store: &Store,
    listed: &HashSet<(i64, u64)>,
    account: &str,
    m: &Message,
) -> Result<bool> {
    let mut st = store
        .db()
        .prepare_cached(
            "SELECT message, uidvalidity FROM arrived WHERE state = 'done' AND sha256 = ?1 AND account = ?2 AND target = ?3",
        )
        .map_err(sql)?;
    let rows: Vec<(i64, i64)> = st
        .query_map(params![m.sha, account, m.target], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .map_err(sql)?
        .collect::<std::result::Result<_, _>>()
        .map_err(sql)?;
    let Some((message, uidvalidity)) = rows
        .into_iter()
        .find(|(message, v)| !listed.contains(&(*message, *v as u64)))
    else {
        return Ok(false);
    };
    store
        .db()
        .execute(
            "UPDATE arrived SET message = ?3, uidvalidity = ?4 WHERE message = ?1 AND uidvalidity = ?2",
            params![message, uidvalidity, m.item.message, m.item.uidvalidity as i64],
        )
        .map_err(sql)?;
    Ok(true)
}

struct Budget {
    free: Mutex<u64>,
    freed: Condvar,
    closed: std::sync::atomic::AtomicBool,
}

impl Budget {
    fn new() -> Budget {
        Budget {
            free: Mutex::new(BUDGET),
            freed: Condvar::new(),
            closed: Default::default(),
        }
    }

    /// Waits for room; returns what was taken.
    fn take(&self, bytes: u64) -> u64 {
        let bytes = bytes.min(BUDGET);
        let mut free = self.free.lock().expect("the budget");
        while *free < bytes && !self.closed.load(std::sync::atomic::Ordering::SeqCst) {
            free = self.freed.wait(free).expect("the budget");
        }
        *free = free.saturating_sub(bytes);
        bytes
    }

    fn give(&self, bytes: u64) {
        *self.free.lock().expect("the budget") += bytes;
        self.freed.notify_all();
    }

    fn close(&self) {
        let _free = self.free.lock().expect("the budget");
        self.closed.store(true, std::sync::atomic::Ordering::SeqCst);
        self.freed.notify_all();
    }
}

struct Message {
    item: Item,
    target: String,
    raw: Vec<u8>,
    sha: String,
}

struct Batch {
    messages: Vec<Message>,
    held: u64,
}

/// Uploads one batch side by side; the blob ids in the order of the messages.
fn upload(client: &Client, a: &AccountId, messages: &[&Message]) -> Result<Vec<String>> {
    let side_by_side = client.limits().max_concurrent_upload.min(messages.len());
    let next = std::sync::atomic::AtomicUsize::new(0);
    let out: Vec<Mutex<Option<cmll::Result<String>>>> =
        messages.iter().map(|_| Mutex::new(None)).collect();
    std::thread::scope(|scope| {
        for _ in 0..side_by_side {
            scope.spawn(|| {
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let Some(m) = messages.get(i) else { break };
                    // A blob that is uploaded twice is one blob, so an upload may be repeated.
                    let done = patient(|| client.upload(a, "message/rfc822", &m.raw));
                    let failed = done.is_err();
                    *out[i].lock().expect("an answer") = Some(done);
                    if failed {
                        break;
                    }
                }
            });
        }
    });
    out.into_iter()
        .map(|slot| match slot.into_inner().expect("an answer") {
            Some(done) => done.map_err(target),
            None => Err(Error::Target("an upload was not made".into())),
        })
        .collect()
}

/// Imports the messages of one account and proves them.
#[allow(clippy::too_many_arguments)]
fn import(
    store: &mut Store,
    t: &Target,
    account: usize,
    name: &str,
    mailboxes: &HashMap<String, String>,
    messages: &[&Message],
    listed: &HashSet<(i64, u64)>,
    summary: &mut Summary,
) -> Result<()> {
    let client = &t.client;
    let a = &t.accounts[account];
    let mut fresh: Vec<&Message> = Vec::with_capacity(messages.len());
    for &m in messages {
        if taken_over(store, listed, name, m)? {
            summary.adopted += 1;
        } else {
            fresh.push(m);
        }
    }
    let messages = &fresh[..];
    if messages.is_empty() {
        return Ok(());
    }
    let started = Instant::now();
    let blobs = upload(client, a, messages)?;
    summary.upload_time += started.elapsed();
    let started = Instant::now();
    let since = patient(|| client.get(a, "Email", &[], &[]))
        .map_err(target)?
        .state;
    let mut emails = Map::new();
    let tx = store.db_mut().transaction().map_err(sql)?;
    for (m, blob) in messages.iter().zip(&blobs) {
        let mailbox = &mailboxes[&m.target];
        tx.execute(
            "INSERT OR REPLACE INTO arrived(message, state, sha256, account, target, mailbox, since, size, uidvalidity)
             VALUES(?1, 'open', ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                m.item.message,
                m.sha,
                name,
                m.target,
                mailbox,
                since,
                m.raw.len() as i64,
                m.item.uidvalidity as i64
            ],
        )
        .map_err(sql)?;
        let mut email = json!({
            "blobId": blob,
            "mailboxIds": {mailbox.clone(): true},
            "keywords": keywords(&m.item.flags),
        });
        if let Some(received) = m.item.received.filter(|r| *r > 0) {
            email["receivedAt"] = json!(utc(received));
        }
        emails.insert(m.item.message.to_string(), email);
    }
    tx.commit().map_err(sql)?;

    let answer = patient_import(client, a, emails)?;
    let ids: Vec<String> = messages
        .iter()
        .filter_map(|m| answer.created_id(&m.item.message.to_string()))
        .map(str::to_owned)
        .collect();
    let read = patient(|| {
        client.get(
            a,
            "Email",
            &ids,
            &[
                "id",
                "blobId",
                "size",
                "mailboxIds",
                "keywords",
                "receivedAt",
            ],
        )
    })
    .map_err(target)?;
    let back: HashMap<&str, &Value> = read
        .list
        .iter()
        .filter_map(|e| Some((e["id"].as_str()?, e)))
        .collect();
    let stored: Vec<String> = read
        .list
        .iter()
        .filter_map(|e| e["blobId"].as_str().map(str::to_owned))
        .collect();
    let digests = patient(|| mail::digests(client, a, &stored)).map_err(target)?;

    let tx = store.db_mut().transaction().map_err(sql)?;
    for m in messages {
        let key = m.item.message.to_string();
        let Some(id) = answer.created_id(&key) else {
            tx.execute(
                "DELETE FROM arrived WHERE message = ?1 AND uidvalidity = ?2",
                params![m.item.message, m.item.uidvalidity as i64],
            )
            .map_err(sql)?;
            summary.refused += 1;
            continue;
        };
        let proven = back.get(id).is_some_and(|e| {
            let sha = e["blobId"]
                .as_str()
                .and_then(|b| digests.get(b))
                .map(|d| hex(d));
            let carried: Map<String, Value> = keywords(&m.item.flags);
            sha.as_deref() == Some(m.sha.as_str())
                && e["size"].as_u64() == Some(m.raw.len() as u64)
                && e["mailboxIds"][&mailboxes[&m.target]] == true
                && carried.keys().all(|k| e["keywords"][k] == true)
                && m.item
                    .received
                    .filter(|r| *r > 0)
                    .is_none_or(|r| e["receivedAt"].as_str() == Some(utc(r).as_str()))
        });
        tx.execute(
            "UPDATE arrived SET state = ?3, email = ?4 WHERE message = ?1 AND uidvalidity = ?2",
            params![
                m.item.message,
                m.item.uidvalidity as i64,
                if proven { "done" } else { "bad" },
                id
            ],
        )
        .map_err(sql)?;
        if proven {
            summary.imported += 1;
            summary.bytes += m.raw.len() as u64;
        } else {
            summary.bad += 1;
        }
    }
    summary.import_time += started.elapsed();
    tx.commit().map_err(sql)
}

/// An import is repeated only after 429, which means that nothing was done.
fn patient_import(
    client: &Client,
    a: &AccountId,
    emails: Map<String, Value>,
) -> Result<cmll::SetAnswer> {
    let mut waited = Duration::ZERO;
    loop {
        match mail::import(client, a, emails.clone()) {
            Err(cmll::Error::Status {
                status: 429,
                retry_after,
                ..
            }) if waited < LONGEST_WAIT => {
                let wait = retry_after.unwrap_or(Duration::from_secs(5));
                if waited + wait > LONGEST_WAIT {
                    return Err(Error::Wall(
                        "the target asked for a long pause; run again later, it goes on".into(),
                    ));
                }
                std::thread::sleep(wait);
                waited += wait;
            }
            other => return other.map_err(target),
        }
    }
}

/// What a run would do in one account.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AccountPlan {
    pub name: String,
    pub messages: u64,
    pub bytes: u64,
    pub folders_there: u64,
    /// Paths (or `role:x`) a run would make.
    pub folders_new: Vec<String>,
    /// The `[limits]` number of folders, if the job names one.
    pub max_mailboxes: Option<u64>,
    pub largest: u64,
    /// Messages the target or `[limits]` will not take because of their size; they are not read.
    pub too_large: u64,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Plan {
    pub accounts: Vec<AccountPlan>,
    /// How many days the source needs at its daily limit, when the job names it.
    pub source_days: Option<u64>,
}

/// The largest message a run takes.
fn largest_taken(job: &Job, client: &Client) -> u64 {
    let server = client.limits().max_size_upload;
    job.limits
        .max_message_size
        .map_or(server, |n| n.min(server))
}

/// Looks at one account and refuses one the login may not add mail or folders to.
fn look(
    client: &Client,
    a: &AccountId,
    number: usize,
    wanted: &[String],
    plan: &mut AccountPlan,
) -> Result<()> {
    let refused = |what: &str| {
        Error::Refused(format!(
            "the login may not {what} in account {number} of the table"
        ))
    };
    if !client
        .accounts()
        .iter()
        .any(|x| x.id == *a && x.capabilities.iter().any(|c| c == cmll::capability::MAIL))
    {
        return Err(refused("keep mail"));
    }
    let held = mail::folders(client, a).map_err(target)?;
    let got = patient(|| client.get_all(a, "Mailbox", &["id", "myRights"])).map_err(target)?;
    let may = |id: &str, right: &str| {
        got.list
            .iter()
            .find(|m| m["id"] == id)
            .is_none_or(|m| m["myRights"][right] != false)
    };
    plan.folders_there = held.list.len() as u64;
    let mut new: Vec<String> = Vec::new();
    for key in wanted {
        if let Some(id) = mailbox_of(&held, key) {
            if !may(&id, "mayAddItems") {
                return Err(refused("add mail to a folder"));
            }
            continue;
        }
        let Some(path) = key.strip_prefix("path:") else {
            new.push(key.clone());
            continue;
        };
        let levels: Vec<&str> = path.split('/').collect();
        for depth in 1..=levels.len() {
            let prefix = format!("path:{}", levels[..depth].join("/"));
            if mailbox_of(&held, &prefix).is_some() || new.contains(&prefix) {
                continue;
            }
            let parent = format!("path:{}", levels[..depth - 1].join("/"));
            if depth > 1 && mailbox_of(&held, &parent).is_some_and(|p| !may(&p, "mayCreateChild")) {
                return Err(refused("make a folder"));
            }
            new.push(prefix);
        }
    }
    plan.folders_new = new;
    Ok(())
}

fn wanted_of(work: &Work, items: &[&Item], account: usize) -> Result<Vec<String>> {
    let mut wanted = Vec::new();
    for item in items.iter().filter(|m| m.account == account) {
        let key = target_key(work, item)?;
        if !wanted.contains(&key) {
            wanted.push(key);
        }
    }
    Ok(wanted)
}

fn plan_for(job: &Job, t: &Target, work: &Work, items: &[&Item]) -> Result<Plan> {
    let largest = largest_taken(job, &t.client);
    let mut plan = Plan::default();
    for (i, a) in t.accounts.iter().enumerate() {
        let mut one = AccountPlan {
            name: work.accounts[i].name.clone(),
            max_mailboxes: job.sort_limits().max_mailboxes,
            ..AccountPlan::default()
        };
        for item in items.iter().filter(|m| m.account == i) {
            one.messages += 1;
            one.bytes += item.size;
            one.largest = one.largest.max(item.size);
            one.too_large += u64::from(item.size > largest);
        }
        let wanted = wanted_of(work, items, i)?;
        look(&t.client, a, i + 1, &wanted, &mut one)?;
        plan.accounts.push(one);
    }
    let bytes: u64 = plan.accounts.iter().map(|a| a.bytes).sum();
    plan.source_days = job
        .limits
        .source_bytes_per_day
        .filter(|n| *n > 0)
        .map(|n| bytes.div_ceil(n));
    Ok(plan)
}

/// What a run would bring now; nothing is read from the source and nothing is changed.
pub fn plan(job: &Job, store: &Store, work: &Work) -> Result<Plan> {
    store.db().execute_batch(SCHEMA).map_err(sql)?;
    let names: Vec<String> = work.accounts.iter().map(|a| a.name.clone()).collect();
    let t = Target::connect(job, &names)?;
    let done = handled(store)?;
    let todo: Vec<&Item> = work
        .messages
        .iter()
        .filter(|i| !done.contains(&(i.message, i.uidvalidity)))
        .collect();
    plan_for(job, &t, work, &todo)
}

fn handled(store: &Store) -> Result<HashSet<(i64, u64)>> {
    let mut st = store
        .db()
        .prepare("SELECT message, uidvalidity FROM arrived WHERE state != 'open'")
        .map_err(sql)?;
    st.query_map([], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)? as u64))
    })
    .map_err(sql)?
    .collect::<std::result::Result<_, _>>()
    .map_err(sql)
}

/// Brings everything the work lists that is not proven yet. `summary` is filled as the run goes, so that
/// what arrived and what is left can be said also when it stops.
pub fn run(
    job: &Job,
    store: &mut Store,
    work: &Work,
    source: Options,
    out: &mut dyn Write,
    summary: &mut Summary,
) -> Result<()> {
    store.db().execute_batch(SCHEMA).map_err(sql)?;
    let names: Vec<String> = work.accounts.iter().map(|a| a.name.clone()).collect();
    let t = Target::connect(job, &names)?;
    summary.adopted = resume(store, &t)?;
    let finished = handled(store)?;
    let mut todo: Vec<&Item> = work
        .messages
        .iter()
        .filter(|i| !finished.contains(&(i.message, i.uidvalidity)))
        .collect();
    summary.arrived = (work.messages.len() - todo.len()) as u64;
    summary.left_to_do = todo.len() as u64;
    todo.sort_by(|a, b| (&a.folder, a.uid).cmp(&(&b.folder, b.uid)));
    for item in &todo {
        for flag in item.flags.split_whitespace() {
            if keyword(flag).is_none() && !server_made(flag) {
                *summary.not_carried.entry(flag.to_owned()).or_default() += 1;
            }
        }
    }

    // Refusals come before anything is read.
    plan_for(job, &t, work, &todo)?;
    let largest = largest_taken(job, &t.client);
    let before = todo.len();
    todo.retain(|i| i.size <= largest);
    summary.refused += (before - todo.len()) as u64;
    let mut mailboxes = Vec::with_capacity(work.accounts.len());
    for (i, a) in t.accounts.iter().enumerate() {
        let wanted = wanted_of(work, &todo, i)?;
        mailboxes.push(if wanted.is_empty() {
            HashMap::new()
        } else {
            folders(&t.client, a, &wanted)?
        });
    }

    if !todo.is_empty() {
        transfer(
            job, store, &t, work, &todo, &mailboxes, source, summary, out,
        )?;
    }
    Ok(())
}

/// The reading side and the importing side, joined by batches under one byte budget.
#[allow(clippy::too_many_arguments)]
fn transfer(
    job: &Job,
    store: &mut Store,
    t: &Target,
    work: &Work,
    todo: &[&Item],
    mailboxes: &[HashMap<String, String>],
    opts: Options,
    summary: &mut Summary,
    out: &mut dyn Write,
) -> Result<()> {
    let s = &job.source;
    let password = s
        .password
        .as_ref()
        .ok_or_else(|| Error::Config("source.password is required".into()))?
        .resolve()?;
    let budget = Budget::new();
    let mut vanished: Vec<(i64, u64)> = Vec::new();
    let (send, receive) = mpsc::channel::<Batch>();
    let listed: HashSet<(i64, u64)> = work
        .messages
        .iter()
        .map(|i| (i.message, i.uidvalidity))
        .collect();
    let adopted_before = summary.adopted;
    let too_large = summary.refused;
    let gone = &mut vanished;
    let mut read_time = Duration::ZERO;
    let spent = &mut read_time;
    let budget = &budget;
    let result = std::thread::scope(|scope| {
        // The source is read on a thread of its own; the inventory and the output stay here.
        let reader = scope.spawn(move || -> Result<()> {
            let mut conn = Connection::connect(s.url.as_deref().unwrap_or_default(), opts)?;
            conn.login(
                s.user.as_deref().unwrap_or_default(),
                s.act_as.as_deref(),
                &password,
            )?;
            let read = read_source(&mut conn, work, todo, budget, &send, gone, spent);
            conn.logout();
            read
        });
        let imported = (|| -> Result<()> {
            for batch in receive {
                for (i, account) in work.accounts.iter().enumerate() {
                    let part: Vec<&Message> = batch
                        .messages
                        .iter()
                        .filter(|m| m.item.account == i)
                        .collect();
                    if !part.is_empty() {
                        let name = &account.name;
                        import(store, t, i, name, &mailboxes[i], &part, &listed, summary)?;
                    }
                }
                budget.give(batch.held);
                let _ = writeln!(out, "  {} messages have arrived", summary.imported);
            }
            Ok(())
        })();
        // The receiver is gone here: a reader that waits for room stops.
        budget.close();
        let read = reader.join().expect("the reading side");
        // The import's failure is the cause when the reading only stopped because of it.
        imported.and(read)
    });
    summary.read_time += read_time;
    for (message, uidvalidity) in &vanished {
        store
            .db()
            .execute(
                "INSERT OR REPLACE INTO arrived(message, state, uidvalidity) VALUES(?1, 'gone', ?2)",
                params![message, *uidvalidity as i64],
            )
            .map_err(sql)?;
    }
    summary.vanished = vanished.len() as u64;
    let brought = summary.imported + (summary.adopted - adopted_before);
    summary.arrived += brought;
    summary.left_to_do = (todo.len() as u64)
        .saturating_sub(brought + summary.vanished + (summary.refused - too_large) + summary.bad);
    result
}

fn read_source(
    conn: &mut Connection,
    work: &Work,
    todo: &[&Item],
    budget: &Budget,
    send: &mpsc::Sender<Batch>,
    vanished: &mut Vec<(i64, u64)>,
    spent: &mut Duration,
) -> Result<()> {
    let mut examined: Option<&str> = None;
    let mut start = 0;
    while start < todo.len() {
        let folder = todo[start].folder.as_str();
        let mut end = start;
        let mut bytes = 0;
        while end < todo.len()
            && todo[end].folder == folder
            && end - start < BATCH_MESSAGES
            && (end == start || bytes + todo[end].size <= BATCH_BYTES)
        {
            bytes += todo[end].size;
            end += 1;
        }
        let part = &todo[start..end];
        start = end;
        if examined != Some(folder) {
            let selected = conn.examine(folder)?;
            if selected.uidvalidity != part[0].uidvalidity {
                return Err(Error::Refused(format!(
                    "the server renumbered the folder `{}` since the survey; run again",
                    crate::utf7::decode(folder)
                )));
            }
            examined = Some(folder);
        }
        let held = budget.take(bytes);
        let wanted: HashMap<u64, &Item> = part.iter().map(|i| (i.uid, *i)).collect();
        let uids: Vec<u64> = part.iter().map(|i| i.uid).collect();
        let mut messages = Vec::with_capacity(part.len());
        let mut answered = HashSet::new();
        let started = Instant::now();
        conn.bodies(&crate::fetch::uid_set(&uids), &mut |m| {
            let Some(item) = wanted.get(&m.uid) else {
                return Ok(());
            };
            let Some(raw) = m.body else {
                return Err(Error::Source(
                    "the server gave no body for a message".into(),
                ));
            };
            if item.message_id.is_some() && headers::message_id(&raw) != item.message_id {
                return Err(Error::Source(
                    "a message is not the one the survey saw under its number; run again".into(),
                ));
            }
            answered.insert(m.uid);
            messages.push(Message {
                item: (*item).clone(),
                target: target_key(work, item)?,
                sha: stage::sha256(&raw),
                raw,
            });
            Ok(())
        })?;
        *spent += started.elapsed();
        for item in part {
            if !answered.contains(&item.uid) {
                vanished.push((item.message, item.uidvalidity));
            }
        }
        if send.send(Batch { messages, held }).is_err() {
            return Ok(());
        }
    }
    Ok(())
}

/// What the fresh listing of the target says about everything that was brought.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Proof {
    pub expected: u64,
    pub verified: u64,
    /// There, but in another folder than the sorting names.
    pub misplaced: u64,
    /// Only in the trash or spam folder without the sorting saying so.
    pub discarded: u64,
    pub missing: u64,
    pub bad: u64,
    /// No longer at the source when they were asked for: reported, not blocking.
    pub vanished: u64,
    /// The messages proven, by their inventory id.
    pub proven: Vec<i64>,
}

impl Proof {
    pub fn ok(&self) -> bool {
        self.missing == 0 && self.discarded == 0 && self.bad == 0 && self.verified == self.expected
    }
}

/// Asks every target account anew; each email proves one message.
pub fn verify(job: &Job, store: &Store, work: &Work) -> Result<Proof> {
    store.db().execute_batch(SCHEMA).map_err(sql)?;
    let names: Vec<String> = work.accounts.iter().map(|a| a.name.clone()).collect();
    let t = Target::connect(job, &names)?;
    let mut brought: HashMap<(i64, u64), (String, String)> = HashMap::new();
    {
        let mut st = store
            .db()
            .prepare(
                "SELECT message, uidvalidity, state, sha256 FROM arrived WHERE state != 'open'",
            )
            .map_err(sql)?;
        let rows = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .map_err(sql)?;
        for row in rows {
            let (message, uidvalidity, state, sha): (i64, i64, String, String) =
                row.map_err(sql)?;
            brought.insert((message, uidvalidity as u64), (state, sha));
        }
    }
    let mut proof = Proof::default();
    for (i, a) in t.accounts.iter().enumerate() {
        let items: Vec<&Item> = work.messages.iter().filter(|m| m.account == i).collect();
        if items.is_empty() {
            continue;
        }
        let ids = patient(|| t.client.ids(a, "Email", Value::Null, Value::Null)).map_err(target)?;
        let there = held(&t.client, a, &ids)?;
        let folders = mail::folders(&t.client, a).map_err(target)?;
        let mut by_sha: HashMap<&str, Vec<&Held>> = HashMap::new();
        for h in &there {
            by_sha.entry(&h.sha).or_default().push(h);
        }
        let discard: HashSet<&str> = folders
            .list
            .iter()
            .filter(|f| matches!(f.role.as_deref(), Some("trash" | "junk")))
            .map(|f| f.id.as_str())
            .collect();
        let mut used: HashSet<&str> = HashSet::new();
        let mut later: Vec<(&Item, &str)> = Vec::new();
        for item in items {
            let row = brought.get(&(item.message, item.uidvalidity));
            if row.is_some_and(|(state, _)| state == "gone") {
                proof.vanished += 1;
                continue;
            }
            proof.expected += 1;
            let Some((state, sha)) = row else {
                proof.missing += 1;
                continue;
            };
            if state == "bad" {
                proof.bad += 1;
                continue;
            }
            let key = target_key(work, item)?;
            let wanted = mailbox_of(&folders, &key);
            let right = by_sha.get(sha.as_str()).and_then(|l| {
                l.iter().find(|h| {
                    !used.contains(h.email.as_str())
                        && wanted.as_ref().is_some_and(|w| h.mailboxes.contains(w))
                })
            });
            match right {
                Some(h) => {
                    used.insert(&h.email);
                    proof.verified += 1;
                    proof.proven.push(item.message);
                }
                None => later.push((item, sha)),
            }
        }
        // What is left is elsewhere: proven, unless only trash or spam holds it.
        for (item, sha) in later {
            let other = by_sha.get(sha).and_then(|l| {
                l.iter()
                    .filter(|h| !used.contains(h.email.as_str()))
                    .max_by_key(|h| h.mailboxes.iter().any(|m| !discard.contains(m.as_str())))
            });
            match other {
                None => proof.missing += 1,
                Some(h) if h.mailboxes.iter().all(|m| discard.contains(m.as_str())) => {
                    used.insert(&h.email);
                    proof.discarded += 1;
                }
                Some(h) => {
                    used.insert(&h.email);
                    proof.misplaced += 1;
                    proof.verified += 1;
                    proof.proven.push(item.message);
                }
            }
        }
    }
    Ok(proof)
}

/// The mailbox of a `path:` or `role:` key, if it is there.
fn mailbox_of(folders: &mail::Folders, key: &str) -> Option<String> {
    if let Some(role) = key.strip_prefix("role:") {
        return folders.by_role(role).map(|f| f.id.clone());
    }
    let path = key.strip_prefix("path:")?;
    if path.eq_ignore_ascii_case("inbox") {
        return folders.by_role("inbox").map(|f| f.id.clone());
    }
    folders
        .list
        .iter()
        .find(|f| {
            f.path.len() == path.split('/').count()
                && f.path
                    .iter()
                    .zip(path.split('/'))
                    .all(|(a, b)| a.eq_ignore_ascii_case(b))
        })
        .map(|f| f.id.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_five_keywords_are_carried_and_dates_are_written_in_utc() {
        let k = keywords(
            "\\Seen \\Answered \\Flagged \\Draft $Forwarded Junk NonJunk $NotJunk \\Deleted",
        );
        assert_eq!(
            k.keys().cloned().collect::<Vec<_>>(),
            ["$answered", "$draft", "$flagged", "$forwarded", "$seen"]
        );
        assert_eq!(utc(1_710_763_200), "2024-03-18T12:00:00Z");
        assert_eq!(utc(0), "1970-01-01T00:00:00Z");
    }
}
