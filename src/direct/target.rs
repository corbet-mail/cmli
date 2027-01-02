// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! The mail server that receives: signing in, folders, listings.

use super::hex;
use crate::error::{Error, Result};
use crate::job::Job;
use crate::sorting::{Item, Work};
use cmll::{AccountId, Client, Login, Secret, Set, Value, mail};
use serde_json::json;
use std::collections::{HashMap, HashSet};

/// A failure of the target in this tool's terms: a wait that was asked for is a wall.
pub(super) fn target(e: cmll::Error) -> Error {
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

/// The target of the job, signed in once, with the accounts of the work.
pub struct Target {
    pub client: Client,
    pub accounts: Vec<AccountId>,
    /// Their names in the session, under which the inventory keeps what arrived in them.
    pub names: Vec<String>,
    /// The password's forms: a server's word for a refusal is written down and shown without them.
    pub forms: Vec<String>,
}

impl Target {
    pub fn connect(job: &Job, names: &[String]) -> Result<Target> {
        let t = job.target()?;
        let password = job.target_password()?;
        // Every request goes to the address the job names, whatever name the server calls itself by.
        let login = Login::basic(&t.url, &t.user, Secret::new(password.expose())).keep_origin();
        let client = Client::connect(&login).map_err(target)?;
        let mut accounts = Vec::new();
        let mut used = Vec::new();
        for name in names {
            // A table without accounts has one, unnamed: the job's target account.
            let name = if name.is_empty() {
                job.target()?.account.as_str()
            } else {
                name
            };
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
            used.push(name.to_owned());
        }
        Ok(Target {
            client,
            accounts,
            names: used,
            forms: password.forms(&t.user, None),
        })
    }
}

/// The mailbox of every target of one account, by `path:a/b` or `role:x`; missing ones are made.
pub(super) fn folders(
    client: &Client,
    a: &AccountId,
    wanted: &[String],
) -> Result<HashMap<String, String>> {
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

pub(super) fn make(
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

pub(super) fn target_key(work: &Work, item: &Item) -> Result<String> {
    if let Some(role) = &item.role {
        return Ok(format!("role:{role}"));
    }
    work.accounts
        .get(item.account)
        .and_then(|a| a.folders.get(item.target))
        .map(|f| format!("path:{f}"))
        .ok_or_else(|| Error::Io("the sorting names a folder it did not list".into()))
}

/// The mailbox of a `path:` or `role:` key, if it is there.
pub(super) fn mailbox_of(folders: &mail::Folders, key: &str) -> Option<String> {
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

/// One email of an account. Its blob id stays with it through moves and joined conversations; its id may not.
pub(super) struct Held {
    pub(super) email: String,
    pub(super) blob: String,
    pub(super) mailboxes: HashSet<String>,
    pub(super) size: u64,
    pub(super) received: String,
}

/// The emails of these ids that are still there.
pub(super) fn held(client: &Client, a: &AccountId, ids: &[String]) -> Result<Vec<Held>> {
    let got = client
        .get(
            a,
            "Email",
            ids,
            &["id", "blobId", "mailboxIds", "size", "receivedAt"],
        )
        .map_err(target)?;
    let text = |e: &Value, key: &str| e[key].as_str().unwrap_or_default().to_owned();
    got.list
        .iter()
        .map(|e| {
            let blob = text(e, "blobId");
            if blob.is_empty() {
                return Err(Error::Target("an email came without its content".into()));
            }
            Ok(Held {
                email: text(e, "id"),
                blob,
                mailboxes: e["mailboxIds"]
                    .as_object()
                    .map(|m| m.keys().cloned().collect())
                    .unwrap_or_default(),
                size: e["size"].as_u64().unwrap_or(0),
                received: text(e, "receivedAt"),
            })
        })
        .collect()
}

/// The digests the server computes of these contents, as hex, by blob id.
pub(super) fn digests(
    client: &Client,
    a: &AccountId,
    blobs: &[String],
) -> Result<HashMap<String, String>> {
    let found = mail::digests(client, a, blobs).map_err(target)?;
    Ok(found.into_iter().map(|(blob, d)| (blob, hex(&d))).collect())
}

/// Every email of an account, complete: a listing right after much mail came in can lack some, so what the
/// server names as new or changed since is added until it names nothing more.
pub(super) fn every_email(client: &Client, a: &AccountId) -> Result<Vec<String>> {
    for _ in 0..5 {
        let mut state = client.get(a, "Email", &[], &[]).map_err(target)?.state;
        let mut ids = client
            .ids(a, "Email", Value::Null, Value::Null)
            .map_err(target)?;
        let mut known: HashSet<String> = ids.iter().cloned().collect();
        loop {
            let changes = match client.changes(a, "Email", &state) {
                Ok(changes) => changes,
                // The server can no longer say what changed: list again.
                Err(cmll::Error::Method(_)) => break,
                Err(e) => return Err(target(e)),
            };
            let gone: HashSet<String> = changes.destroyed.into_iter().collect();
            ids.retain(|id| !gone.contains(id));
            let before = ids.len();
            for id in changes.created.into_iter().chain(changes.updated) {
                if known.insert(id.clone()) {
                    ids.push(id);
                }
            }
            if ids.len() == before {
                return Ok(ids);
            }
            state = changes.new_state;
        }
    }
    Err(Error::Target(
        "an account changed faster than it could be listed; run again".into(),
    ))
}
