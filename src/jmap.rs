// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! A small JMAP client: the account's mailboxes, emails and content digests. The only methods that change
//! anything are those `place` needs: creating a mailbox, setting which mailboxes an email is in, copying an
//! email into another account of the same session and destroying one that was copied.
//!
//! A server that asks to slow down (429, `rateLimit`, `overQuota`) is waited for, not treated as a failure.

use crate::error::{Error, Result};
use crate::secret::Secret;
use base64::Engine as _;
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::Duration;

/// How often one listing follows the changes, and how often it starts over.
const ROUNDS: usize = 50;
const LISTINGS: usize = 3;

const CORE: &str = "urn:ietf:params:jmap:core";
const MAIL: &str = "urn:ietf:params:jmap:mail";
const BLOB: &str = "urn:ietf:params:jmap:blob";

/// What a change of folders came to.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Updated {
    pub changed: HashSet<String>,
    /// `(id, the server's reason)`.
    pub refused: Vec<(String, String)>,
}

/// One answer of `Email/changes`.
#[derive(Debug)]
pub struct Changes {
    pub state: String,
    /// The server has more to say after `state`.
    pub more: bool,
    pub created: Vec<String>,
    pub updated: Vec<String>,
    pub destroyed: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct TargetMailbox {
    pub id: String,
    pub name: String,
    pub parent: Option<String>,
    pub role: Option<String>,
    /// What this login may do in the folder (`myRights`); true when the server says nothing.
    pub may_add: bool,
    pub may_remove: bool,
    pub may_create_child: bool,
}

#[derive(Debug, Clone)]
pub struct TargetEmail {
    pub id: String,
    pub blob_id: String,
    pub size: u64,
    pub mailboxes: Vec<String>,
}

/// How long to wait for a server that asks to slow down: doubling from `first` up to `longest`, until
/// `total` has passed.
#[derive(Debug, Clone, Copy)]
pub struct Patience {
    pub first: Duration,
    pub longest: Duration,
    pub total: Duration,
}

impl Default for Patience {
    fn default() -> Patience {
        // upload quotas are counted per hour
        Patience {
            first: Duration::from_secs(1),
            longest: Duration::from_secs(60),
            total: Duration::from_secs(75 * 60),
        }
    }
}

impl Patience {
    /// Waits before the next try; false when the patience is used up.
    fn wait(&self, delay: &mut Duration, waited: &mut Duration) -> bool {
        if *waited >= self.total {
            return false;
        }
        if delay.is_zero() {
            *delay = self.first;
        }
        if *delay >= self.longest {
            eprintln!(
                "cmli: the server asks to slow down; waiting {} seconds",
                delay.as_secs()
            );
        }
        std::thread::sleep(*delay);
        *waited += *delay;
        *delay = (*delay * 2).min(self.longest);
        true
    }
}

/// Error types that say "not now" rather than "no".
fn later(kind: Option<&str>) -> bool {
    matches!(
        kind,
        Some("rateLimit" | "overQuota" | "serverUnavailable" | "tooManyRequests")
    )
}

/// An account as the session describes it.
#[derive(Debug, Clone)]
pub struct AccountInfo {
    pub name: String,
    pub id: String,
    pub read_only: bool,
    pub may_create_top: bool,
}

#[derive(Clone)]
pub struct Client {
    agent: ureq::Agent,
    /// The password in every form a server may repeat it in.
    secrets: Vec<String>,
    accounts: Vec<AccountInfo>,
    pub patience: Patience,
    auth: String,
    api_url: String,
    pub account_id: String,
    has_blob: bool,
    /// How many objects one request may carry (the server's own limit, at most 256).
    batch: usize,
    /// The same for a change.
    set_batch: usize,
}

fn target(e: impl std::fmt::Display) -> Error {
    Error::Target(e.to_string())
}

impl Client {
    /// Opens the JMAP session and picks the account by its name in that session.
    pub fn connect(
        base: &str,
        user: &str,
        password: &Secret,
        account_name: &str,
    ) -> Result<Client> {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(300)))
            // The session address often redirects to the session document on the same host.
            .redirect_auth_headers(ureq::config::RedirectAuthHeaders::SameHost)
            .build()
            .into();
        let auth = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD
                .encode(format!("{user}:{}", password.expose()))
        );
        let session_url = if base.trim_end_matches('/').matches('/').count() <= 2 {
            format!("{}/.well-known/jmap", base.trim_end_matches('/'))
        } else {
            base.to_owned()
        };
        let patience = Patience::default();
        let (mut delay, mut waited) = (Duration::ZERO, Duration::ZERO);
        let mut resp = loop {
            match agent
                .get(&session_url)
                .header("Authorization", &auth)
                .call()
            {
                Ok(resp) => break resp,
                Err(ureq::Error::StatusCode(429 | 503))
                    if patience.wait(&mut delay, &mut waited) => {}
                Err(e) => {
                    return Err(target(format!(
                        "the JMAP session could not be opened: {}",
                        describe(&e)
                    )));
                }
            }
        };
        let session: Value = resp.body_mut().read_json().map_err(target)?;
        let api_url = session["apiUrl"]
            .as_str()
            .ok_or_else(|| target("the session names no apiUrl"))?
            .to_owned();
        let accounts: Vec<AccountInfo> = session["accounts"]
            .as_object()
            .ok_or_else(|| target("the session lists no accounts"))?
            .iter()
            .map(|(id, a)| AccountInfo {
                id: id.clone(),
                name: a["name"].as_str().unwrap_or_default().to_owned(),
                read_only: a["isReadOnly"].as_bool().unwrap_or(false),
                may_create_top: a["accountCapabilities"][MAIL]["mayCreateTopLevelMailbox"]
                    .as_bool()
                    .unwrap_or(true),
            })
            .collect();
        let caps = &session["capabilities"];
        let max_get = caps[CORE]["maxObjectsInGet"]
            .as_u64()
            .unwrap_or(256)
            .clamp(1, 256) as usize;
        let max_set = caps[CORE]["maxObjectsInSet"]
            .as_u64()
            .unwrap_or(256)
            .clamp(1, 256) as usize;
        let client = Client {
            set_batch: max_set,
            agent,
            accounts,
            patience,
            auth,
            secrets: password.forms(user, None),
            api_url,
            account_id: String::new(),
            has_blob: caps.get(BLOB).is_some(),
            batch: max_get,
        };
        client.for_account(account_name)
    }

    /// The same session, working on another of its accounts.
    pub fn for_account(&self, account_name: &str) -> Result<Client> {
        let found = self.account(account_name).ok_or_else(|| {
            let names: Vec<&str> = self.accounts.iter().map(|a| a.name.as_str()).collect();
            let listed = crate::secret::redact(names.join(", "), &self.secrets);
            target(format!(
                "the session has no account named {account_name}; it lists: {listed}"
            ))
        })?;
        let mut client = self.clone();
        client.account_id = found.id.clone();
        Ok(client)
    }

    pub fn account(&self, name: &str) -> Option<&AccountInfo> {
        self.accounts.iter().find(|a| a.name == name)
    }

    /// A word of the server's that goes into an error or a report. It has seen the login and may repeat it.
    fn said(&self, word: &Value, or: &str) -> String {
        crate::secret::redact(word.as_str().unwrap_or(or).to_owned(), &self.secrets)
    }

    /// One request with a list of method calls; returns the responses in order, errors among them.
    fn send(&self, using: &[&str], calls: Value) -> Result<Vec<Value>> {
        let body = json!({ "using": using, "methodCalls": calls });
        let (mut delay, mut waited) = (Duration::ZERO, Duration::ZERO);
        loop {
            let sent = self
                .agent
                .post(&self.api_url)
                .header("Authorization", &self.auth)
                .send_json(&body);
            let mut resp = match sent {
                Ok(resp) => resp,
                Err(ureq::Error::StatusCode(429 | 503))
                    if self.patience.wait(&mut delay, &mut waited) =>
                {
                    continue;
                }
                Err(e) => return Err(target(format!("a JMAP request failed: {}", describe(&e)))),
            };
            let v: Value = resp.body_mut().read_json().map_err(target)?;
            let responses = v["methodResponses"]
                .as_array()
                .ok_or_else(|| target("the answer holds no methodResponses"))?;
            // the first method was not carried out: the whole request can be sent again
            if responses
                .first()
                .is_some_and(|r| r[0] == "error" && later(r[1]["type"].as_str()))
                && self.patience.wait(&mut delay, &mut waited)
            {
                continue;
            }
            return Ok(responses.clone());
        }
    }

    /// Copies emails of `from` into this account, each with the given folders, keywords and date. One entry per
    /// request comes back: the new id, or the reason it was not copied. Those the server puts off are sent again.
    ///
    /// A server can answer `alreadyExists` with the id of an email it has removed a moment ago and not yet
    /// forgotten (seen with a busy server); such an answer is a "not now" like the others.
    pub fn copy(&self, from: &Client, emails: &[CopyRequest]) -> Result<Vec<Copied>> {
        let mut out: Vec<Option<Copied>> = emails.iter().map(|_| None).collect();
        let (mut delay, mut waited) = (Duration::ZERO, Duration::ZERO);
        // forgetting takes moments, not the hour an upload quota takes
        let mut forgetting = self.patience;
        forgetting.total = forgetting.total.min(Duration::from_secs(10 * 60));
        forgetting.longest = forgetting.longest.min(Duration::from_secs(10));
        loop {
            let create: serde_json::Map<String, Value> = emails
                .iter()
                .enumerate()
                .filter(|(i, _)| out[*i].is_none())
                .map(|(i, e)| {
                    let set = |items: &BTreeSet<String>| -> serde_json::Map<String, Value> {
                        items
                            .iter()
                            .map(|x| (x.clone(), Value::Bool(true)))
                            .collect()
                    };
                    (
                        format!("k{i}"),
                        json!({
                            "id": e.id,
                            "mailboxIds": set(e.mailboxes),
                            "keywords": set(e.keywords),
                            "receivedAt": e.received
                        }),
                    )
                })
                .collect();
            let r = self.call(
                &[CORE, MAIL],
                json!([["Email/copy", {"fromAccountId": from.account_id, "accountId": self.account_id, "create": create}, "c"]]),
            )?;
            let mut put_off = false;
            let mut stale = false;
            let named: Vec<String> = emails
                .iter()
                .enumerate()
                .filter_map(|(i, _)| {
                    let why = &r[0][1]["notCreated"][format!("k{i}")];
                    why["existingId"].as_str().map(str::to_owned)
                })
                .collect();
            let there: HashSet<String> = if named.is_empty() {
                HashSet::new()
            } else {
                let (_, list) = self.emails_by_id(&named, &["id"])?;
                list.iter()
                    .filter_map(|e| e["id"].as_str().map(str::to_owned))
                    .collect()
            };
            for (i, slot) in out.iter_mut().enumerate() {
                if slot.is_some() {
                    continue;
                }
                let key = format!("k{i}");
                if let Some(id) = r[0][1]["created"][&key]["id"].as_str() {
                    *slot = Some(Copied::New(id.to_owned()));
                    continue;
                }
                let why = &r[0][1]["notCreated"][&key];
                match why["type"].as_str() {
                    kind if later(kind) => put_off = true,
                    Some("alreadyExists") => {
                        let existing = why["existingId"].as_str().unwrap_or_default();
                        if there.contains(existing) {
                            *slot = Some(Copied::Exists(existing.to_owned()));
                        } else {
                            stale = true;
                        }
                    }
                    _ => *slot = Some(Copied::Refused(self.said(&why["type"], "no reason given"))),
                }
            }
            let patience = if put_off { &self.patience } else { &forgetting };
            if !(put_off || stale) || !patience.wait(&mut delay, &mut waited) {
                break;
            }
        }
        Ok(out
            .into_iter()
            .map(|c| c.unwrap_or_else(|| Copied::Refused("put off for too long".into())))
            .collect())
    }

    /// Destroys emails, provided the account's emails are still at `state`. Returns the ids destroyed, or none
    /// at all when the state has moved on.
    pub fn destroy(&self, ids: &[String], state: &str) -> Result<Option<Vec<String>>> {
        let (mut delay, mut waited) = (Duration::ZERO, Duration::ZERO);
        loop {
            let r = self.send(
                &[CORE, MAIL],
                json!([["Email/set", {"accountId": self.account_id, "ifInState": state, "destroy": ids}, "d"]]),
            )?;
            if r[0][0] == "error" {
                if r[0][1]["type"] == "stateMismatch" {
                    return Ok(None);
                }
                return Err(target(format!(
                    "the server refused a JMAP call: {}",
                    self.said(&r[0][1]["type"], "error")
                )));
            }
            let destroyed: Vec<String> = r[0][1]["destroyed"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect();
            let put_off = r[0][1]["notDestroyed"]
                .as_object()
                .is_some_and(|m| m.values().any(|w| later(w["type"].as_str())));
            // the state has moved with what was destroyed: the caller reads again and asks for the rest
            if put_off && destroyed.is_empty() && self.patience.wait(&mut delay, &mut waited) {
                continue;
            }
            return Ok(Some(destroyed));
        }
    }

    /// The ids of the emails in one folder.
    pub fn emails_in(&self, mailbox: &str) -> Result<Vec<String>> {
        self.query_paged(Some(mailbox), self.batch, &mut |_| Ok(()))
    }

    /// The same, where an error among the responses ends the command.
    fn call(&self, using: &[&str], calls: Value) -> Result<Vec<Value>> {
        let responses = self.send(using, calls)?;
        for r in &responses {
            if r[0] == "error" {
                return Err(target(format!(
                    "the server refused a JMAP call: {} {}",
                    self.said(&r[1]["type"], "error"),
                    self.said(&r[1]["description"], "")
                )));
            }
        }
        Ok(responses)
    }

    /// Creates a mailbox and returns its id.
    pub fn create_mailbox(
        &self,
        name: &str,
        parent: Option<&str>,
        role: Option<&str>,
    ) -> Result<String> {
        let mut new = json!({"name": name, "parentId": parent, "isSubscribed": true});
        if let Some(role) = role {
            new["role"] = json!(role);
        }
        let r = self.call(
            &[CORE, MAIL],
            json!([["Mailbox/set", {"accountId": self.account_id, "create": {"new": new}}, "c"]]),
        )?;
        r[0][1]["created"]["new"]["id"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| {
                let why = &r[0][1]["notCreated"]["new"];
                target(format!(
                    "the folder `{name}` could not be created: {} {}",
                    self.said(&why["type"], "no reason given"),
                    self.said(&why["description"], "")
                ))
            })
    }

    /// Puts each email into exactly the given mailboxes, provided the account's emails are still at `state`
    /// (`ifInState`). Returns what the server changed and refused, or none at all when the state has moved on.
    pub fn set_mailboxes(
        &self,
        updates: &[(&str, &BTreeSet<String>)],
        state: &str,
    ) -> Result<Option<Updated>> {
        let update: serde_json::Map<String, Value> = updates
            .iter()
            .map(|(id, mailboxes)| {
                let within: serde_json::Map<String, Value> = mailboxes
                    .iter()
                    .map(|m| (m.clone(), Value::Bool(true)))
                    .collect();
                ((*id).to_owned(), json!({ "mailboxIds": within }))
            })
            .collect();
        let r = self.send(
            &[CORE, MAIL],
            json!([["Email/set", {"accountId": self.account_id, "ifInState": state, "update": update}, "s"]]),
        )?;
        if r[0][0] == "error" {
            if r[0][1]["type"] == "stateMismatch" {
                return Ok(None);
            }
            return Err(target(format!(
                "the server refused a JMAP call: {}",
                self.said(&r[0][1]["type"], "error")
            )));
        }
        let of = |name: &str| r[0][1][name].as_object().into_iter().flatten();
        Ok(Some(Updated {
            changed: of("updated").map(|(id, _)| id.clone()).collect(),
            refused: of("notUpdated")
                .map(|(id, why)| (id.clone(), self.said(&why["type"], "no reason given")))
                .collect(),
        }))
    }

    pub fn mailboxes(&self) -> Result<Vec<TargetMailbox>> {
        let r = self.call(
            &[CORE, MAIL],
            json!([["Mailbox/get", {"accountId": self.account_id, "properties": ["id", "name", "parentId", "role", "myRights"]}, "m"]]),
        )?;
        Ok(r[0][1]["list"]
            .as_array()
            .map(|l| {
                l.iter()
                    .map(|m| TargetMailbox {
                        id: m["id"].as_str().unwrap_or_default().to_owned(),
                        name: m["name"].as_str().unwrap_or_default().to_owned(),
                        parent: m["parentId"].as_str().map(str::to_owned),
                        role: m["role"].as_str().map(str::to_owned),
                        may_add: m["myRights"]["mayAddItems"].as_bool().unwrap_or(true),
                        may_remove: m["myRights"]["mayRemoveItems"].as_bool().unwrap_or(true),
                        may_create_child: m["myRights"]["mayCreateChild"].as_bool().unwrap_or(true),
                    })
                    .collect()
            })
            .unwrap_or_default())
    }

    /// Every email of the account: its blob, size and mailboxes. Read page by page.
    pub fn emails(&self) -> Result<Vec<TargetEmail>> {
        let mut out = Vec::new();
        let mut position = 0usize;
        loop {
            let r = self.call(
                &[CORE, MAIL],
                json!([
                    ["Email/query", {"accountId": self.account_id, "position": position, "limit": self.batch}, "q"],
                    ["Email/get", {
                        "accountId": self.account_id,
                        "#ids": {"resultOf": "q", "name": "Email/query", "path": "/ids"},
                        "properties": ["id", "blobId", "size", "mailboxIds"]
                    }, "g"]
                ]),
            )?;
            let ids = r[0][1]["ids"].as_array().map_or(0, Vec::len);
            if let Some(list) = r[1][1]["list"].as_array() {
                for e in list {
                    out.push(TargetEmail {
                        id: e["id"].as_str().unwrap_or_default().to_owned(),
                        blob_id: e["blobId"].as_str().unwrap_or_default().to_owned(),
                        size: e["size"].as_u64().unwrap_or(0),
                        mailboxes: e["mailboxIds"]
                            .as_object()
                            .map(|m| {
                                m.iter()
                                    .filter(|(_, v)| v.as_bool() == Some(true))
                                    .map(|(k, _)| k.clone())
                                    .collect()
                            })
                            .unwrap_or_default(),
                    });
                }
            }
            if ids < self.batch {
                return Ok(out);
            }
            position += ids;
        }
    }

    /// How many objects one request may carry.
    pub fn batch(&self) -> usize {
        self.batch.min(self.set_batch)
    }

    /// The id of every email of the account, oldest first.
    pub fn email_ids(&self) -> Result<Vec<String>> {
        self.email_ids_paged(self.batch, &mut |_| Ok(()))
    }

    /// The same in pages of at most `page` ids; `each` sees every page as it arrives.
    ///
    /// A page starts after the last id of the one before (`anchor`), not at a number: an email that leaves the
    /// account between two pages would move everything behind it up, and one id would never be seen. When the
    /// anchor itself has left, the id before it takes its place.
    pub fn email_ids_paged(
        &self,
        page: usize,
        each: &mut dyn FnMut(&[String]) -> Result<()>,
    ) -> Result<Vec<String>> {
        self.query_paged(None, page, each)
    }

    /// Every complete listing of an account is made here: the ids are listed and then `Email/changes` is followed
    /// until it names nothing new. `read` sees the ids in batches of any size, some of them more than once;
    /// what comes back is the ids the account holds at the end, and only those count.
    pub fn every_email(
        &self,
        read: &mut dyn FnMut(&[String]) -> Result<()>,
    ) -> Result<HashSet<String>> {
        // a server that can no longer say what changed leaves only listing again
        'listing: for _ in 0..LISTINGS {
            let mut since = self.email_state()?;
            let mut ids = self.email_ids()?;
            let mut present: HashSet<String> = ids.iter().cloned().collect();
            for _ in 0..ROUNDS {
                read(&ids)?;
                let Some(changes) = self.email_changes(&since)? else {
                    continue 'listing;
                };
                since = changes.state;
                for id in &changes.destroyed {
                    present.remove(id);
                }
                ids = changes.created;
                present.extend(ids.iter().cloned());
                ids.extend(changes.updated);
                if ids.is_empty() && !changes.more {
                    return Ok(present);
                }
            }
            return Err(Error::Source(
                "the account does not stop changing; run again when less mail is moving".into(),
            ));
        }
        Err(Error::Source(
            "the account changes faster than the server can tell; run again later".into(),
        ))
    }

    /// Every email of the account with these properties (`id` must be one of them), as listed by
    /// [`Client::every_email`].
    pub fn all_emails(&self, properties: &[&str]) -> Result<Vec<Value>> {
        let mut all: HashMap<String, Value> = HashMap::new();
        let present = self.every_email(&mut |ids| {
            for chunk in ids.chunks(self.batch()) {
                for email in self.emails_by_id(chunk, properties)?.1 {
                    if let Some(id) = email["id"].as_str() {
                        all.insert(id.to_owned(), email);
                    }
                }
            }
            Ok(())
        })?;
        all.retain(|id, _| present.contains(id));
        Ok(all.into_values().collect())
    }

    /// The state of the account's emails, to ask later what changed since.
    pub fn email_state(&self) -> Result<String> {
        Ok(self.emails_by_id(&[], &["id"])?.0)
    }

    /// What happened to the account's emails since `since`; none when the server can no longer say.
    pub fn email_changes(&self, since: &str) -> Result<Option<Changes>> {
        let r = self.send(
            &[CORE, MAIL],
            json!([["Email/changes", {"accountId": self.account_id, "sinceState": since}, "c"]]),
        )?;
        if r[0][0] == "error" {
            if r[0][1]["type"] == "cannotCalculateChanges" {
                return Ok(None);
            }
            return Err(target(format!(
                "the server refused a JMAP call: {}",
                self.said(&r[0][1]["type"], "error")
            )));
        }
        let ids = |name: &str| -> Vec<String> {
            r[0][1][name]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        };
        Ok(Some(Changes {
            state: r[0][1]["newState"].as_str().unwrap_or(since).to_owned(),
            more: r[0][1]["hasMoreChanges"].as_bool() == Some(true),
            created: ids("created"),
            updated: ids("updated"),
            destroyed: ids("destroyed"),
        }))
    }

    fn query_paged(
        &self,
        mailbox: Option<&str>,
        page: usize,
        each: &mut dyn FnMut(&[String]) -> Result<()>,
    ) -> Result<Vec<String>> {
        let mut out: Vec<String> = Vec::new();
        let mut seen = HashSet::new();
        loop {
            let mut query = json!({
                "accountId": self.account_id,
                "sort": [{"property": "receivedAt", "isAscending": true}],
                "limit": page.max(1)
            });
            if let Some(mailbox) = mailbox {
                query["filter"] = json!({ "inMailbox": mailbox });
            }
            match out.last() {
                Some(last) => {
                    query["anchor"] = json!(last);
                    query["anchorOffset"] = json!(1);
                }
                None => query["position"] = json!(0),
            }
            let r = self.send(&[CORE, MAIL], json!([["Email/query", query, "q"]]))?;
            if r[0][0] == "error" {
                if r[0][1]["type"] == "anchorNotFound" && out.pop().is_some() {
                    continue;
                }
                return Err(target(format!(
                    "the server refused a JMAP call: {}",
                    self.said(&r[0][1]["type"], "error")
                )));
            }
            let ids: Vec<String> = r[0][1]["ids"]
                .as_array()
                .ok_or_else(|| target("a query answered without ids"))?
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect();
            if ids.is_empty() {
                return Ok(out);
            }
            let before = out.len();
            out.extend(ids.iter().filter(|id| seen.insert((*id).clone())).cloned());
            if out.len() == before {
                return Err(target(
                    "the server's query does not move past its anchor, so the emails cannot all be listed",
                ));
            }
            each(&ids)?;
        }
    }

    /// The given properties of at most [`Client::batch`] emails, and the state of the account's emails. An id the
    /// account no longer holds is simply not in the list.
    pub fn emails_by_id(
        &self,
        ids: &[String],
        properties: &[&str],
    ) -> Result<(String, Vec<Value>)> {
        let r = self.call(
            &[CORE, MAIL],
            json!([["Email/get", {"accountId": self.account_id, "ids": ids, "properties": properties}, "g"]]),
        )?;
        let state = r[0][1]["state"].as_str().unwrap_or_default().to_owned();
        let list = r[0][1]["list"]
            .as_array()
            .ok_or_else(|| target("an Email/get answered without a list"))?;
        Ok((state, list.clone()))
    }

    /// SHA-256 of the content of the given blobs, computed by the server (`Blob/get`, RFC 9404): the
    /// messages themselves are not downloaded.
    pub fn digests(&self, blob_ids: &[String]) -> Result<HashMap<String, [u8; 32]>> {
        if !self.has_blob {
            return Err(target(
                "the target does not offer the JMAP Blob extension (RFC 9404), which verification needs to compare content without downloading it",
            ));
        }
        let mut out = HashMap::new();
        for chunk in blob_ids.chunks(self.batch) {
            let r = self.call(
                &[CORE, BLOB],
                json!([["Blob/get", {"accountId": self.account_id, "ids": chunk, "properties": ["digest:sha-256"]}, "b"]]),
            )?;
            for b in r[0][1]["list"].as_array().into_iter().flatten() {
                let (Some(id), Some(d)) = (b["id"].as_str(), b["digest:sha-256"].as_str()) else {
                    continue;
                };
                let raw = base64::engine::general_purpose::STANDARD
                    .decode(d)
                    .map_err(|e| target(format!("the server's digest is not base64: {e}")))?;
                if let Ok(arr) = <[u8; 32]>::try_from(raw.as_slice()) {
                    out.insert(id.to_owned(), arr);
                }
            }
        }
        Ok(out)
    }
}

/// One email to copy.
pub struct CopyRequest<'a> {
    pub id: &'a str,
    pub mailboxes: &'a BTreeSet<String>,
    pub keywords: &'a BTreeSet<String>,
    pub received: &'a str,
}

/// What became of one request to copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Copied {
    New(String),
    /// The account holds this email already, under this id.
    Exists(String),
    /// The server's word for why not.
    Refused(String),
}

/// An error in words that name the status, never the request (which carries the login).
fn describe(e: &ureq::Error) -> String {
    match e {
        ureq::Error::StatusCode(401) => "the login was refused (401)".into(),
        ureq::Error::StatusCode(code) => format!("the server answered {code}"),
        other => other.to_string(),
    }
}
