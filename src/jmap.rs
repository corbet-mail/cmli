// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! A small JMAP client: the account's mailboxes, emails and content digests. The only methods that change
//! anything are the two `place` needs, creating a mailbox and setting which mailboxes an email is in.

use crate::error::{Error, Result};
use crate::secret::Secret;
use base64::Engine as _;
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::Duration;

const CORE: &str = "urn:ietf:params:jmap:core";
const MAIL: &str = "urn:ietf:params:jmap:mail";
const BLOB: &str = "urn:ietf:params:jmap:blob";

#[derive(Debug, Clone)]
pub struct TargetMailbox {
    pub id: String,
    pub name: String,
    pub parent: Option<String>,
    pub role: Option<String>,
}

#[derive(Debug, Clone)]
pub struct TargetEmail {
    pub id: String,
    pub blob_id: String,
    pub size: u64,
    pub mailboxes: Vec<String>,
}

pub struct Client {
    agent: ureq::Agent,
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
        let mut resp = agent
            .get(&session_url)
            .header("Authorization", &auth)
            .call()
            .map_err(|e| {
                target(format!(
                    "the JMAP session could not be opened: {}",
                    describe(&e)
                ))
            })?;
        let session: Value = resp.body_mut().read_json().map_err(target)?;
        let api_url = session["apiUrl"]
            .as_str()
            .ok_or_else(|| target("the session names no apiUrl"))?
            .to_owned();
        let accounts = session["accounts"]
            .as_object()
            .ok_or_else(|| target("the session lists no accounts"))?;
        let account_id = accounts
            .iter()
            .find(|(_, a)| a["name"].as_str() == Some(account_name))
            .map(|(id, _)| id.clone())
            .ok_or_else(|| {
                let names: Vec<&str> = accounts
                    .values()
                    .filter_map(|a| a["name"].as_str())
                    .collect();
                target(format!(
                    "the session has no account named {account_name}; it lists: {}",
                    names.join(", ")
                ))
            })?;
        let caps = &session["capabilities"];
        let max_get = caps[CORE]["maxObjectsInGet"]
            .as_u64()
            .unwrap_or(256)
            .clamp(1, 256) as usize;
        let max_set = caps[CORE]["maxObjectsInSet"]
            .as_u64()
            .unwrap_or(256)
            .clamp(1, 256) as usize;
        Ok(Client {
            set_batch: max_set,
            agent,
            auth,
            api_url,
            account_id,
            has_blob: caps.get(BLOB).is_some(),
            batch: max_get,
        })
    }

    /// One request with a list of method calls; returns the responses in order, errors among them.
    fn send(&self, using: &[&str], calls: Value) -> Result<Vec<Value>> {
        let body = json!({ "using": using, "methodCalls": calls });
        let mut resp = self
            .agent
            .post(&self.api_url)
            .header("Authorization", &self.auth)
            .send_json(&body)
            .map_err(|e| target(format!("a JMAP request failed: {}", describe(&e))))?;
        let v: Value = resp.body_mut().read_json().map_err(target)?;
        let responses = v["methodResponses"]
            .as_array()
            .ok_or_else(|| target("the answer holds no methodResponses"))?;
        Ok(responses.clone())
    }

    /// The same, where an error among the responses ends the command.
    fn call(&self, using: &[&str], calls: Value) -> Result<Vec<Value>> {
        let responses = self.send(using, calls)?;
        for r in &responses {
            if r[0] == "error" {
                return Err(target(format!(
                    "the server refused a JMAP call: {} {}",
                    r[1]["type"].as_str().unwrap_or("error"),
                    r[1]["description"].as_str().unwrap_or("")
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
                    why["type"].as_str().unwrap_or("no reason given"),
                    why["description"].as_str().unwrap_or("")
                ))
            })
    }

    /// Puts each email into exactly the given mailboxes, provided the account's emails are still at `state`
    /// (`ifInState`). Returns the ids the server changed, or none at all when the state has moved on.
    pub fn set_mailboxes(
        &self,
        updates: &[(&str, &BTreeSet<String>)],
        state: &str,
    ) -> Result<Option<Vec<String>>> {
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
                r[0][1]["type"].as_str().unwrap_or("error")
            )));
        }
        Ok(Some(
            r[0][1]["updated"]
                .as_object()
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default(),
        ))
    }

    pub fn mailboxes(&self) -> Result<Vec<TargetMailbox>> {
        let r = self.call(
            &[CORE, MAIL],
            json!([["Mailbox/get", {"accountId": self.account_id, "properties": ["id", "name", "parentId", "role"]}, "m"]]),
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
        let mut out: Vec<String> = Vec::new();
        let mut seen = HashSet::new();
        loop {
            let mut query = json!({
                "accountId": self.account_id,
                "sort": [{"property": "receivedAt", "isAscending": true}],
                "limit": page.max(1)
            });
            match out.last() {
                Some(last) => {
                    query["anchor"] = json!(last);
                    query["anchorOffset"] = json!(1);
                }
                None => query["position"] = json!(0),
            }
            let r = self.send(&[CORE, MAIL], json!([["Email/query", query, "q"]]))?;
            if r[0][0] == "error" {
                if r[0][1]["type"] == "anchorNotFound"
                    && let Some(gone) = out.pop()
                {
                    seen.remove(&gone);
                    continue;
                }
                return Err(target(format!(
                    "the server refused a JMAP call: {}",
                    r[0][1]["type"].as_str().unwrap_or("error")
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

/// An error in words that name the status, never the request (which carries the login).
fn describe(e: &ureq::Error) -> String {
    match e {
        ureq::Error::StatusCode(401) => "the login was refused (401)".into(),
        ureq::Error::StatusCode(code) => format!("the server answered {code}"),
        other => other.to_string(),
    }
}
