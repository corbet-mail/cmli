// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! The target as `empty` asks it before each portion: emails and the digests of their content.

use crate::fake_imap::FakeMsg;
use crate::fake_jmap;
use base64::Engine as _;
use cmli::receipt::{Arrived, Folder};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};

pub type Tell = Box<dyn Fn(&str) + Send>;

#[derive(Default)]
pub struct State {
    /// Email id (its blob id too) and its content.
    pub emails: Vec<(String, Vec<u8>)>,
    /// The content of destroyed emails, which a server can still be asked about for a while.
    gone: Vec<(String, Vec<u8>)>,
    /// Every email id that changed, in order; the state is the length.
    changed: Vec<String>,
    /// Destroy this one when the digests are asked for the n-th time.
    pub destroy_on_ask: Option<(u32, String)>,
    pub asked: u32,
    /// Refuse to make a folder.
    pub no_new_folder: bool,
    /// Told of each folder that is made, by name: how a source that is the same mailbox gets to show it.
    pub on_make: Option<Tell>,
    /// Refuse to remove one again: 200 in the answer to the call, any other status in place of an answer.
    pub keeps_folder: Option<u16>,
    /// The account (its id) in which the removal of a folder is answered by a pause, whatever the others say.
    pub pauses_removal_in: Option<String>,
    /// The folders made and not removed again.
    pub made: Vec<String>,
    /// Email id to the mailbox it was moved to; all others are in `in`.
    pub moved: std::collections::HashMap<String, String>,
}

impl State {
    pub fn destroy(&mut self, id: &str) {
        let (gone, emails) = std::mem::take(&mut self.emails)
            .into_iter()
            .partition(|(i, _)| i == id);
        self.emails = emails;
        let gone: Vec<(String, Vec<u8>)> = gone;
        self.gone.extend(gone);
        self.changed.push(id.to_owned());
    }

    /// Moves one email: `in` (the inbox), `trash`, `junk` or `below` (a folder under the trash).
    pub fn move_to(&mut self, id: &str, mailbox: &str) {
        self.moved.insert(id.to_owned(), mailbox.to_owned());
        self.changed.push(id.to_owned());
    }

    pub fn alter(&mut self, id: &str) {
        for (_, raw) in self.emails.iter_mut().filter(|(i, _)| i == id) {
            raw.push(b'x');
        }
        self.changed.push(id.to_owned());
    }
}

pub struct Held {
    pub url: String,
    pub state: Arc<Mutex<State>>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn answer(st: &mut State, name: &str, args: &Value) -> Value {
    let wanted: Vec<&str> = args["ids"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let now = st.changed.len().to_string();
    match name {
        "Email/get" => {
            let (mut list, mut gone) = (Vec::new(), Vec::new());
            for id in wanted {
                match st.emails.iter().find(|(i, _)| i == id) {
                    Some((id, _)) => {
                        let mailbox = st.moved.get(id).map_or("in", String::as_str);
                        list.push(json!({"id": id, "blobId": id, "mailboxIds": {mailbox: true}}));
                    }
                    None => gone.push(id),
                }
            }
            json!({"state": now, "list": list, "notFound": gone})
        }
        "Mailbox/get" => {
            let folder = |id: &str, role: Option<&str>, parent: Option<&str>| {
                json!({"id": id, "name": id, "role": role, "parentId": parent, "totalEmails": 0,
                       "sortOrder": 0, "isSubscribed": true,
                       "myRights": {"mayReadItems": true, "mayAddItems": true}})
            };
            json!({"state": now, "notFound": [], "list": [
                folder("in", Some("inbox"), None),
                folder("trash", Some("trash"), None),
                folder("junk", Some("junk"), None),
                folder("below", None, Some("trash")),
            ]})
        }
        "Mailbox/set" => {
            if args["create"].get("new").is_some() && st.no_new_folder {
                return json!({"oldState": now, "newState": now,
                              "notCreated": {"new": {"type": "forbidden"}}});
            }
            if let Some(new) = args["create"].get("new") {
                let name = new["name"].as_str().unwrap().to_owned();
                if let Some(tell) = &st.on_make {
                    tell(&name);
                }
                st.made.push(name.clone());
                return json!({"oldState": now, "newState": now, "created": {"new": {"id": name}}});
            }
            let destroyed: Vec<&str> = args["destroy"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(Value::as_str)
                .collect();
            if st.keeps_folder == Some(200) {
                let why = json!({"type": "forbidden"});
                let refused: serde_json::Map<String, Value> = destroyed
                    .iter()
                    .map(|d| (d.to_string(), why.clone()))
                    .collect();
                return json!({"oldState": now, "newState": now, "notDestroyed": refused});
            }
            st.made.retain(|m| !destroyed.contains(&m.as_str()));
            json!({"oldState": now, "newState": now, "destroyed": destroyed})
        }
        "Email/query" => {
            let ids: Vec<&String> = if args.get("anchor").is_some() {
                Vec::new()
            } else {
                st.emails.iter().map(|(i, _)| i).collect()
            };
            json!({"ids": ids, "position": 0, "queryState": "q", "canCalculateChanges": false})
        }
        "Email/changes" => {
            let since: usize = args["sinceState"].as_str().unwrap().parse().unwrap();
            let (there, gone): (Vec<&String>, Vec<&String>) = st.changed[since..]
                .iter()
                .partition(|id| st.emails.iter().any(|(i, _)| i == *id));
            json!({"oldState": since.to_string(), "newState": now, "hasMoreChanges": false,
                   "created": [], "updated": there, "destroyed": gone})
        }
        "Blob/get" => {
            st.asked += 1;
            if let Some((n, id)) = st.destroy_on_ask.clone()
                && n == st.asked
            {
                st.destroy(&id);
            }
            let list: Vec<Value> = wanted
                .iter()
                .map(|id| {
                    let raw = st.emails.iter().chain(&st.gone).find(|(i, _)| i == id);
                    let raw = raw.map_or(Vec::new(), |(_, r)| r.clone());
                    let digest =
                        base64::engine::general_purpose::STANDARD.encode(Sha256::digest(&raw));
                    json!({"id": id, "digest:sha-256": digest})
                })
                .collect();
            json!({"list": list, "notFound": []})
        }
        other => panic!("not expected: {other}"),
    }
}

impl Held {
    pub fn start() -> Held {
        let state = Arc::new(Mutex::new(State::default()));
        let shared = state.clone();
        let fake = fake_jmap::start(
            &["person".to_owned(), "team".to_owned()],
            Box::new(move |calls| {
                let mut st = shared.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(status) = st.keeps_folder.filter(|s| *s != 200)
                    && calls.iter().any(|c| c[1]["destroy"][0].is_string())
                {
                    return Err(status);
                }
                if let Some(id) = &st.pauses_removal_in
                    && calls
                        .iter()
                        .any(|c| c[1]["accountId"] == **id && c[1]["destroy"][0].is_string())
                {
                    return Err(503);
                }
                Ok(calls
                    .iter()
                    .map(|c| {
                        let name = c[0].as_str().unwrap();
                        json!([name, answer(&mut st, name, &c[1]), c[2]])
                    })
                    .collect())
            }),
        );
        Held {
            url: fake.url,
            state,
        }
    }

    pub fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Takes in every message the folder of a receipt lists, and says so in the receipt.
    pub fn prove(&self, folder: &mut Folder, messages: &[FakeMsg]) {
        let mut st = self.state();
        for (uid, _) in &folder.messages {
            let Some(m) = messages.iter().find(|m| m.uid == *uid) else {
                continue;
            };
            let id = format!("{}-{uid}", folder.name.replace(' ', "-"));
            st.emails.push((id.clone(), m.raw.clone()));
            let copy = Arrived {
                account: "person".into(),
                blob: id,
                sha256: hex(&Sha256::digest(&m.raw)),
            };
            folder.arrived.insert(*uid, copy);
        }
    }
}
