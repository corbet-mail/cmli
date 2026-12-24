// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! The survey of a JMAP account, for mail that is at the target already. It asks for ids, folders, keywords,
//! sizes, dates and a fixed set of header lines: never a body, and it changes nothing.
//!
//! The inventory mirrors the account. A message is one row, however many folders it is in; its folders are its
//! labels, and the `jmap` table keeps its JMAP id and the ids of those folders, which `place` works from. A
//! later survey reads the headers of new messages only, brings the folders of the known ones up to date and
//! drops what the account no longer holds. A survey that is interrupted goes on the same way.

use crate::dates;
use crate::error::{Error, Result};
use crate::inventory::{self, FolderInfo, Rec, Store};
use crate::jmap::{Client, TargetMailbox};
use crate::job::Source;
use crate::utf7;
use rusqlite::params;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};

/// The keywords that are IMAP system flags, in the words the inventory uses.
const FLAGS: &[(&str, &str)] = &[
    ("$seen", "\\Seen"),
    ("$flagged", "\\Flagged"),
    ("$answered", "\\Answered"),
    ("$draft", "\\Draft"),
    ("$forwarded", "$Forwarded"),
];

fn sql(e: rusqlite::Error) -> Error {
    Error::Io(format!("the inventory: {e}"))
}

/// Opens the account a job's `jmap` source names.
pub fn connect(source: &Source) -> Result<Client> {
    let password = source
        .password
        .as_ref()
        .ok_or_else(|| Error::Config("source.password is required".into()))?
        .resolve()?;
    Client::connect(
        source.url.as_deref().unwrap_or_default(),
        source.user.as_deref().unwrap_or_default(),
        &password,
        source.account.as_deref().unwrap_or_default(),
    )
}

/// The folders of an account by id: each as the list of its names from the top.
pub fn paths(mailboxes: &[TargetMailbox]) -> HashMap<String, Vec<String>> {
    let by_id: HashMap<&str, &TargetMailbox> =
        mailboxes.iter().map(|m| (m.id.as_str(), m)).collect();
    mailboxes
        .iter()
        .map(|m| {
            let mut parts = vec![m.name.clone()];
            let mut at = m.parent.as_deref();
            while let Some(parent) = at.and_then(|id| by_id.get(id)) {
                if parts.len() > 64 {
                    break;
                }
                parts.push(parent.name.clone());
                at = parent.parent.as_deref();
            }
            parts.reverse();
            (m.id.clone(), parts)
        })
        .collect()
}

/// One folder of the account as the survey writes it into the inventory.
struct Folder {
    row: i64,
    path: String,
    sent: bool,
    drafts: bool,
}

/// What a message's folders and keywords say.
struct Place {
    folder: i64,
    labels: Vec<String>,
    mailboxes: String,
    flags: String,
    seen: bool,
    sent: bool,
}

fn place(email: &Value, folders: &BTreeMap<String, Folder>) -> Result<Place> {
    let mut within: Vec<(&String, &Folder)> = email["mailboxIds"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, v)| v.as_bool() == Some(true))
        .filter_map(|(id, _)| folders.get_key_value(id))
        .collect();
    within.sort_by(|a, b| a.1.path.cmp(&b.1.path));
    let Some((_, first)) = within.first() else {
        return Err(Error::Source(
            "a message is in a folder that did not exist when the folders were listed: survey again".into(),
        ));
    };
    let keyword = |name: &str| email["keywords"][name].as_bool() == Some(true);
    let flags: Vec<&str> = FLAGS
        .iter()
        .filter(|(k, _)| keyword(k))
        .map(|(_, f)| *f)
        .collect();
    let mut ids: Vec<&str> = within.iter().map(|(id, _)| id.as_str()).collect();
    ids.sort_unstable();
    Ok(Place {
        folder: first.row,
        labels: within.iter().map(|(_, f)| f.path.clone()).collect(),
        mailboxes: ids.join(","),
        flags: flags.join(" "),
        seen: keyword("$seen"),
        sent: within.iter().any(|(_, f)| f.sent)
            && !keyword("$draft")
            && !within.iter().any(|(_, f)| f.drafts),
    })
}

fn record(email: &Value, place: Place, uid: u64) -> Rec {
    let mut header = Vec::new();
    for name in inventory::FIELDS {
        for value in email[property(name).as_str()]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            header.extend_from_slice(name.as_bytes());
            header.push(b':');
            header.extend_from_slice(value.as_bytes());
            header.extend_from_slice(b"\r\n");
        }
    }
    Rec {
        uid,
        size: email["size"].as_u64().unwrap_or(0),
        received: email["receivedAt"].as_str().and_then(dates::parse_utc),
        seen: place.seen,
        flags: place.flags,
        thread: email["threadId"].as_str().map(str::to_owned),
        labels: place.labels,
        sent: place.sent,
        header,
        jmap: Some((
            email["id"].as_str().unwrap_or_default().to_owned(),
            place.mailboxes,
        )),
        ..Rec::default()
    }
}

fn property(header: &str) -> String {
    format!("header:{header}:asRaw:all")
}

/// Reads the account into the inventory. Returns the folder rows of this pass.
pub fn survey(source: &Source, store: &mut Store) -> Result<Vec<i64>> {
    let client = connect(source)?;
    let mailboxes = client.mailboxes()?;
    let mut folders = BTreeMap::new();
    let names = paths(&mailboxes);
    for m in &mailboxes {
        let parts = &names[&m.id];
        let path = parts.join("/");
        // the inventory reads folder names as IMAP writes them
        let written: Vec<String> = parts.iter().map(|p| utf7::encode_level(p)).collect();
        let info = FolderInfo {
            name: written.join("/"),
            role: m.role.clone(),
            read: true,
            sent: m.role.as_deref() == Some("sent"),
            ..FolderInfo::default()
        };
        let state = store.begin_folder(&info, 0, 0, true)?;
        folders.insert(
            m.id.clone(),
            Folder {
                row: state.id,
                path,
                sent: info.sent,
                drafts: m.role.as_deref() == Some("drafts"),
            },
        );
    }

    let ids = client.email_ids()?;
    let known: HashMap<String, i64> = {
        let mut st = store
            .db()
            .prepare("SELECT id, message FROM jmap")
            .map_err(sql)?;
        let rows = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(sql)?;
        rows.collect::<std::result::Result<_, _>>().map_err(sql)?
    };

    // known messages: folders and keywords as they are now
    let old: Vec<String> = ids
        .iter()
        .filter(|i| known.contains_key(*i))
        .cloned()
        .collect();
    for chunk in old.chunks(client.batch()) {
        let (_, list) = client.emails_by_id(chunk, &["id", "mailboxIds", "keywords"])?;
        let tx = store.db_mut().transaction().map_err(sql)?;
        for email in &list {
            let Some(row) = email["id"].as_str().and_then(|i| known.get(i)) else {
                continue;
            };
            let p = place(email, &folders)?;
            // what was decided about a message that has changed since no longer counts
            tx.execute(
                "DELETE FROM outcomes WHERE message = ?1 AND EXISTS (SELECT 1 FROM messages m JOIN jmap j ON j.message = m.id
                 WHERE m.id = ?1 AND (m.folder IS NOT ?2 OR m.seen IS NOT ?3 OR m.flags IS NOT ?4 OR m.sent IS NOT ?5 OR j.mailboxes IS NOT ?6))",
                params![row, p.folder, p.seen, p.flags, p.sent, p.mailboxes],
            )
            .map_err(sql)?;
            tx.execute(
                "UPDATE messages SET folder = ?2, seen = ?3, flags = ?4, sent = ?5 WHERE id = ?1",
                params![row, p.folder, p.seen, p.flags, p.sent],
            )
            .map_err(sql)?;
            tx.execute("DELETE FROM labels WHERE message = ?1", [row])
                .map_err(sql)?;
            for label in &p.labels {
                tx.execute(
                    "INSERT OR IGNORE INTO labels(message, label) VALUES(?1, ?2)",
                    params![row, label],
                )
                .map_err(sql)?;
            }
            tx.execute(
                "UPDATE jmap SET mailboxes = ?2 WHERE message = ?1",
                params![row, p.mailboxes],
            )
            .map_err(sql)?;
        }
        tx.commit().map_err(sql)?;
    }

    // new messages: their header lines
    let mut properties: Vec<String> = [
        "id",
        "mailboxIds",
        "keywords",
        "size",
        "receivedAt",
        "threadId",
    ]
    .map(String::from)
    .to_vec();
    properties.extend(inventory::FIELDS.iter().map(|f| property(f)));
    let properties: Vec<&str> = properties.iter().map(String::as_str).collect();
    // the position is only a number that is never used twice
    let mut uid: u64 = store
        .meta("jmap_next_uid")?
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    let new: Vec<String> = ids
        .iter()
        .filter(|i| !known.contains_key(*i))
        .cloned()
        .collect();
    for chunk in new.chunks(client.batch()) {
        let (_, list) = client.emails_by_id(chunk, &properties)?;
        let mut by_folder: BTreeMap<i64, Vec<Rec>> = BTreeMap::new();
        for email in &list {
            let p = place(email, &folders)?;
            by_folder
                .entry(p.folder)
                .or_default()
                .push(record(email, p, uid));
            uid += 1;
        }
        store.set_meta("jmap_next_uid", &uid.to_string())?;
        for (folder, recs) in by_folder {
            store.add_chunk(folder, &recs)?;
        }
    }

    // what the account no longer holds
    let present: HashSet<&String> = ids.iter().collect();
    for (id, row) in &known {
        if !present.contains(id) {
            store.forget(*row)?;
        }
    }
    let rows: Vec<i64> = folders.values().map(|f| f.row).collect();
    for row in &rows {
        store.finish_folder(*row)?;
    }
    store.drop_folders_except(&rows)?;
    Ok(rows)
}
