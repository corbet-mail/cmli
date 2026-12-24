// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! `source.facts_from`: what the first import knew about a message. Once mail lies in one folder of an account,
//! its old labels are gone; the inventory of the import still holds them. A message of the account is matched
//! there by the digest of its content, or, where that inventory has no digest, by Message-ID, size and date.
//! A match gives the message its old labels, `sent` and conversation. When more than one old message fits,
//! none is used.

use crate::error::{Error, Result};
use crate::inventory::Store;
use crate::jmap::Client;
use rusqlite::params;
use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Matched {
    pub matched: u64,
    pub unmatched: u64,
    pub ambiguous: u64,
}

struct Old {
    sent: bool,
    thread: Option<String>,
    labels: Vec<String>,
}

/// Message-ID, size and date.
type Triple = (String, i64, i64);

#[derive(Default)]
struct Index {
    all: Vec<Old>,
    by_digest: HashMap<String, Vec<usize>>,
    /// Only the old messages without a digest.
    by_triple: HashMap<Triple, Vec<usize>>,
}

fn sql(e: rusqlite::Error) -> Error {
    Error::Io(format!("the inventory: {e}"))
}

fn index(path: &Path) -> Result<Index> {
    let store = Store::open_existing(path)?;
    let db = store.db();
    let mut labels: HashMap<i64, Vec<String>> = HashMap::new();
    let mut st = db
        .prepare("SELECT message, label FROM labels ORDER BY message, label")
        .map_err(sql)?;
    for row in st
        .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
        .map_err(sql)?
    {
        let (id, label) = row.map_err(sql)?;
        labels.entry(id).or_default().push(label);
    }
    let mut index = Index::default();
    let mut st = db
        .prepare(
            "SELECT m.id, m.message_id, m.size, m.received, m.sent, m.thread, f.sha256
             FROM messages m LEFT JOIN fetched f ON f.message = m.id ORDER BY m.id",
        )
        .map_err(sql)?;
    let mut rows = st.query([]).map_err(sql)?;
    while let Some(r) = rows.next().map_err(sql)? {
        let id: i64 = r.get(0).map_err(sql)?;
        let message_id: Option<String> = r.get(1).map_err(sql)?;
        let size: i64 = r.get(2).map_err(sql)?;
        let received: Option<i64> = r.get(3).map_err(sql)?;
        let at = index.all.len();
        match r.get::<_, Option<String>>(6).map_err(sql)? {
            Some(digest) => index
                .by_digest
                .entry(digest.to_ascii_lowercase())
                .or_default()
                .push(at),
            None => {
                if let (Some(m), Some(d)) = (message_id, received) {
                    index.by_triple.entry((m, size, d)).or_default().push(at);
                }
            }
        }
        index.all.push(Old {
            sent: r.get(4).map_err(sql)?,
            thread: r.get(5).map_err(sql)?,
            labels: labels.remove(&id).unwrap_or_default(),
        });
    }
    Ok(index)
}

/// The digests of the account's messages, read from the server for those not seen before.
fn digests(client: &Client, store: &mut Store) -> Result<()> {
    let missing: Vec<(String, i64)> = {
        let mut st = store
            .db()
            .prepare(
                "SELECT id, message FROM jmap WHERE message NOT IN (SELECT message FROM jmap_digest)",
            )
            .map_err(sql)?;
        let rows = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(sql)?;
        rows.collect::<std::result::Result<_, _>>().map_err(sql)?
    };
    for chunk in missing.chunks(client.batch()) {
        let ids: Vec<String> = chunk.iter().map(|c| c.0.clone()).collect();
        let (_, list) = client.emails_by_id(&ids, &["id", "blobId"])?;
        let blobs: HashMap<&str, &str> = list
            .iter()
            .filter_map(|e| Some((e["id"].as_str()?, e["blobId"].as_str()?)))
            .collect();
        let found = client.digests(&blobs.values().map(|b| (*b).to_owned()).collect::<Vec<_>>())?;
        let tx = store.db_mut().transaction().map_err(sql)?;
        for (id, message) in chunk {
            let Some(digest) = blobs.get(id.as_str()).and_then(|b| found.get(*b)) else {
                continue;
            };
            let digest: String = digest.iter().map(|b| format!("{b:02x}")).collect();
            tx.execute(
                "INSERT OR REPLACE INTO jmap_digest(message, sha256) VALUES(?1, ?2)",
                params![message, digest],
            )
            .map_err(sql)?;
        }
        tx.commit().map_err(sql)?;
    }
    Ok(())
}

/// Matches every message of the account against the first import's inventory and writes what it knew.
pub fn apply(path: &Path, client: &Client, store: &mut Store) -> Result<Matched> {
    let index = index(path)?;
    if !index.by_digest.is_empty() {
        digests(client, store)?;
    }
    overlay(&index, store)
}

fn overlay(index: &Index, store: &mut Store) -> Result<Matched> {
    let now: Vec<(i64, Option<Triple>, Option<String>)> = {
        let mut st = store
            .db()
            .prepare(
                "SELECT m.id, m.message_id, m.size, m.received, d.sha256
                 FROM messages m JOIN jmap j ON j.message = m.id LEFT JOIN jmap_digest d ON d.message = m.id
                 ORDER BY m.id",
            )
            .map_err(sql)?;
        let rows = st
            .query_map([], |r| {
                let message_id: Option<String> = r.get(1)?;
                let size: i64 = r.get(2)?;
                let received: Option<i64> = r.get(3)?;
                Ok((
                    r.get(0)?,
                    message_id.zip(received).map(|(m, d)| (m, size, d)),
                    r.get(4)?,
                ))
            })
            .map_err(sql)?;
        rows.collect::<std::result::Result<_, _>>().map_err(sql)?
    };
    let mut same: HashMap<&Triple, u32> = HashMap::new();
    for triple in now.iter().filter_map(|n| n.1.as_ref()) {
        *same.entry(triple).or_default() += 1;
    }
    let mut counts = Matched::default();
    let tx = store.db_mut().transaction().map_err(sql)?;
    tx.execute("DELETE FROM old_facts", []).map_err(sql)?;
    {
        let mut facts = tx
            .prepare("INSERT INTO old_facts(message, labels) VALUES(?1, ?2)")
            .map_err(sql)?;
        let mut message = tx
            .prepare("UPDATE messages SET sent = ?2, thread = COALESCE(?3, thread) WHERE id = ?1")
            .map_err(sql)?;
        for (id, triple, digest) in &now {
            let by_digest = digest.as_ref().and_then(|d| index.by_digest.get(d));
            let (fits, twins) = match by_digest {
                // equal content is the same message however many copies the account holds
                Some(fits) => (fits.as_slice(), false),
                None => match triple {
                    Some(t) => (
                        index.by_triple.get(t).map_or(&[][..], Vec::as_slice),
                        same[t] > 1,
                    ),
                    None => (&[][..], false),
                },
            };
            match fits {
                [] => counts.unmatched += 1,
                [one] if !twins => {
                    counts.matched += 1;
                    let old = &index.all[*one];
                    facts
                        .execute(params![id, old.labels.join("\n")])
                        .map_err(sql)?;
                    // the old conversation ids are kept apart from the account's own
                    let thread = old.thread.as_ref().map(|t| format!("old:{t}"));
                    message
                        .execute(params![id, old.sent, thread])
                        .map_err(sql)?;
                }
                _ => counts.ambiguous += 1,
            }
        }
    }
    tx.commit().map_err(sql)?;
    Ok(counts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::{FolderInfo, Rec};

    /// An inventory of messages `(Message-ID, size, label)`, all of the same date.
    fn inventory(path: Option<&Path>, messages: &[(&str, u64, &str)], jmap: bool) -> Store {
        let mut store = Store::open(path, "test").unwrap();
        let info = FolderInfo {
            name: "f".into(),
            read: true,
            ..FolderInfo::default()
        };
        let folder = store.begin_folder(&info, 0, 0, true).unwrap().id;
        let recs: Vec<Rec> = messages
            .iter()
            .enumerate()
            .map(|(i, (id, size, label))| Rec {
                uid: i as u64 + 1,
                size: *size,
                received: Some(1_600_000_000),
                labels: vec![(*label).to_owned()],
                header: format!("Message-ID: <{id}@example.org>\r\n").into_bytes(),
                jmap: jmap.then(|| (format!("e{i}"), "m".to_owned())),
                ..Rec::default()
            })
            .collect();
        store.add_chunk(folder, &recs).unwrap();
        store
    }

    #[test]
    fn digest_first_else_id_size_and_date_and_doubt_is_not_used() {
        let dir = std::env::temp_dir().join(format!("cmli-old-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("first.sqlite");
        let old = inventory(
            Some(&path),
            &[
                ("one", 10, "plain"),
                ("two", 10, "first"),
                ("two", 10, "second"),
                ("changed", 99, "by digest"),
                ("three", 10, "wrong size"),
                ("four", 10, "twins"),
            ],
            false,
        );
        old.db()
            .execute(
                "INSERT INTO fetched(message, state, sha256) SELECT id, 'kept', 'AB' FROM messages WHERE size = 99",
                [],
            )
            .unwrap();
        drop(old);
        let mut now = inventory(
            None,
            &[
                ("one", 10, "Import"),
                ("two", 10, "Import"),
                ("other", 10, "Import"),
                ("three", 11, "Import"),
                ("four", 10, "Import"),
                ("four", 10, "Import"),
            ],
            true,
        );
        now.db()
            .execute(
                "INSERT INTO jmap_digest(message, sha256) SELECT message, 'ab' FROM jmap WHERE id = 'e2'",
                [],
            )
            .unwrap();
        let counts = overlay(&index(&path).unwrap(), &mut now).unwrap();
        assert_eq!(
            counts,
            Matched {
                matched: 2,
                unmatched: 1,
                ambiguous: 3
            }
        );
        let labels: Vec<String> = now
            .db()
            .prepare("SELECT labels FROM old_facts ORDER BY message")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap();
        assert_eq!(labels, ["plain", "by digest"]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
