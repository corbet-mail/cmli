// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! The report: what an inventory says about an old mailbox, as tables a person can read before deciding
//! where mail goes: who writes, to which of our addresses, how much of it is a list or a machine, and whom
//! the owner ever wrote back to. It reads the local inventory only and never touches the network.

use crate::dates;
use crate::error::{Error, Result};
use crate::inventory::Store;
use crate::survey::{human, table};
use crate::utf7;
use rusqlite::{Connection, params};
use serde::Serialize;

/// How many rows each top table holds unless the caller asks otherwise.
pub const DEFAULT_TOP: usize = 200;

#[derive(Debug, Serialize, Default, Clone, PartialEq, Eq)]
pub struct Totals {
    pub messages: u64,
    pub bytes: u64,
    /// Mail that came in: everything the owner did not write.
    pub received: u64,
    /// Mail the owner wrote.
    pub sent: u64,
    pub first: Option<String>,
    pub last: Option<String>,
    pub with_list_id: u64,
    pub with_unsubscribe: u64,
    pub bulk: u64,
    pub automatic: u64,
    /// Received from an address the owner wrote to at least once.
    pub from_correspondents: u64,
    /// Received in a conversation the owner took part in.
    pub in_his_conversations: u64,
    pub without_sender: u64,
    pub senders: u64,
    pub sender_domains: u64,
    pub folders: u64,
    /// Folders whose reading did not finish (a later run continues them).
    pub folders_unfinished: u64,
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub struct FolderRow {
    pub name: String,
    pub role: Option<String>,
    pub read: bool,
    pub left_out_because: Option<String>,
    pub finished: bool,
    pub messages: u64,
    pub bytes: u64,
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub struct LabelRow {
    pub label: String,
    pub messages: u64,
    pub bytes: u64,
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub struct YearRow {
    pub year: Option<i64>,
    pub messages: u64,
    pub bytes: u64,
    pub sent: u64,
    pub with_unsubscribe: u64,
    pub bulk: u64,
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub struct OwnRow {
    pub address: String,
    pub messages: u64,
    pub first: Option<String>,
    pub last: Option<String>,
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub struct RecipientRow {
    pub address: String,
    pub base: String,
    pub tag: Option<String>,
    pub messages: u64,
    /// The header fields the address was seen in (`to`, `cc`, `delivered-to` ...).
    pub fields: String,
    pub first: Option<String>,
    pub last: Option<String>,
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub struct SenderRow {
    /// A sender address, or for a domain row the registrable domain.
    pub name: String,
    /// Domain rows only: how many different addresses wrote.
    pub addresses: Option<u64>,
    pub messages: u64,
    pub bytes: u64,
    pub first: Option<String>,
    pub last: Option<String>,
    pub with_list_id: u64,
    pub with_unsubscribe: u64,
    pub bulk: u64,
    pub automatic: u64,
    /// The owner wrote to this address (or, for a domain, to some address at it).
    pub he_wrote: bool,
    /// An address of the owner's own.
    pub own: bool,
    /// Messages of this sender in a conversation the owner took part in.
    pub in_his_conversations: u64,
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub struct Report {
    /// How many rows each top table holds at most.
    pub top: usize,
    pub updated: Option<String>,
    pub totals: Totals,
    pub folders: Vec<FolderRow>,
    pub labels: Vec<LabelRow>,
    pub years: Vec<YearRow>,
    /// The addresses the owner sent from, which are the owner's own.
    pub own_addresses: Vec<OwnRow>,
    /// Addresses the mail was sent to, as the headers name them, plus part included.
    pub recipients: Vec<RecipientRow>,
    /// The same, only addresses with a plus part.
    pub plus_addresses: Vec<RecipientRow>,
    pub senders: Vec<SenderRow>,
    pub senders_by_bytes: Vec<SenderRow>,
    pub sender_domains: Vec<SenderRow>,
}

fn sql(e: rusqlite::Error) -> Error {
    Error::Io(format!("the inventory: {e}"))
}

fn count(db: &Connection, query: &str) -> Result<u64> {
    db.query_row(query, [], |r| r.get::<_, i64>(0))
        .map(|n| n as u64)
        .map_err(sql)
}

fn date(epoch: Option<i64>) -> Option<String> {
    epoch.map(dates::day)
}

const HIS: &str = "(m.thread IN (SELECT thread FROM his_threads) OR m.in_reply_to IN (SELECT message_id FROM his_message_ids))";

pub fn build(store: &Store, top: usize) -> Result<Report> {
    let db = store.db();
    let limit = top.max(1) as i64;
    let mut totals = Totals {
        messages: count(db, "SELECT COUNT(*) FROM messages")?,
        bytes: count(db, "SELECT COALESCE(SUM(size), 0) FROM messages")?,
        received: count(db, "SELECT COUNT(*) FROM messages WHERE sent = 0")?,
        sent: count(db, "SELECT COUNT(*) FROM messages WHERE sent = 1")?,
        with_list_id: count(
            db,
            "SELECT COUNT(*) FROM messages WHERE sent = 0 AND list_id IS NOT NULL",
        )?,
        with_unsubscribe: count(
            db,
            "SELECT COUNT(*) FROM messages WHERE sent = 0 AND list_unsub = 1",
        )?,
        bulk: count(
            db,
            "SELECT COUNT(*) FROM messages WHERE sent = 0 AND bulk = 1",
        )?,
        automatic: count(
            db,
            "SELECT COUNT(*) FROM messages WHERE sent = 0 AND auto = 1",
        )?,
        from_correspondents: count(
            db,
            "SELECT COUNT(*) FROM messages WHERE sent = 0 AND from_addr IN (SELECT address FROM written_to)",
        )?,
        in_his_conversations: count(
            db,
            &format!("SELECT COUNT(*) FROM messages m WHERE m.sent = 0 AND {HIS}"),
        )?,
        without_sender: count(
            db,
            "SELECT COUNT(*) FROM messages WHERE sent = 0 AND from_addr IS NULL",
        )?,
        senders: count(
            db,
            "SELECT COUNT(DISTINCT from_addr) FROM messages WHERE sent = 0",
        )?,
        sender_domains: count(
            db,
            "SELECT COUNT(DISTINCT from_group) FROM messages WHERE sent = 0",
        )?,
        folders: count(db, "SELECT COUNT(*) FROM folders")?,
        folders_unfinished: count(db, "SELECT COUNT(*) FROM folders WHERE done = 0")?,
        ..Totals::default()
    };
    let (first, last): (Option<i64>, Option<i64>) = db
        .query_row(
            "SELECT MIN(received), MAX(received) FROM messages",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(sql)?;
    totals.first = date(first);
    totals.last = date(last);
    let updated = store
        .meta("updated")?
        .and_then(|v| v.parse::<i64>().ok())
        .map(dates::day);

    let folders = db
        .prepare(
            "SELECT f.name, f.role, f.read, f.left_out, f.done, COUNT(m.id), COALESCE(SUM(m.size), 0)
             FROM folders f LEFT JOIN messages m ON m.folder = f.id GROUP BY f.id ORDER BY f.id",
        )
        .map_err(sql)?
        .query_map([], |r| {
            Ok(FolderRow {
                name: utf7::decode(&r.get::<_, String>(0)?),
                role: r.get(1)?,
                read: r.get(2)?,
                left_out_because: r.get(3)?,
                finished: r.get(4)?,
                messages: r.get::<_, i64>(5)? as u64,
                bytes: r.get::<_, i64>(6)? as u64,
            })
        })
        .map_err(sql)?
        .flatten()
        .collect();

    let labels = db
        .prepare(
            "SELECT l.label, COUNT(*) AS n, COALESCE(SUM(m.size), 0) FROM labels l JOIN messages m ON m.id = l.message
             GROUP BY l.label ORDER BY n DESC, l.label LIMIT ?1",
        )
        .map_err(sql)?
        .query_map([limit], |r| {
            Ok(LabelRow {
                label: r.get(0)?,
                messages: r.get::<_, i64>(1)? as u64,
                bytes: r.get::<_, i64>(2)? as u64,
            })
        })
        .map_err(sql)?
        .flatten()
        .collect();

    let years = db
        .prepare(
            "SELECT year, COUNT(*), COALESCE(SUM(size), 0), COALESCE(SUM(sent = 1), 0),
                    COALESCE(SUM(sent = 0 AND list_unsub = 1), 0), COALESCE(SUM(sent = 0 AND bulk = 1), 0)
             FROM messages GROUP BY year ORDER BY year",
        )
        .map_err(sql)?
        .query_map([], |r| {
            Ok(YearRow {
                year: r.get(0)?,
                messages: r.get::<_, i64>(1)? as u64,
                bytes: r.get::<_, i64>(2)? as u64,
                sent: r.get::<_, i64>(3)? as u64,
                with_unsubscribe: r.get::<_, i64>(4)? as u64,
                bulk: r.get::<_, i64>(5)? as u64,
            })
        })
        .map_err(sql)?
        .flatten()
        .collect();

    let own_addresses = db
        .prepare(
            "SELECT from_addr, COUNT(*) AS n, MIN(received), MAX(received) FROM messages
             WHERE sent = 1 AND from_addr IS NOT NULL GROUP BY from_addr ORDER BY n DESC, from_addr LIMIT ?1",
        )
        .map_err(sql)?
        .query_map([limit], |r| {
            Ok(OwnRow {
                address: r.get(0)?,
                messages: r.get::<_, i64>(1)? as u64,
                first: date(r.get(2)?),
                last: date(r.get(3)?),
            })
        })
        .map_err(sql)?
        .flatten()
        .collect();

    let recipient_rows = |only_plus: bool| -> Result<Vec<RecipientRow>> {
        let filter = if only_plus {
            "AND r.tag IS NOT NULL"
        } else {
            ""
        };
        let rows = db
            .prepare(&format!(
                "SELECT r.address, r.base, r.tag, COUNT(DISTINCT r.message) AS n, group_concat(DISTINCT r.field),
                        MIN(m.received), MAX(m.received)
                 FROM recipients r JOIN messages m ON m.id = r.message
                 WHERE m.sent = 0 {filter} GROUP BY r.address ORDER BY n DESC, r.address LIMIT ?1"
            ))
            .map_err(sql)?
            .query_map([limit], |r| {
                Ok(RecipientRow {
                    address: r.get(0)?,
                    base: r.get(1)?,
                    tag: r.get(2)?,
                    messages: r.get::<_, i64>(3)? as u64,
                    fields: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                    first: date(r.get(5)?),
                    last: date(r.get(6)?),
                })
            })
            .map_err(sql)?
            .flatten()
            .collect();
        Ok(rows)
    };

    let sender_rows = |by_domain: bool, order: &str| -> Result<Vec<SenderRow>> {
        let (key, wrote, own, addresses) = if by_domain {
            (
                "m.from_group",
                "m.from_group IN (SELECT grp FROM written_groups)",
                "0",
                "COUNT(DISTINCT m.from_addr)",
            )
        } else {
            (
                "m.from_addr",
                "m.from_addr IN (SELECT address FROM written_to)",
                "m.from_addr IN (SELECT address FROM own_addresses)",
                "0",
            )
        };
        let rows = db
            .prepare(&format!(
                "SELECT {key}, {addresses}, COUNT(*) AS n, COALESCE(SUM(m.size), 0) AS b, MIN(m.received), MAX(m.received),
                        COALESCE(SUM(m.list_id IS NOT NULL), 0), COALESCE(SUM(m.list_unsub), 0),
                        COALESCE(SUM(m.bulk), 0), COALESCE(SUM(m.auto), 0),
                        {wrote}, {own}, COALESCE(SUM({HIS}), 0)
                 FROM messages m WHERE m.sent = 0 AND {key} IS NOT NULL
                 GROUP BY {key} ORDER BY {order} LIMIT ?1"
            ))
            .map_err(sql)?
            .query_map(params![limit], |r| {
                Ok(SenderRow {
                    name: r.get(0)?,
                    addresses: by_domain.then(|| r.get::<_, i64>(1).unwrap_or(0) as u64),
                    messages: r.get::<_, i64>(2)? as u64,
                    bytes: r.get::<_, i64>(3)? as u64,
                    first: date(r.get(4)?),
                    last: date(r.get(5)?),
                    with_list_id: r.get::<_, i64>(6)? as u64,
                    with_unsubscribe: r.get::<_, i64>(7)? as u64,
                    bulk: r.get::<_, i64>(8)? as u64,
                    automatic: r.get::<_, i64>(9)? as u64,
                    he_wrote: r.get(10)?,
                    own: r.get(11)?,
                    in_his_conversations: r.get::<_, i64>(12)? as u64,
                })
            })
            .map_err(sql)?
            .flatten()
            .collect();
        Ok(rows)
    };

    Ok(Report {
        top: top.max(1),
        updated,
        totals,
        folders,
        labels,
        years,
        own_addresses,
        recipients: recipient_rows(false)?,
        plus_addresses: recipient_rows(true)?,
        senders: sender_rows(false, "n DESC, b DESC, m.from_addr")?,
        senders_by_bytes: sender_rows(false, "b DESC, n DESC, m.from_addr")?,
        sender_domains: sender_rows(true, "n DESC, b DESC, m.from_group")?,
    })
}

/// A share as whole percent, `-` where there is nothing to share.
fn pct(part: u64, whole: u64) -> String {
    (part * 100 + whole / 2)
        .checked_div(whole)
        .map_or("-".into(), |p| format!("{p}%"))
}

fn s(v: &Option<String>) -> String {
    v.clone().unwrap_or_default()
}

fn senders_table(title: &str, rows: &[SenderRow], domain: bool) -> String {
    let mut head: Vec<String> = vec![if domain { "domain" } else { "sender" }.into()];
    if domain {
        head.push("addresses".into());
    }
    for h in [
        "messages",
        "size",
        "first",
        "last",
        "list-id",
        "unsub",
        "bulk",
        "auto",
        "he wrote",
        "his convs",
    ] {
        head.push(h.into());
    }
    let mut out = vec![head];
    for r in rows {
        let mut row: Vec<String> = vec![if r.own {
            format!("{} (own)", r.name)
        } else {
            r.name.clone()
        }];
        if domain {
            row.push(r.addresses.unwrap_or(0).to_string());
        }
        row.extend([
            r.messages.to_string(),
            human(r.bytes),
            s(&r.first),
            s(&r.last),
            pct(r.with_list_id, r.messages),
            pct(r.with_unsubscribe, r.messages),
            pct(r.bulk, r.messages),
            pct(r.automatic, r.messages),
            if r.he_wrote { "yes" } else { "no" }.into(),
            r.in_his_conversations.to_string(),
        ]);
        out.push(row);
    }
    let right: Vec<usize> = out[0]
        .iter()
        .enumerate()
        .filter(|(_, h)| !["sender", "domain", "first", "last", "he wrote"].contains(&h.as_str()))
        .map(|(i, _)| i)
        .collect();
    format!("\n{title}\n{}", table(&out, &right))
}

fn recipients_table(title: &str, rows: &[RecipientRow]) -> String {
    let mut out = vec![
        [
            "address",
            "base",
            "plus part",
            "messages",
            "seen in",
            "first",
            "last",
        ]
        .map(String::from)
        .to_vec(),
    ];
    for r in rows {
        out.push(vec![
            r.address.clone(),
            r.base.clone(),
            s(&r.tag),
            r.messages.to_string(),
            r.fields.clone(),
            s(&r.first),
            s(&r.last),
        ]);
    }
    format!("\n{title}\n{}", table(&out, &[3]))
}

/// The report as tables for the operator.
pub fn render(r: &Report) -> String {
    let t = &r.totals;
    let mut out = String::new();
    out.push_str(&format!(
        "{} messages, {}, from {} to {}{}\n",
        t.messages,
        human(t.bytes),
        t.first.as_deref().unwrap_or("?"),
        t.last.as_deref().unwrap_or("?"),
        r.updated
            .as_ref()
            .map(|d| format!(" (inventory updated {d})"))
            .unwrap_or_default()
    ));
    if t.folders_unfinished > 0 {
        out.push_str(&format!(
            "{} of {} folders were not read to the end: run the survey again to continue them\n",
            t.folders_unfinished, t.folders
        ));
    }
    let summary = [
        ["received", &t.received.to_string(), ""],
        ["written by the owner", &t.sent.to_string(), ""],
        [
            "with a List-Id",
            &t.with_list_id.to_string(),
            &pct(t.with_list_id, t.received),
        ],
        [
            "with a List-Unsubscribe",
            &t.with_unsubscribe.to_string(),
            &pct(t.with_unsubscribe, t.received),
        ],
        [
            "Precedence bulk, list or junk",
            &t.bulk.to_string(),
            &pct(t.bulk, t.received),
        ],
        [
            "Auto-Submitted",
            &t.automatic.to_string(),
            &pct(t.automatic, t.received),
        ],
        [
            "from an address the owner wrote to",
            &t.from_correspondents.to_string(),
            &pct(t.from_correspondents, t.received),
        ],
        [
            "in a conversation the owner took part in",
            &t.in_his_conversations.to_string(),
            &pct(t.in_his_conversations, t.received),
        ],
        [
            "without a sender address",
            &t.without_sender.to_string(),
            "",
        ],
        ["different sender addresses", &t.senders.to_string(), ""],
        [
            "different sender domains",
            &t.sender_domains.to_string(),
            "",
        ],
    ];
    let mut rows = vec![vec![
        "of the received mail".to_owned(),
        "messages".into(),
        "share".into(),
    ]];
    rows.extend(summary.iter().map(|r| r.map(String::from).to_vec()));
    out.push('\n');
    out.push_str(&table(&rows, &[1, 2]));

    let mut rows = vec![
        ["folder", "role", "read", "messages", "size"]
            .map(String::from)
            .to_vec(),
    ];
    for f in &r.folders {
        let read = match (&f.left_out_because, f.read, f.finished) {
            (_, false, _) => "through All Mail",
            (_, true, false) => "unfinished",
            (Some(_), _, _) => "read, left out of the import",
            (None, _, _) => "yes",
        };
        rows.push(vec![
            f.name.clone(),
            f.role.clone().unwrap_or_default(),
            read.into(),
            f.messages.to_string(),
            human(f.bytes),
        ]);
    }
    out.push_str("\nfolders\n");
    out.push_str(&table(&rows, &[3, 4]));

    if !r.labels.is_empty() {
        let mut rows = vec![vec!["label".to_owned(), "messages".into(), "size".into()]];
        rows.extend(
            r.labels
                .iter()
                .map(|l| vec![l.label.clone(), l.messages.to_string(), human(l.bytes)]),
        );
        out.push_str(&format!(
            "\nlabels (top {}; one message can carry several)\n",
            r.top
        ));
        out.push_str(&table(&rows, &[1, 2]));
    }

    let mut rows = vec![
        ["year", "messages", "size", "written", "unsub", "bulk"]
            .map(String::from)
            .to_vec(),
    ];
    for y in &r.years {
        rows.push(vec![
            y.year.map_or("unknown".into(), |y| y.to_string()),
            y.messages.to_string(),
            human(y.bytes),
            y.sent.to_string(),
            y.with_unsubscribe.to_string(),
            y.bulk.to_string(),
        ]);
    }
    out.push_str("\nper year\n");
    out.push_str(&table(&rows, &[1, 2, 3, 4, 5]));

    if !r.own_addresses.is_empty() {
        let mut rows = vec![
            ["address the owner sent from", "messages", "first", "last"]
                .map(String::from)
                .to_vec(),
        ];
        rows.extend(r.own_addresses.iter().map(|o| {
            vec![
                o.address.clone(),
                o.messages.to_string(),
                s(&o.first),
                s(&o.last),
            ]
        }));
        out.push_str("\nthe owner's own addresses (from the sent mail)\n");
        out.push_str(&table(&rows, &[1]));
    }

    out.push_str(&recipients_table(
        &format!("addresses the received mail was sent to (top {})", r.top),
        &r.recipients,
    ));
    out.push_str(&recipients_table(
        &format!("the same, plus addresses only (top {})", r.top),
        &r.plus_addresses,
    ));
    out.push_str(&senders_table(
        &format!("sender addresses by messages (top {})", r.top),
        &r.senders,
        false,
    ));
    out.push_str(&senders_table(
        &format!("sender addresses by size (top {})", r.top),
        &r.senders_by_bytes,
        false,
    ));
    out.push_str(&senders_table(
        &format!(
            "sender domains by messages (top {}; one domain above the public suffix)",
            r.top
        ),
        &r.sender_domains,
        true,
    ));
    out
}

/// Builds the report of the inventory file at `path`.
pub fn from_file(path: &std::path::Path, top: usize) -> Result<Report> {
    build(&Store::open_existing(path)?, top)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shares_are_whole_percent_and_empty_wholes_show_a_dash() {
        assert_eq!(pct(1, 3), "33%");
        assert_eq!(pct(2, 3), "67%");
        assert_eq!(pct(0, 0), "-");
        assert_eq!(pct(5, 5), "100%");
    }
}
