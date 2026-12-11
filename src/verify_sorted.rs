// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! Verification of a sorted run. Every message of the inventory has an outcome, and this accounts for all of
//! them: the kept ones are proven at the target, in the folder the sorter chose; the ones left at the source and
//! the ones waiting in review are counted, so that nothing is dropped without a trace.
//!
//! For a kept message three things must agree: the file in the staging tree still has the digest recorded when it
//! was fetched (read from disk again here), the engine's archive holds the same content, and the target holds
//! the same content (the server computes the digest, nothing is downloaded) in the mailbox the outcome names.
//! The source is not read: what was fetched is what the digest covers, and `empty` looks at the live source itself.

use crate::archive::Archive;
use crate::error::{Error, Result};
use crate::inventory::Store;
use crate::job::Job;
use crate::stage::{self, Staging};
use crate::verify::{Report, TargetItem, mailbox_key, note, read_target};
use rusqlite::Connection;
use std::collections::{BTreeMap, HashMap, HashSet};

/// The proven messages: `(folder, uidvalidity, uid, size)`.
pub type Proven = Vec<(String, u64, u64, u64)>;

/// One kept message, with what was recorded when it was fetched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expected {
    pub folder: String,
    pub uidvalidity: u64,
    pub uid: u64,
    /// The size the source listed.
    pub listed: u64,
    pub sha256: [u8; 32],
    pub size: u64,
    /// The mailbox it must be in at the target, as a comparable key.
    pub key: String,
}

/// What the inventory says, before the target is asked.
#[derive(Debug, Default)]
pub struct Loaded {
    pub expected: Vec<Expected>,
    /// Kept messages whose file is not in the staging tree as it was fetched.
    pub not_staged: Vec<String>,
    /// Kept messages the source no longer had when they were asked for.
    pub vanished: u64,
    pub left: u64,
    pub review: u64,
    /// Messages of the inventory without an outcome.
    pub no_outcome: u64,
    /// Fetched earlier, but the table no longer keeps them.
    pub no_longer_kept: u64,
    /// Fetched into another folder than the outcome now names.
    pub moved: u64,
    /// The size at the source differs from the size fetched.
    pub size_differs: u64,
}

fn sql(e: rusqlite::Error) -> Error {
    Error::Io(format!("the inventory: {e}"))
}

fn count(db: &Connection, query: &str) -> Result<u64> {
    db.query_row(query, [], |r| r.get::<_, i64>(0))
        .map(|n| n.max(0) as u64)
        .map_err(sql)
}

/// The key a mailbox must have at the target for an outcome: its role, or the folder's name.
pub fn key_for(kind: &str, folder: &str) -> String {
    if kind == "role" {
        return mailbox_key(Some(folder), "");
    }
    if folder == "INBOX" {
        return mailbox_key(Some("inbox"), "");
    }
    mailbox_key(None, &folder.to_lowercase())
}

fn lowered(key: &str) -> String {
    match key.strip_prefix("path:") {
        Some(p) => format!("path:{}", p.to_lowercase()),
        None => key.to_owned(),
    }
}

/// Reads the outcomes and the manifest and re-hashes every staged file.
pub fn load(store: &Store, staging: &Staging) -> Result<Loaded> {
    let db = store.db();
    let mut out = Loaded {
        left: count(db, "SELECT COUNT(*) FROM outcomes WHERE kind = 'leave'")?,
        review: count(db, "SELECT COUNT(*) FROM outcomes WHERE kind = 'review'")?,
        no_outcome: count(
            db,
            "SELECT COUNT(*) FROM messages WHERE id NOT IN (SELECT message FROM outcomes)",
        )?,
        no_longer_kept: count(
            db,
            "SELECT COUNT(*) FROM fetched x JOIN outcomes o ON o.message = x.message
             WHERE x.state = 'kept' AND o.kind NOT IN ('to', 'role')",
        )?,
        ..Loaded::default()
    };
    let mut st = db
        .prepare(
            "SELECT f.name, m.uid, m.size, o.kind, o.folder, x.state, x.dir, x.file, x.size, x.sha256, x.uidvalidity
             FROM outcomes o
             JOIN messages m ON m.id = o.message
             JOIN folders f ON f.id = m.folder
             LEFT JOIN fetched x ON x.message = m.id
             WHERE o.kind IN ('to', 'role')
             ORDER BY f.id, m.uid",
        )
        .map_err(sql)?;
    let rows = st
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, Option<String>>(7)?,
                r.get::<_, Option<i64>>(8)?,
                r.get::<_, Option<String>>(9)?,
                r.get::<_, Option<i64>>(10)?,
            ))
        })
        .map_err(sql)?;
    for row in rows {
        let (folder, uid, listed, kind, target, state, dir, file, size, sha, uidvalidity) =
            row.map_err(sql)?;
        let name = format!("{} uid {uid}", crate::utf7::decode(&folder));
        let target = target.unwrap_or_else(|| "INBOX".into());
        match (state.as_deref(), dir, file, size, sha) {
            (Some("gone"), ..) => out.vanished += 1,
            (Some("kept"), Some(dir), Some(file), Some(size), Some(sha)) => {
                let wanted_dir = stage::dir_name(&kind, &target);
                if dir != wanted_dir {
                    out.moved += 1;
                    out.not_staged.push(format!(
                        "{name}: fetched into another folder than the table now names"
                    ));
                    continue;
                }
                let path = staging.path(&dir, &file);
                match std::fs::read(&path) {
                    Ok(bytes) if stage::sha256(&bytes) == sha && bytes.len() as i64 == size => {
                        let Some(sha256) = parse_digest(&sha) else {
                            out.not_staged
                                .push(format!("{name}: the recorded digest is unreadable"));
                            continue;
                        };
                        if size != listed {
                            out.size_differs += 1;
                        }
                        out.expected.push(Expected {
                            folder,
                            uidvalidity: uidvalidity.unwrap_or(0).max(0) as u64,
                            uid: uid.max(0) as u64,
                            listed: listed.max(0) as u64,
                            sha256,
                            size: size.max(0) as u64,
                            key: key_for(&kind, &target),
                        });
                    }
                    Ok(_) => out
                        .not_staged
                        .push(format!("{name}: the staged file is not what was fetched")),
                    Err(_) => out
                        .not_staged
                        .push(format!("{name}: the staged file is missing")),
                }
            }
            _ => out.not_staged.push(format!("{name}: not fetched yet")),
        }
    }
    Ok(out)
}

fn parse_digest(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 || !hex.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// The comparison: pure, so that it is tested without a server. Returns the report and the proven
/// `(folder, uidvalidity, uid, size)` list.
pub fn compare(loaded: &Loaded, archive: &Archive, target: &[TargetItem]) -> (Report, Proven) {
    let mut report = Report {
        source: "imap, sorted".into(),
        expected: (loaded.expected.len() + loaded.not_staged.len()) as u64,
        archive_emails: archive.emails.len() as u64,
        target_emails: target.len() as u64,
        not_staged: loaded.not_staged.len() as u64,
        vanished: loaded.vanished,
        left: loaded.left,
        review: loaded.review,
        no_longer_kept: loaded.no_longer_kept,
        size_differs: loaded.size_differs,
        ..Report::default()
    };
    for n in &loaded.not_staged {
        note(&mut report, n.clone());
    }
    if loaded.no_outcome > 0 {
        note(
            &mut report,
            format!(
                "{} messages of the inventory have no outcome: run `cmli sort`",
                loaded.no_outcome
            ),
        );
    }

    let mut in_archive: HashMap<[u8; 32], usize> = HashMap::new();
    for e in archive.emails.values() {
        *in_archive.entry(e.sha256).or_default() += 1;
    }
    let mut at_target: HashMap<[u8; 32], Vec<&TargetItem>> = HashMap::new();
    for t in target {
        at_target.entry(t.sha256).or_default().push(t);
    }
    let refused: HashSet<[u8; 32]> = archive
        .refused
        .iter()
        .filter_map(|r| archive.emails.get(&r.local_id).map(|e| e.sha256))
        .collect();

    // the same content may be wanted several times, in the same folder or in different ones
    let mut by_content: BTreeMap<[u8; 32], Vec<&Expected>> = BTreeMap::new();
    for e in &loaded.expected {
        by_content.entry(e.sha256).or_default().push(e);
    }
    let mut proven = Vec::new();
    for (sha, wanted) in by_content {
        let archived = in_archive.get(&sha).copied().unwrap_or(0);
        let items = at_target.get(&sha).map(Vec::as_slice).unwrap_or_default();
        // hand out the target's copies one by one: a copy serves one message, in a mailbox it is in
        let mut used = vec![false; items.len()];
        let mut unmatched: Vec<(&Expected, String)> = Vec::new();
        for (n, e) in wanted.iter().enumerate() {
            let label = format!("{} uid {}", crate::utf7::decode(&e.folder), e.uid);
            if archived <= n {
                report.not_in_archive += 1;
                note(&mut report, format!("{label}: not in the archive"));
                continue;
            }
            let fits = items
                .iter()
                .enumerate()
                .position(|(i, t)| !used[i] && t.mailboxes.iter().any(|k| lowered(k) == e.key));
            match fits {
                Some(i) => {
                    used[i] = true;
                    report.verified += 1;
                    proven.push((e.folder.clone(), e.uidvalidity, e.uid, e.listed));
                }
                None => unmatched.push((e, label)),
            }
        }
        // what is left over: a copy that is somewhere else than the outcome says, or no copy at all
        let mut spare = used.iter().filter(|u| !**u).count();
        for (_, label) in unmatched {
            if spare > 0 {
                spare -= 1;
                report.misplaced += 1;
                note(
                    &mut report,
                    format!("{label}: at the target, but not in the folder the table names"),
                );
            } else if refused.contains(&sha) {
                report.refused_by_target += 1;
                note(&mut report, format!("{label}: the target refused it"));
            } else {
                report.not_at_target += 1;
                note(&mut report, format!("{label}: not at the target"));
            }
        }
    }
    (report, proven)
}

/// Verifies a sorted job against its inventory, the staging tree, the archive and the target.
pub fn run(job: &Job) -> Result<(Report, Proven)> {
    let store = Store::open_existing(job.inventory_path()?)?;
    let staging = Staging::at(&job.staging()?);
    let loaded = load(&store, &staging)?;
    let archive = Archive::open(&job.archive()?.path)?;
    let target = read_target(job, &archive)?;
    Ok(compare(&loaded, &archive, &target))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::{Email, Refused};
    use std::collections::BTreeSet;

    fn sha(b: u8) -> [u8; 32] {
        [b; 32]
    }

    fn expected(uid: u64, content: u8, key: &str) -> Expected {
        Expected {
            folder: "INBOX".into(),
            uidvalidity: 1,
            uid,
            listed: 10,
            sha256: sha(content),
            size: 10,
            key: key.into(),
        }
    }

    fn loaded(expected: Vec<Expected>) -> Loaded {
        Loaded {
            expected,
            ..Loaded::default()
        }
    }

    fn archive(contents: &[u8]) -> Archive {
        let mut a = Archive::default();
        for (i, c) in contents.iter().enumerate() {
            a.emails.insert(
                i as i64 + 1,
                Email {
                    size: 10,
                    sha256: sha(*c),
                    message_id: None,
                    mailboxes: vec![],
                },
            );
        }
        a
    }

    fn item(content: u8, keys: &[&str]) -> TargetItem {
        TargetItem {
            sha256: sha(content),
            mailboxes: keys
                .iter()
                .map(|k| (*k).to_owned())
                .collect::<BTreeSet<_>>(),
        }
    }

    #[test]
    fn a_message_is_proven_when_the_target_holds_it_in_the_folder_the_outcome_names() {
        let l = loaded(vec![
            expected(1, 1, "role:inbox"),
            expected(2, 2, "path:shop"),
            expected(3, 3, "role:sent"),
        ]);
        let t = vec![
            item(1, &["role:inbox"]),
            item(2, &["path:Shop"]), // names are compared without regard to case
            item(3, &["role:sent"]),
        ];
        let (r, proven) = compare(&l, &archive(&[1, 2, 3]), &t);
        assert_eq!((r.expected, r.verified), (3, 3), "{:?}", r.problems);
        assert!(r.ok());
        assert_eq!(proven.len(), 3);
        assert_eq!(proven[0], ("INBOX".into(), 1, 1, 10));
    }

    #[test]
    fn content_in_the_wrong_folder_content_missing_and_content_refused_are_told_apart() {
        let l = loaded(vec![
            expected(1, 1, "path:shop"),
            expected(2, 2, "path:shop"),
            expected(3, 3, "path:shop"),
            expected(4, 4, "path:shop"),
        ]);
        let mut a = archive(&[1, 2, 3]); // content 4 is not in the archive
        a.refused.push(Refused {
            local_id: 3,
            reason: "too large".into(),
        });
        let t = vec![item(1, &["role:inbox"]), item(2, &["path:shop"])];
        let (r, proven) = compare(&l, &a, &t);
        assert_eq!(r.verified, 1);
        assert_eq!(r.misplaced, 1, "1 is at the target, in the inbox");
        assert_eq!(r.refused_by_target, 1);
        assert_eq!(r.not_in_archive, 1);
        assert!(!r.ok());
        assert_eq!(proven.len(), 1);
        assert!(
            r.problems
                .iter()
                .any(|p| p.contains("not in the folder the table names"))
        );
    }

    #[test]
    fn identical_messages_need_as_many_copies_as_there_are_wanted() {
        let l = loaded(vec![
            expected(1, 5, "path:shop"),
            expected(2, 5, "path:shop"),
            expected(3, 5, "role:inbox"),
        ]);
        let two = vec![item(5, &["path:shop"]), item(5, &["role:inbox"])];
        let (r, _) = compare(&l, &archive(&[5, 5, 5]), &two);
        assert_eq!((r.verified, r.not_at_target), (2, 1), "{:?}", r.problems);
        let three = vec![
            item(5, &["path:shop"]),
            item(5, &["path:shop"]),
            item(5, &["role:inbox"]),
        ];
        let (r, _) = compare(&l, &archive(&[5, 5, 5]), &three);
        assert!(r.ok(), "{:?}", r.problems);
        // one copy that is in both folders serves one message only
        let both = vec![item(5, &["path:shop", "role:inbox"])];
        let (r, _) = compare(&l, &archive(&[5, 5, 5]), &both);
        assert_eq!(r.verified, 1);
    }

    #[test]
    fn everything_not_kept_is_counted_and_what_is_not_staged_blocks() {
        let mut l = loaded(vec![expected(1, 1, "role:inbox")]);
        l.left = 4;
        l.review = 2;
        l.vanished = 1;
        l.no_longer_kept = 3;
        l.not_staged = vec!["INBOX uid 9: not fetched yet".into()];
        let (r, _) = compare(&l, &archive(&[1]), &[item(1, &["role:inbox"])]);
        assert_eq!((r.expected, r.verified), (2, 1));
        assert_eq!(
            (r.left, r.review, r.vanished, r.no_longer_kept),
            (4, 2, 1, 3)
        );
        assert!(
            !r.ok(),
            "a kept message that was never fetched is not proven"
        );
        l.not_staged.clear();
        let (r, _) = compare(&l, &archive(&[1]), &[item(1, &["role:inbox"])]);
        assert!(
            r.ok(),
            "left, review and vanished are reported, not blocking"
        );
        l.no_outcome = 2;
        let (r, _) = compare(&l, &archive(&[1]), &[item(1, &["role:inbox"])]);
        assert!(!r.ok(), "a message without an outcome blocks");
    }

    #[test]
    fn a_target_folder_is_named_by_role_or_by_its_name() {
        assert_eq!(key_for("to", "INBOX"), "role:inbox");
        assert_eq!(key_for("to", "Shop"), "path:shop");
        assert_eq!(key_for("role", "trash"), "role:trash");
    }

    #[test]
    fn digests_are_read_from_hex() {
        let hex = "ab".repeat(32);
        assert_eq!(parse_digest(&hex), Some([0xab; 32]));
        assert_eq!(parse_digest("ab"), None);
        assert_eq!(parse_digest(&"zz".repeat(32)), None);
    }
}
