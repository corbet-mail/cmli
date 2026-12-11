// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! The fetch of a sorted run: exactly the messages the sorter kept, read once from the source and written into
//! the staging tree. It reads with `BODY.PEEK` and only ever examines a folder (read-only), so the source is
//! not changed. Every message written is recorded in the inventory with its digest, so a run that stops (the
//! provider's wall, a crash, a kill) goes on with what is missing and never fetches a message twice.

use crate::error::{Error, Result};
use crate::imap::{Connection, Options, Traffic};
use crate::inventory::Store;
use crate::job::Job;
use crate::stage::{self, Staging};
use rusqlite::params;
use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::time::Instant;

/// A command asks for messages until their sizes add up to this much, or this many: a command's answer is held
/// in memory before it is written, and a command line stays short. A message larger than that is asked alone.
const BATCH_BYTES: u64 = 8 * 1024 * 1024;
const BATCH_MESSAGES: usize = 200;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wanted {
    pub id: i64,
    pub uid: u64,
    pub size: u64,
    pub received: Option<i64>,
    pub flags: String,
    /// The folder directory in the staging tree, and the file's name there.
    pub dir: String,
    pub file: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderWork {
    /// The folder's name as the server wrote it.
    pub name: String,
    /// The UIDVALIDITY the survey saw: the server must still say the same, or the uids mean other messages.
    pub uidvalidity: u64,
    pub items: Vec<Wanted>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Plan {
    /// Folders with messages still to fetch.
    pub folders: Vec<FolderWork>,
    /// Kept messages in all.
    pub kept: u64,
    /// Already fetched (their file is there with the recorded size), or gone from the source.
    pub done: u64,
    pub todo: u64,
    pub todo_bytes: u64,
    /// Fetched into another folder than the outcomes now name. They are at the target already, and moving mail
    /// there is not something a run does, so a run with any of these stops.
    pub moved: u64,
    /// Where the messages to fetch will land: directory in the staging tree and how many.
    pub dirs: BTreeMap<String, u64>,
}

fn sql(e: rusqlite::Error) -> Error {
    Error::Io(format!("the inventory: {e}"))
}

/// What is left to fetch: the kept messages of the sorter's outcomes that the staging tree does not hold yet.
pub fn plan(store: &Store, staging: &Staging) -> Result<Plan> {
    let mut st = store
        .db()
        .prepare(
            "SELECT m.id, f.name, f.uidvalidity, m.uid, m.size, m.received, m.flags, o.kind, o.folder,
                    x.state, x.dir, x.file, x.size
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
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, Option<i64>>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, Option<String>>(8)?,
                r.get::<_, Option<String>>(9)?,
                r.get::<_, Option<String>>(10)?,
                r.get::<_, Option<String>>(11)?,
                r.get::<_, Option<i64>>(12)?,
            ))
        })
        .map_err(sql)?;
    let mut plan = Plan::default();
    let mut by_folder: HashMap<String, usize> = HashMap::new();
    for row in rows {
        let (
            id,
            folder,
            uidvalidity,
            uid,
            size,
            received,
            flags,
            kind,
            target,
            state,
            dir,
            file,
            held,
        ) = row.map_err(sql)?;
        plan.kept += 1;
        let wanted_dir = stage::dir_name(&kind, target.as_deref().unwrap_or("INBOX"));
        if state.as_deref() == Some("kept") && dir.as_deref().is_some_and(|d| d != wanted_dir) {
            plan.moved += 1;
            continue;
        }
        match (state.as_deref(), dir.as_deref(), file.as_deref(), held) {
            (Some("gone"), ..) => {
                plan.done += 1;
                continue;
            }
            (Some("kept"), Some(dir), Some(file), Some(held))
                if staging.holds(dir, file, held.max(0) as u64) =>
            {
                plan.done += 1;
                continue;
            }
            _ => {}
        }
        let dir = wanted_dir;
        let (uidvalidity, uid, size) = (
            uidvalidity.max(0) as u64,
            uid.max(0) as u64,
            size.max(0) as u64,
        );
        let file = stage::file_name(received, &folder, uidvalidity, uid, &flags);
        plan.todo += 1;
        plan.todo_bytes += size;
        *plan.dirs.entry(dir.clone()).or_default() += 1;
        let at = *by_folder.entry(folder.clone()).or_insert_with(|| {
            plan.folders.push(FolderWork {
                name: folder.clone(),
                uidvalidity,
                items: Vec::new(),
            });
            plan.folders.len() - 1
        });
        plan.folders[at].items.push(Wanted {
            id,
            uid,
            size,
            received,
            flags,
            dir,
            file,
        });
    }
    Ok(plan)
}

/// A uid set as the protocol writes it: runs of neighbours become `a:b`.
pub fn uid_set(uids: &[u64]) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i < uids.len() {
        let mut j = i;
        while j + 1 < uids.len() && uids[j + 1] == uids[j] + 1 {
            j += 1;
        }
        if !out.is_empty() {
            out.push(',');
        }
        if j > i {
            out.push_str(&format!("{}:{}", uids[i], uids[j]));
        } else {
            out.push_str(&uids[i].to_string());
        }
        i = j + 1;
    }
    out
}

/// Splits a folder's work into the groups one command asks for.
pub fn batches(items: &[Wanted]) -> Vec<&[Wanted]> {
    let mut out = Vec::new();
    let (mut start, mut bytes) = (0, 0u64);
    for (i, w) in items.iter().enumerate() {
        if i > start && (bytes + w.size > BATCH_BYTES || i - start >= BATCH_MESSAGES) {
            out.push(&items[start..i]);
            start = i;
            bytes = 0;
        }
        bytes += w.size;
    }
    if start < items.len() {
        out.push(&items[start..]);
    }
    out
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FetchReport {
    pub fetched: u64,
    pub bytes: u64,
    /// Messages the source no longer had when they were asked for.
    pub vanished: u64,
    /// Messages that were already in the staging tree.
    pub already: u64,
    pub traffic: Option<Traffic>,
    pub seconds: u64,
}

/// Fetches what the plan lists. The source is opened read-only; each command's messages are written first and
/// recorded after, in one transaction, so a stop between the two costs one batch fetched again, never a gap.
pub fn run(
    job: &Job,
    store: &mut Store,
    plan: &Plan,
    staging: &Staging,
    opts: Options,
    out: &mut dyn Write,
) -> Result<FetchReport> {
    let mut report = FetchReport {
        already: plan.done,
        ..FetchReport::default()
    };
    if plan.todo == 0 {
        return Ok(report);
    }
    let s = &job.source;
    let password = s
        .password
        .as_ref()
        .ok_or_else(|| Error::Config("source.password is required".into()))?
        .resolve()?;
    let started = Instant::now();
    let mut conn = Connection::connect(s.url.as_deref().unwrap_or_default(), opts)?;
    conn.login(
        s.user.as_deref().unwrap_or_default(),
        s.act_as.as_deref(),
        &password,
    )?;
    let result = fetch_folders(&mut conn, store, plan, staging, &mut report, out);
    report.traffic = Some(conn.traffic());
    conn.logout();
    report.seconds = started.elapsed().as_secs();
    result.map(|()| report)
}

fn fetch_folders(
    conn: &mut Connection,
    store: &mut Store,
    plan: &Plan,
    staging: &Staging,
    report: &mut FetchReport,
    out: &mut dyn Write,
) -> Result<()> {
    for work in &plan.folders {
        let selected = conn.examine(&work.name)?;
        if selected.uidvalidity != work.uidvalidity {
            return Err(Error::Refused(format!(
                "the server renumbered the folder `{}` since the survey (UIDVALIDITY {} then, {} now); \
                 its uids mean other messages, so nothing is fetched from it. Run the survey again, then sort",
                crate::utf7::decode(&work.name),
                work.uidvalidity,
                selected.uidvalidity
            )));
        }
        let _ = writeln!(
            out,
            "fetching {} messages from {}",
            work.items.len(),
            crate::utf7::decode(&work.name)
        );
        for batch in batches(&work.items) {
            let wanted: HashMap<u64, &Wanted> = batch.iter().map(|w| (w.uid, w)).collect();
            let uids: Vec<u64> = batch.iter().map(|w| w.uid).collect();
            let mut rows: Vec<Row> = Vec::new();
            conn.bodies(&uid_set(&uids), &mut |m| {
                let Some(w) = wanted.get(&m.uid) else {
                    return Ok(());
                };
                let Some(body) = m.body else {
                    return Err(Error::Source(format!(
                        "the server gave no body for uid {} of `{}`",
                        m.uid,
                        crate::utf7::decode(&work.name)
                    )));
                };
                staging.put(&w.dir, &w.file, &body)?;
                rows.push(Row::Kept {
                    id: w.id,
                    dir: w.dir.clone(),
                    file: w.file.clone(),
                    size: body.len() as u64,
                    sha: stage::sha256(&body),
                });
                Ok(())
            })?;
            // a uid asked for and not answered is gone from the source
            let answered: std::collections::HashSet<i64> = rows
                .iter()
                .map(|r| match r {
                    Row::Kept { id, .. } | Row::Gone { id } => *id,
                })
                .collect();
            for w in batch {
                if !answered.contains(&w.id) {
                    rows.push(Row::Gone { id: w.id });
                }
            }
            record(store, &rows, work.uidvalidity)?;
            let before = report.fetched;
            for r in &rows {
                match r {
                    Row::Kept { size, .. } => {
                        report.fetched += 1;
                        report.bytes += size;
                    }
                    Row::Gone { .. } => report.vanished += 1,
                }
            }
            if report.fetched / 1000 > before / 1000 {
                let _ = writeln!(out, "  {} messages fetched so far", report.fetched);
            }
        }
    }
    Ok(())
}

enum Row {
    Kept {
        id: i64,
        dir: String,
        file: String,
        size: u64,
        sha: String,
    },
    Gone {
        id: i64,
    },
}

fn record(store: &mut Store, rows: &[Row], uidvalidity: u64) -> Result<()> {
    let tx = store.db_mut().transaction().map_err(sql)?;
    {
        let mut put = tx
            .prepare(
                "INSERT OR REPLACE INTO fetched(message, state, dir, file, size, sha256, uidvalidity)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )
            .map_err(sql)?;
        for r in rows {
            match r {
                Row::Kept {
                    id,
                    dir,
                    file,
                    size,
                    sha,
                } => put
                    .execute(params![
                        id,
                        "kept",
                        dir,
                        file,
                        *size as i64,
                        sha,
                        uidvalidity as i64
                    ])
                    .map(drop),
                Row::Gone { id } => put
                    .execute(params![
                        id,
                        "gone",
                        None::<String>,
                        None::<String>,
                        None::<i64>,
                        None::<String>,
                        uidvalidity as i64
                    ])
                    .map(drop),
            }
            .map_err(sql)?;
        }
    }
    tx.commit().map_err(sql)
}

/// What a dry run shows: how much is left to fetch and which source folders and which staging directories it
/// concerns.
pub fn render(plan: &Plan) -> String {
    let mut out = format!(
        "{} kept messages: {} already fetched, {} to fetch ({})\n",
        plan.kept,
        plan.done,
        plan.todo,
        crate::survey::human(plan.todo_bytes)
    );
    if !plan.folders.is_empty() {
        let mut rows = vec![
            ["source folder", "messages", "size"]
                .map(String::from)
                .to_vec(),
        ];
        for f in &plan.folders {
            rows.push(vec![
                crate::utf7::decode(&f.name),
                f.items.len().to_string(),
                crate::survey::human(f.items.iter().map(|w| w.size).sum()),
            ]);
        }
        out.push('\n');
        out.push_str(&crate::survey::table(&rows, &[1, 2]));
    }
    if !plan.dirs.is_empty() {
        let mut rows = vec![["staging directory", "messages"].map(String::from).to_vec()];
        for (dir, n) in &plan.dirs {
            rows.push(vec![
                if dir.is_empty() {
                    "(inbox)".into()
                } else {
                    dir.clone()
                },
                n.to_string(),
            ]);
        }
        out.push('\n');
        out.push_str(&crate::survey::table(&rows, &[1]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wanted(uid: u64, size: u64) -> Wanted {
        Wanted {
            id: uid as i64,
            uid,
            size,
            received: None,
            flags: String::new(),
            dir: String::new(),
            file: format!("{uid}"),
        }
    }

    #[test]
    fn uid_sets_collapse_neighbours_into_ranges() {
        assert_eq!(uid_set(&[]), "");
        assert_eq!(uid_set(&[7]), "7");
        assert_eq!(uid_set(&[1, 2, 3, 7, 9, 10]), "1:3,7,9:10");
    }

    #[test]
    fn a_command_asks_for_a_bounded_group_and_a_big_message_goes_alone() {
        let small: Vec<Wanted> = (1..=450).map(|u| wanted(u, 10)).collect();
        let groups = batches(&small);
        assert_eq!(
            groups.iter().map(|g| g.len()).collect::<Vec<_>>(),
            [200, 200, 50]
        );
        let mixed = vec![
            wanted(1, 1_000),
            wanted(2, 20 * 1024 * 1024),
            wanted(3, 1_000),
        ];
        let groups = batches(&mixed);
        assert_eq!(
            groups.iter().map(|g| g.len()).collect::<Vec<_>>(),
            [1, 1, 1]
        );
        assert!(batches(&[]).is_empty());
        let total: usize = batches(&small).iter().map(|g| g.len()).sum();
        assert_eq!(total, 450, "nothing is dropped or asked twice");
    }
}
