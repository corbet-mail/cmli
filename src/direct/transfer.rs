// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! Reading, uploading and importing, batch by batch under one budget of bytes.

use super::resume::{Earlier, Prior, taken_over};
use super::target::{Target, digests, every_email, target};
use super::{
    BATCH_BYTES, BATCH_MESSAGES, BUDGET, Key, LONGEST_WAIT, Summary, carried, hex, key, keywords,
    sql, target_key, utc,
};
use crate::error::{Error, Result};
use crate::headers;
use crate::imap::{Connection, Options};
use crate::inventory::Store;
use crate::job::Job;
use crate::sorting::{Item, Work};
use crate::stage;
use cmll::{AccountId, Client, Value, mail};
use rusqlite::params;
use serde_json::{Map, json};
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

pub(super) struct Budget {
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

pub(super) struct Message {
    pub(super) item: Item,
    pub(super) target: String,
    pub(super) raw: Vec<u8>,
    pub(super) sha: String,
    /// The source's flags as they were read with the content.
    pub(super) flags: String,
}

pub(super) struct Batch {
    messages: Vec<Message>,
    held: u64,
}

/// Repeats what may be repeated while the server asks for a short pause.
pub(super) fn patient<T>(mut once: impl FnMut() -> cmll::Result<T>) -> cmll::Result<T> {
    let mut waited = Duration::ZERO;
    loop {
        match once() {
            Err(cmll::Error::Status {
                status,
                problem,
                retry_after,
            }) if matches!(status, 429 | 503)
                // too many at once, as after a run that was killed: its requests still count
                || status == 400 && problem.as_deref().is_some_and(|p| p.ends_with(":limit")) =>
            {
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

/// Whether the server refused this one message, and not the whole connection.
fn refused(e: &cmll::Error) -> Option<String> {
    match e {
        cmll::Error::Status {
            status: status @ (413 | 415 | 422),
            ..
        } => Some(format!("upload answered {status}")),
        cmll::Error::Limit(_) => Some("larger than an upload may be".into()),
        _ => None,
    }
}

/// Uploads one batch side by side; the blob ids in the order of the messages, or why one was refused.
pub(super) fn upload(
    client: &Client,
    a: &AccountId,
    messages: &[&Message],
) -> Result<Vec<std::result::Result<String, String>>> {
    // Half of what the server allows: the limit counts per person, and a copy that runs for days must leave
    // room for the mail program the same person has open (it was refused about one request in ten).
    let allowed = client.limits().max_concurrent_upload;
    let side_by_side = allowed.div_ceil(2).max(1).min(messages.len());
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
                    let failed = done.as_ref().is_err_and(|e| refused(e).is_none());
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
            Some(Ok(blob)) => Ok(Ok(blob)),
            Some(Err(e)) => match refused(&e) {
                Some(why) => Ok(Err(why)),
                None => Err(target(e)),
            },
            None => Err(Error::Target("an upload was not made".into())),
        })
        .collect()
}

/// Writes down that the target would not take a message, so that `verify` can say why it stays.
fn refusal(store: &Store, m: &Message, account: &str, why: &str) -> Result<()> {
    store
        .db()
        .execute(
            // an open row stays open: a refusal does not prove what an earlier try may have brought
            "INSERT INTO arrived(folder, uidvalidity, uid, state, account, why)
             VALUES(?1, ?2, ?3, 'refused', ?4, ?5)
             ON CONFLICT(folder, uidvalidity, uid) DO UPDATE SET state = 'refused', account = ?4, why = ?5
             WHERE state != 'open'",
            params![
                m.item.folder,
                m.item.uidvalidity as i64,
                m.item.uid as i64,
                account,
                why
            ],
        )
        .map_err(sql)?;
    Ok(())
}

/// Imports the messages of one account and proves them.
#[allow(clippy::too_many_arguments)]
pub(super) fn import(
    store: &mut Store,
    t: &Target,
    account: usize,
    name: &str,
    mailboxes: &HashMap<String, String>,
    messages: &[&Message],
    earlier: &Earlier,
    full: &AtomicBool,
    summary: &mut Summary,
) -> Result<()> {
    let client = &t.client;
    let a = &t.accounts[account];
    let mut fresh: Vec<&Message> = Vec::with_capacity(messages.len());
    for &m in messages {
        match taken_over(store, earlier, name, m)? {
            Some(Prior::Arrived) => summary.adopted += 1,
            Some(Prior::Deleted) => summary.gone += 1,
            Some(Prior::Bad) => summary.bad += 1,
            Some(Prior::Early) => summary.early += 1,
            None => fresh.push(m),
        }
    }
    let messages = &fresh[..];
    if messages.is_empty() {
        return Ok(());
    }
    let started = Instant::now();
    let uploaded = upload(client, a, messages)?;
    summary.upload_time += started.elapsed();
    let mut fresh: Vec<&Message> = Vec::with_capacity(messages.len());
    let mut blobs = Vec::with_capacity(messages.len());
    for (m, blob) in messages.iter().zip(uploaded) {
        match blob {
            Ok(blob) => {
                fresh.push(m);
                blobs.push(blob);
            }
            Err(why) => {
                refusal(store, m, name, &why)?;
                summary.refused += 1;
                *summary.reasons.entry(why).or_default() += 1;
            }
        }
    }
    let messages = &fresh[..];
    if messages.is_empty() {
        return Ok(());
    }
    let started = Instant::now();
    let since = client.get(a, "Email", &[], &[]).map_err(target)?.state;
    let mut emails = Map::new();
    let tx = store.db_mut().transaction().map_err(sql)?;
    for (m, blob) in messages.iter().zip(&blobs) {
        let mailbox = &mailboxes[&m.target];
        tx.execute(
            // `why = 'again'`: an earlier try was never proven, so a refusal of this one must not settle it
            "INSERT OR REPLACE INTO arrived(folder, uidvalidity, uid, state, sha256, account, target, mailbox, since, size, flags, received, gm, crlf, why)
             VALUES(?1, ?2, ?3, 'open', ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11,
                    COALESCE((SELECT gm_msgid FROM messages WHERE id = ?12), ''), ?13,
                    CASE WHEN EXISTS(SELECT 1 FROM arrived WHERE folder = ?1 AND uidvalidity = ?2 AND uid = ?3
                                     AND state = 'open') THEN 'again' ELSE '' END)",
            params![
                m.item.folder,
                m.item.uidvalidity as i64,
                m.item.uid as i64,
                m.sha,
                name,
                m.target,
                mailbox,
                since,
                m.raw.len() as i64,
                carried(&m.flags),
                m.item.received.unwrap_or(0),
                m.item.message,
                crate::lines::rewritten(&m.raw)
                    .map_or_else(String::new, |(size, sha)| format!("{size}:{}", hex(&sha))),
            ],
        )
        .map_err(sql)?;
        let mut email = json!({
            "blobId": blob,
            "mailboxIds": {mailbox.clone(): true},
            "keywords": keywords(&m.flags),
        });
        if let Some(received) = m.item.received {
            email["receivedAt"] = json!(utc(received));
        }
        emails.insert(m.item.message.to_string(), email);
    }
    tx.commit().map_err(sql)?;

    let answer = patient_import(client, a, emails)?;
    // The blob ids are written down at once: by them the emails are found, whatever happens to their ids.
    let blob_of = |m: &Message| {
        answer
            .created
            .get(&m.item.message.to_string())
            .and_then(|made| made["blobId"].as_str())
    };
    let tx = store.db_mut().transaction().map_err(sql)?;
    for m in messages {
        if let Some(blob) = blob_of(m) {
            tx.execute(
                "UPDATE arrived SET blob = ?4 WHERE folder = ?1 AND uidvalidity = ?2 AND uid = ?3",
                params![
                    m.item.folder,
                    m.item.uidvalidity as i64,
                    m.item.uid as i64,
                    blob
                ],
            )
            .map_err(sql)?;
        }
    }
    tx.commit().map_err(sql)?;

    let ids: Vec<String> = messages
        .iter()
        .filter_map(|m| answer.created_id(&m.item.message.to_string()))
        .map(str::to_owned)
        .collect();
    let properties = [
        "id",
        "blobId",
        "size",
        "mailboxIds",
        "keywords",
        "receivedAt",
    ];
    let mut read = client.get(a, "Email", &ids, &properties).map_err(target)?;
    // An id can be stale already (a joined conversation): the content is then looked for by its blob id.
    if !read.not_found.is_empty() {
        let all = every_email(client, a)?;
        read = client.get(a, "Email", &all, &properties).map_err(target)?;
    }
    let back: HashMap<&str, &Value> = read
        .list
        .iter()
        .filter_map(|e| Some((e["blobId"].as_str()?, e)))
        .collect();
    let stored: Vec<String> = messages
        .iter()
        .filter_map(|m| blob_of(m))
        .filter(|b| back.contains_key(b))
        .map(str::to_owned)
        .collect();
    let found = digests(client, a, &stored)?;

    let tx = store.db_mut().transaction().map_err(sql)?;
    for m in messages {
        let Some(blob) = blob_of(m) else {
            let why = answer
                .not_created
                .get(&m.item.message.to_string())
                .map_or("no reason given", |r| r.kind.as_str());
            let why = crate::secret::redact(why.to_owned(), &t.forms);
            tx.execute(
                "UPDATE arrived SET state = CASE why WHEN 'again' THEN 'open' ELSE 'refused' END,
                        why = CASE why WHEN 'again' THEN why ELSE ?4 END
                 WHERE folder = ?1 AND uidvalidity = ?2 AND uid = ?3",
                params![
                    m.item.folder,
                    m.item.uidvalidity as i64,
                    m.item.uid as i64,
                    why
                ],
            )
            .map_err(sql)?;
            if why == "overQuota" {
                full.store(true, Ordering::SeqCst);
            }
            summary.refused += 1;
            *summary.reasons.entry(why.to_owned()).or_default() += 1;
            continue;
        };
        let email = back.get(blob);
        let proven = email.is_some_and(|e| {
            found.get(blob) == Some(&m.sha)
                && e["size"].as_u64() == Some(m.raw.len() as u64)
                && e["mailboxIds"][&mailboxes[&m.target]] == true
                && keywords(&m.flags).keys().all(|k| e["keywords"][k] == true)
                && m.item
                    .received
                    .is_none_or(|r| e["receivedAt"].as_str() == Some(utc(r).as_str()))
        });
        // a target that cannot hold such a date is not asked again: the message stays at the source
        let early = !proven
            && found.get(blob) == Some(&m.sha)
            && m.item.received.is_some_and(|r| {
                r < 0 && email.is_some_and(|e| e["receivedAt"].as_str() != Some(utc(r).as_str()))
            });
        let id = email.and_then(|e| e["id"].as_str()).unwrap_or_default();
        let why = match crate::lines::rewritten(&m.raw) {
            Some((_, sha)) if !proven && !early && found.get(blob) == Some(&hex(&sha)) => {
                crate::lines::REASON
            }
            _ => "",
        };
        tx.execute(
            "UPDATE arrived SET state = ?4, email = ?5, why = ?6 WHERE folder = ?1 AND uidvalidity = ?2 AND uid = ?3",
            params![m.item.folder, m.item.uidvalidity as i64, m.item.uid as i64, if proven { "done" } else if early { "early" } else { "bad" }, id, why],
        )
        .map_err(sql)?;
        if proven {
            summary.imported += 1;
            summary.bytes += m.raw.len() as u64;
        } else if early {
            summary.early += 1;
        } else {
            summary.bad += 1;
        }
    }
    summary.import_time += started.elapsed();
    tx.commit().map_err(sql)
}

/// An import is repeated only after 429, which means that nothing was done.
pub(super) fn patient_import(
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

/// The reading side and the importing side, joined by batches under one byte budget.
#[allow(clippy::too_many_arguments)]
pub(super) fn transfer(
    job: &Job,
    store: &mut Store,
    t: &Target,
    work: &Work,
    todo: &[&Item],
    mailboxes: &[HashMap<String, String>],
    earlier: &Earlier,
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
    let mut vanished: Vec<Key> = Vec::new();
    let (send, receive) = mpsc::channel::<Batch>();
    let gone_before = summary.gone;
    let adopted_before = summary.adopted;
    let bad_before = summary.bad;
    let early_before = summary.early;
    // An account that has no room left: its mail is not read from the source for nothing.
    let full: Vec<AtomicBool> = t.names.iter().map(|_| AtomicBool::new(false)).collect();
    let full = &full[..];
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
            let read = read_source(&mut conn, work, todo, budget, full, &send, gone, spent);
            conn.logout();
            read
        });
        let imported = (|| -> Result<()> {
            for batch in receive {
                for (i, name) in t.names.iter().enumerate() {
                    let part: Vec<&Message> = batch
                        .messages
                        .iter()
                        .filter(|m| m.item.account == i)
                        .collect();
                    if !part.is_empty() {
                        import(
                            store,
                            t,
                            i,
                            name,
                            &mailboxes[i],
                            &part,
                            earlier,
                            &full[i],
                            summary,
                        )?;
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
    for (folder, uidvalidity, uid) in &vanished {
        store
            .db()
            .execute(
                "INSERT OR IGNORE INTO arrived(folder, uidvalidity, uid, state) VALUES(?1, ?2, ?3, 'gone')",
                params![folder, *uidvalidity as i64, *uid as i64],
            )
            .map_err(sql)?;
    }
    summary.vanished = vanished.len() as u64;
    let brought = summary.imported + (summary.adopted - adopted_before);
    summary.arrived += brought;
    summary.left_to_do = (todo.len() as u64).saturating_sub(
        brought
            + (summary.gone - gone_before)
            + summary.vanished
            + (summary.refused - too_large)
            + (summary.bad - bad_before)
            + (summary.early - early_before),
    );
    result
}

#[allow(clippy::too_many_arguments)]
pub(super) fn read_source(
    conn: &mut Connection,
    work: &Work,
    todo: &[&Item],
    budget: &Budget,
    full: &[AtomicBool],
    send: &mpsc::Sender<Batch>,
    vanished: &mut Vec<Key>,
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
        let part: Vec<&Item> = todo[start..end]
            .iter()
            .copied()
            .filter(|i| !full[i.account].load(Ordering::SeqCst))
            .collect();
        start = end;
        if part.is_empty() {
            continue;
        }
        let bytes = part.iter().map(|i| i.size).sum();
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
        conn.bodies(&crate::imap::client::uid_set(&uids), &mut |m| {
            let Some(item) = wanted.get(&m.uid) else {
                return Ok(());
            };
            // Without a body it is news of a changed flag, or a message the server cannot deliver; one that is not
            // the message the survey saw is not taken for it. Either is asked for again by the next run.
            let Some(raw) = m.body else {
                return Ok(());
            };
            if item.message_id.is_some() && headers::message_id(&raw) != item.message_id
                || !answered.insert(m.uid)
            {
                return Ok(());
            }
            messages.push(Message {
                item: (*item).clone(),
                target: target_key(work, item)?,
                sha: stage::sha256(&raw),
                flags: m.flags.join(" "),
                raw,
            });
            Ok(())
        })?;
        *spent += started.elapsed();
        for item in part {
            if !answered.contains(&item.uid) {
                vanished.push(key(item));
            }
        }
        if send.send(Batch { messages, held }).is_err() {
            return Ok(());
        }
    }
    Ok(())
}
