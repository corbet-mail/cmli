// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! Verification: is every message the import should have brought at the target, byte for byte?
//!
//! Three independent readings are compared. The source is listed and every message it holds is read again.
//! The archive is read and every stored message hashed here, not trusted from the engine's bookkeeping. The
//! target is asked for the SHA-256 of every candidate message. A source message is proven only when its
//! archived copy has its bytes and the target holds a message with that hash which proves no other: one
//! copy, one source message.

use crate::archive::{Archive, Email, ImapKey};
use crate::error::{Error, Result};
use crate::imap::{self, Connection};
use crate::jmap::{Client, TargetMailbox};
use crate::job::{Job, SourceKind};
use crate::journal;
use crate::limits;
use crate::receipt::{self, Receipt};
use crate::survey;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// One message of the source, as listed.
#[derive(Debug, Clone)]
pub struct SourceMsg {
    pub folder: String,
    pub uidvalidity: u64,
    pub uid: u64,
    pub size: u64,
    pub message_id: Option<String>,
    /// Flagged `\Deleted` at the source: the engine does not import these.
    pub deleted: bool,
    /// Gmail's `X-GM-MSGID`.
    pub gm_msgid: Option<u64>,
    /// The hash of the whole message.
    pub sha256: Option<[u8; 32]>,
}

/// One message at the target: its content hash and the mailboxes it is in (as role or path keys).
#[derive(Debug, Clone)]
pub struct TargetItem {
    pub sha256: [u8; 32],
    /// The blob id of the email.
    pub blob: String,
    pub mailboxes: BTreeSet<String>,
    /// Whether it is outside trash, junk and everything below them: only such a copy proves anything.
    pub lasting: bool,
}

#[derive(Debug, Default, Serialize)]
pub struct Report {
    pub source: String,
    /// Messages the import should have brought.
    pub expected: u64,
    /// Proven to be at the target.
    pub verified: u64,
    /// Flagged deleted at the source and so not imported by design.
    pub ignored_deleted: u64,
    pub not_in_archive: u64,
    pub differs_from_archive: u64,
    pub not_at_target: u64,
    /// Of those not at the target: a copy is there, with the line ends the server made of it.
    pub line_ends: u64,
    pub refused_by_target: u64,
    /// At the target, but not in the mailbox the archive names (not blocking: the content is safe).
    pub placement_differs: u64,
    /// A sorted run: at the target, but not in the folder the sorter chose.
    pub misplaced: u64,
    /// A sorted run: messages the table leaves at the source.
    pub left: u64,
    /// A sorted run: messages waiting for a decision, not imported.
    pub review: u64,
    /// A sorted run: in a folder the job leaves out, or flagged `\Deleted`; no run brings them.
    pub set_aside: u64,
    /// A sorted run: the source's keywords changed since they were brought over.
    pub flags_differ: u64,
    /// A sorted run: brought by an earlier run, gone from the source since, and no longer at the target.
    pub lost: u64,
    /// A sorted run: too large for the target; not imported and not in the receipt.
    pub too_large: u64,
    /// A sorted run: at the target as the source delivered them, which is less than the size it lists; not in
    /// the receipt, so that `empty` leaves the source's copy.
    pub short: u64,
    /// A sorted run: in the trash or spam folder as the table says; not in the receipt, so that `empty` leaves
    /// the source's copy.
    pub binned: u64,
    /// A sorted run: further copies at the target of messages brought.
    pub surplus: u64,
    /// A sorted run: of the expected, how many are not proven and are named in `stays`.
    pub excepted: u64,
    /// A sorted run: the messages the source lists: the proven ones and every one of `stays`.
    pub listed: u64,
    /// A sorted run: why each message not proven stays at the source, and how many.
    pub stays: BTreeMap<String, u64>,
    /// The largest message the target accepts, when one is known.
    pub target_limit: Option<u64>,
    pub archive_emails: u64,
    pub target_emails: u64,
    /// The first problems, in words.
    pub problems: Vec<String>,
    pub receipt: Option<String>,
}

impl Report {
    pub fn ok(&self) -> bool {
        self.expected == self.verified + self.excepted && self.problems.is_empty()
    }
}

const SAMPLE: usize = 20;

pub(crate) fn note(r: &mut Report, text: String) {
    if r.problems.len() < SAMPLE {
        r.problems.push(text);
    }
}

fn bin_key(key: &str) -> bool {
    key.eq_ignore_ascii_case("role:trash") || key.eq_ignore_ascii_case("role:junk")
}

/// The ids of trash, junk and everything below them.
fn bins(list: &[TargetMailbox]) -> HashSet<&str> {
    let mut out: HashSet<&str> = list
        .iter()
        .filter(|m| matches!(m.role.as_deref(), Some("trash" | "junk")))
        .map(|m| m.id.as_str())
        .collect();
    loop {
        let below: Vec<&str> = list
            .iter()
            .filter(|m| !out.contains(m.id.as_str()))
            .filter(|m| m.parent.as_deref().is_some_and(|p| out.contains(p)))
            .map(|m| m.id.as_str())
            .collect();
        if below.is_empty() {
            return out;
        }
        out.extend(below);
    }
}

/// The key a mailbox has when archive and target are compared: its role, else its path.
pub fn mailbox_key(role: Option<&str>, path: &str) -> String {
    match role {
        Some(r) => format!("role:{r}"),
        None => format!("path:{path}"),
    }
}

fn target_path(all: &HashMap<&str, &TargetMailbox>, id: &str) -> String {
    let mut parts = Vec::new();
    let mut at = Some(id);
    let mut guard = 0;
    while let Some(i) = at {
        let Some(m) = all.get(i) else { break };
        parts.push(m.name.clone());
        at = m.parent.as_deref();
        guard += 1;
        if guard > 64 {
            break;
        }
    }
    parts.reverse();
    parts.join("/")
}

/// A source message that is proven, and the copy at the target that proves it and no other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proven {
    pub folder: String,
    pub uidvalidity: u64,
    pub uid: u64,
    pub size: u64,
    pub blob: String,
    pub sha256: [u8; 32],
}

fn hex(sha: &[u8; 32]) -> String {
    sha.iter().map(|b| format!("{b:02x}")).collect()
}

const SHARED: &str =
    "the copy at the target of these bytes stands for another message: they stay at the source";

/// The core comparison: pure, so that it is tested without a server. Returns the report and the proven
/// messages. `emptied` is what `empty` took from the source earlier.
pub fn compare(
    source: &[SourceMsg],
    archive: &Archive,
    target: &[TargetItem],
    emptied: &[journal::Record],
) -> (Report, Vec<Proven>) {
    let mut report = Report {
        archive_emails: archive.emails.len() as u64,
        target_emails: target.len() as u64,
        ..Report::default()
    };
    let archive_keys = |local: i64| -> BTreeSet<String> {
        archive.emails[&local]
            .mailboxes
            .iter()
            .map(|m| {
                mailbox_key(
                    archive.mailboxes.get(m).and_then(|x| x.role.as_deref()),
                    &archive.path(*m),
                )
            })
            .collect()
    };

    // What the source says should be at the target, matched to the archive by folder, UIDVALIDITY and UID.
    let mut mapped: Vec<(&SourceMsg, i64)> = Vec::new();
    for m in source {
        if m.deleted {
            report.ignored_deleted += 1;
            continue;
        }
        report.expected += 1;
        let key: ImapKey = (m.folder.clone(), m.uidvalidity, m.uid);
        match archive.imap.get(&key) {
            None => {
                report.not_in_archive += 1;
                note(
                    &mut report,
                    format!("{} uid {}: not in the archive", m.folder, m.uid),
                );
            }
            Some(local) if !archive.emails.contains_key(local) => {
                report.not_in_archive += 1;
                note(
                    &mut report,
                    format!(
                        "{} uid {}: the archive has no message for it",
                        m.folder, m.uid
                    ),
                );
            }
            Some(local) => {
                let e = &archive.emails[local];
                // Folder, uid and size can agree with the archive of another mailbox: something of the message
                // itself has to agree too.
                if e.size != m.size
                    || e.message_id != m.message_id
                    || m.sha256.is_some_and(|h| h != e.sha256)
                {
                    report.differs_from_archive += 1;
                    note(
                        &mut report,
                        format!(
                            "{} uid {}: the archived copy differs (size {} against {})",
                            m.folder, m.uid, e.size, m.size
                        ),
                    );
                } else {
                    mapped.push((m, *local));
                }
            }
        }
    }

    // How many copies of each content the target must hold: as many as the busiest single mailbox needs.
    let mut need: HashMap<[u8; 32], HashMap<String, usize>> = HashMap::new();
    for (_, local) in &mapped {
        let e = &archive.emails[local];
        let keys = archive_keys(*local);
        let slot = need.entry(e.sha256).or_default();
        if keys.is_empty() {
            *slot.entry(String::new()).or_default() += 1;
        }
        for k in keys {
            *slot.entry(k).or_default() += 1;
        }
    }
    // The copies that last and are not given out yet.
    let mut free: HashMap<[u8; 32], Vec<&TargetItem>> = HashMap::new();
    let mut binned: HashMap<[u8; 32], usize> = HashMap::new();
    for t in target.iter().filter(|t| !t.lasting) {
        *binned.entry(t.sha256).or_default() += 1;
    }
    let mut blobs = HashSet::new();
    for t in target.iter().filter(|t| t.lasting) {
        if blobs.insert(t.blob.as_str()) {
            free.entry(t.sha256).or_default().push(t);
        }
    }
    let have: HashMap<[u8; 32], usize> = free.iter().map(|(k, v)| (*k, v.len())).collect();
    // What `empty` took keeps its copy, before any other is given one. Not so a message that is still where it
    // was taken from (the move was not done), or is back under another place with its Gmail id: it is proven
    // below, and that copy is the one.
    let places: HashSet<(&str, u64, u64)> = source
        .iter()
        .filter(|m| !m.deleted)
        .map(|m| (m.folder.as_str(), m.uidvalidity, m.uid))
        .collect();
    let back: HashSet<(u64, String)> = mapped
        .iter()
        .filter_map(|(m, local)| Some((m.gm_msgid?, hex(&archive.emails[local].sha256))))
        .collect();
    for r in emptied {
        if places.contains(&(r.folder.as_str(), r.uidvalidity, r.uid))
            || r.gm
                .is_some_and(|gm| back.contains(&(gm, r.sha256.clone())))
        {
            continue;
        }
        let owed = free
            .iter_mut()
            .find(|(sha, copies)| hex(sha) == r.sha256 && !copies.is_empty());
        if owed.and_then(|(_, copies)| copies.pop()).is_none() {
            report.lost += 1;
            note(
                &mut report,
                format!(
                    "{} uid {}: taken from the source earlier and no longer at the target",
                    r.folder, r.uid
                ),
            );
        }
    }
    let refused: HashSet<i64> = archive.refused.iter().map(|r| r.local_id).collect();

    let mut proven = Vec::new();
    for (m, local) in mapped {
        let e = &archive.emails[&local];
        let required = need[&e.sha256].values().copied().max().unwrap_or(1).max(1);
        let lasting = have.get(&e.sha256).copied().unwrap_or(0);
        // What the source itself holds in trash or junk belongs there: it stays, without stopping the rest.
        let keys = archive_keys(local);
        let unwanted = !keys.is_empty() && keys.iter().all(|k| bin_key(k));
        if lasting < required
            && unwanted
            && lasting + binned.get(&e.sha256).copied().unwrap_or(0) >= required
        {
            report.binned += 1;
            report.excepted += 1;
            continue;
        }
        if lasting < required {
            if refused.contains(&local) {
                report.refused_by_target += 1;
                let why = archive
                    .refused
                    .iter()
                    .find(|r| r.local_id == local)
                    .map_or("", |r| r.reason.as_str());
                note(
                    &mut report,
                    format!("{} uid {}: the target refused it ({why})", m.folder, m.uid),
                );
            } else {
                report.not_at_target += 1;
                let why = if rewritten(e, target) {
                    report.line_ends += 1;
                    format!(" as it was sent: {}", crate::lines::REASON)
                } else {
                    String::new()
                };
                note(
                    &mut report,
                    format!("{} uid {}: not at the target{why}", m.folder, m.uid),
                );
            }
            continue;
        }
        let copies = free.entry(e.sha256).or_default();
        let placed = copies.iter().position(|t| keys.is_subset(&t.mailboxes));
        let Some(at) = placed.or((!copies.is_empty()).then_some(0)) else {
            *report.stays.entry(SHARED.to_owned()).or_default() += 1;
            report.excepted += 1;
            continue;
        };
        let t = copies.remove(at);
        if !keys.is_empty() && placed.is_none() {
            report.placement_differs += 1;
        }
        report.verified += 1;
        proven.push(Proven {
            folder: m.folder.clone(),
            uidvalidity: m.uidvalidity,
            uid: m.uid,
            size: m.size,
            blob: t.blob.clone(),
            sha256: t.sha256,
        });
    }
    (report, proven)
}

/// Whether the target holds this message as a server that rewrites line ends stores it. That proves nothing.
fn rewritten(e: &Email, target: &[TargetItem]) -> bool {
    e.rewritten
        .is_some_and(|(_, sha)| target.iter().any(|t| t.sha256 == sha))
}

/// The archived messages the engine recorded as refused for their size.
pub(crate) fn refused_for_size(archive: &Archive) -> HashSet<i64> {
    archive
        .refused
        .iter()
        .filter(|r| r.reason == limits::OVER_SIZE)
        .map(|r| r.local_id)
        .collect()
}

/// Takes out of the listing every message that is too big for the target: larger than its limit, or refused
/// by it for its size and not there. Returns how many; they are neither expected nor ever proven.
fn take_too_large(
    source: &mut Vec<SourceMsg>,
    archive: &Archive,
    target: &[TargetItem],
    limit: Option<u64>,
) -> u64 {
    let refused = refused_for_size(archive);
    let held: HashSet<[u8; 32]> = target.iter().map(|t| t.sha256).collect();
    let before = source.len();
    source.retain(|m| {
        if m.deleted {
            return true;
        }
        let local = archive.imap.get(&(m.folder.clone(), m.uidvalidity, m.uid));
        let archived = local.and_then(|l| archive.emails.get(l));
        let over = limit.is_some_and(|max| m.size > max || archived.is_some_and(|e| e.size > max));
        let turned_away = local.is_some_and(|l| refused.contains(l))
            && archived.is_some_and(|e| !held.contains(&e.sha256));
        !(over || turned_away)
    });
    (before - source.len()) as u64
}

/// Lists the source's messages the import reads, with their folder identity.
/// Each is read whole and hashed, up to the size `hash_up_to`.
pub fn list_imap(job: &Job, opts: imap::Options, hash_up_to: u64) -> Result<Vec<SourceMsg>> {
    let s = &job.source;
    let password = job.source_password()?;
    let mut conn = Connection::connect(s.url.as_deref().unwrap_or_default(), opts)?;
    conn.login(
        s.user.as_deref().unwrap_or_default(),
        s.act_as.as_deref(),
        &password,
    )?;
    let result = (|| {
        let plan = survey::plan_imap(&mut conn, s)?;
        let mut out = Vec::new();
        for p in plan.folders.into_iter().filter(|p| p.why_not.is_none()) {
            let sel = conn.examine(&p.folder.name)?;
            let message = |m: &imap::client::Msg, message_id: Option<String>| SourceMsg {
                folder: p.folder.name.clone(),
                uidvalidity: sel.uidvalidity,
                uid: m.uid,
                size: m.size,
                message_id,
                deleted: m.flags.iter().any(|f| f.eq_ignore_ascii_case("\\Deleted")),
                gm_msgid: m.gm_msgid.as_deref().and_then(|v| v.parse().ok()),
                sha256: None,
            };
            let from = out.len();
            let mut held = HashSet::new();
            conn.listing(sel.exists, &mut |m| {
                held.insert(m.uid);
                out.push(message(&m, m.message_id.clone()));
            })?;
            let (_, missing) = survey::whole_folder(
                &mut conn,
                &p.folder.name,
                sel.uidvalidity,
                held,
                &mut |chunk| {
                    for m in chunk {
                        out.push(message(&m, crate::headers::message_id(&m.header)));
                    }
                    Ok(())
                },
            )?;
            if !missing.is_empty() {
                return Err(Error::Source(format!(
                    "the source lists messages of the folder {} that it does not deliver (uid {}): no receipt",
                    crate::utf7::decode(&p.folder.name),
                    imap::client::uid_set(&missing)
                )));
            }
            let mut unread: HashMap<u64, &mut SourceMsg> = out[from..]
                .iter_mut()
                .filter(|m| !m.deleted && m.size <= hash_up_to)
                .map(|m| (m.uid, m))
                .collect();
            let mut wanted: Vec<(u64, u64)> = unread.values().map(|m| (m.uid, m.size)).collect();
            wanted.sort_unstable();
            conn.bodies_of(&wanted, &mut |got| {
                if let (Some(m), Some(body)) = (unread.get_mut(&got.uid), &got.body) {
                    m.sha256 = Some(Sha256::digest(body).into());
                }
                Ok(())
            })?;
            // Not delivered means not known, and what is not known does not count as the same.
            if let Some(m) = unread.values().find(|m| m.sha256.is_none()) {
                return Err(Error::Source(format!(
                    "the source did not deliver the message uid {} of the folder {}: no receipt",
                    m.uid,
                    crate::utf7::decode(&p.folder.name)
                )));
            }
        }
        Ok(out)
    })();
    conn.logout();
    result
}

/// Asks the target for the content hash and mailboxes of every message that could be one of the
/// archive's: a message of another size cannot be, so only the others are hashed.
pub fn read_target(job: &Job, archive: &Archive) -> Result<Vec<TargetItem>> {
    let target = job.target()?;
    let password = job.target_password()?;
    let client = Client::connect(&target.url, &target.user, &password, &target.account)?;
    let mailboxes = client.mailboxes()?;
    let by_id: HashMap<&str, &TargetMailbox> =
        mailboxes.iter().map(|m| (m.id.as_str(), m)).collect();
    // also the size each would have with its line ends rewritten, so that such a copy can be told
    let sizes: HashSet<u64> = archive
        .emails
        .values()
        .flat_map(|e| [Some(e.size), e.rewritten.map(|r| r.0)])
        .flatten()
        .collect();
    let candidates: Vec<_> = client
        .emails()?
        .into_iter()
        .filter(|e| sizes.contains(&e.size))
        .collect();
    let ids: Vec<String> = candidates.iter().map(|e| e.blob_id.clone()).collect();
    let digests = client.digests(&ids)?;
    let bins = bins(&mailboxes);
    let items = candidates
        .into_iter()
        .filter_map(|e| {
            let sha256 = *digests.get(&e.blob_id)?;
            let lasting =
                !e.mailboxes.is_empty() && e.mailboxes.iter().all(|m| !bins.contains(m.as_str()));
            let mailboxes = e
                .mailboxes
                .iter()
                .filter_map(|id| by_id.get(id.as_str()))
                .map(|m| mailbox_key(m.role.as_deref(), &target_path(&by_id, &m.id)))
                .collect();
            Some(TargetItem {
                sha256,
                blob: e.blob_id,
                mailboxes,
                lasting,
            })
        })
        .collect();
    Ok(items)
}

pub fn receipt_path(job: &Job) -> Result<std::path::PathBuf> {
    job.receipt_path()
}

/// The proven messages as the receipt lists them: by source folder and UIDVALIDITY.
fn by_folder(
    proven: Vec<Proven>,
    gm: &HashMap<(String, u64), u64>,
    account: &str,
) -> Vec<receipt::Folder> {
    let mut grouped: BTreeMap<(String, u64), Vec<Proven>> = BTreeMap::new();
    for p in proven {
        grouped
            .entry((p.folder.clone(), p.uidvalidity))
            .or_default()
            .push(p);
    }
    grouped
        .into_iter()
        .map(|((name, uidvalidity), mut proven)| {
            proven.sort_unstable_by_key(|p| p.uid);
            receipt::Folder {
                messages: proven.iter().map(|p| (p.uid, p.size)).collect(),
                gm_msgids: proven
                    .iter()
                    .filter_map(|p| Some((p.uid, *gm.get(&(name.clone(), p.uid))?)))
                    .collect(),
                arrived: proven
                    .into_iter()
                    .map(|p| {
                        let copy = receipt::Arrived {
                            account: account.to_owned(),
                            blob: p.blob,
                            sha256: hex(&p.sha256),
                        };
                        (p.uid, copy)
                    })
                    .collect(),
                name,
                uidvalidity,
            }
        })
        .collect()
}

/// Verifies the job. On success an IMAP source gets a receipt; on any problem a stale receipt is removed.
pub fn run(job: &Job, opts: imap::Options) -> Result<Report> {
    let mut report = checked(job, opts).map_err(|e| e.without(&job.used_forms()))?;
    // they name folders and say what a server answered
    for problem in &mut report.problems {
        *problem = job.redact(std::mem::take(problem));
    }
    Ok(report)
}

fn checked(job: &Job, opts: imap::Options) -> Result<Report> {
    if job.sorting.is_some() && job.source.kind != SourceKind::Jmap {
        return crate::direct::command::verify(job, opts);
    }
    let target = job.target()?;
    if target.tls_pin.is_some() {
        return Err(Error::Config(
            "verify reaches the target with ordinary certificate checks; target.tls_pin is for the copy engine only".into(),
        ));
    }
    let path = receipt_path(job)?;
    // taken before anything is read: what is edited while verify runs must not count as checked
    let fingerprint = job.fingerprint()?;
    // An older receipt does not outlive the start of a new check.
    Receipt::discard(&path)?;
    let archive = Archive::open(&job.archive()?.path)?;
    let mut report;
    let mut folders: Vec<receipt::Folder> = Vec::new();
    let limit = limits::of(job)?.required()?;
    match job.source.kind {
        SourceKind::Jmap => {
            return Err(Error::Config(
                "a jmap source is at the target already: there is no copy to verify".into(),
            ));
        }
        SourceKind::Imap => {
            let mut source = list_imap(job, opts, limit.unwrap_or(u64::MAX))?;
            let target = read_target(job, &archive)?;
            let too_large = take_too_large(&mut source, &archive, &target, limit);
            let gm = source
                .iter()
                .filter_map(|m| Some(((m.folder.clone(), m.uid), m.gm_msgid?)))
                .collect();
            let emptied = journal::records(job)?;
            let (r, proven) = compare(&source, &archive, &target, &emptied);
            report = r;
            report.source = "imap".into();
            report.too_large = too_large;
            folders = by_folder(proven, &gm, &job.target()?.account);
        }
        SourceKind::Takeout | SourceKind::Maildir => {
            report = verify_local(job, &archive, limit)?;
        }
    }
    report.target_limit = limit;
    if report.ok() && job.source.kind == SourceKind::Imap {
        let receipt = Receipt {
            version: receipt::VERSION,
            created: receipt::now(),
            source: receipt::Place::source(&job.source),
            target: receipt::Place {
                url: target.url.clone(),
                who: target.account.clone(),
                act_as: None,
            },
            folders,
            target_limit: limit,
            too_large: report.too_large,
            listed: 0,
            stays: BTreeMap::new(),
            fingerprint: Some(fingerprint),
        };
        receipt.write(&path)?;
        report.receipt = Some(path.display().to_string());
    }
    Ok(report)
}

/// A takeout or maildir source: every message the tree holds is in the archive (by Message-ID and
/// count) and every archived message is at the target. These sources are never emptied, so there is no receipt.
fn verify_local(job: &Job, archive: &Archive, limit: Option<u64>) -> Result<Report> {
    let mut source_ids: Vec<Option<String>> = Vec::new();
    match job.source.kind {
        SourceKind::Takeout => {
            let root = job
                .source
                .path
                .as_deref()
                .unwrap_or(std::path::Path::new("."));
            let mut files = Vec::new();
            survey::walk_tree(root, &mut files)?;
            for p in files.iter().filter(|p| {
                p.extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("mbox"))
            }) {
                let f = std::fs::File::open(p)?;
                crate::mbox::scan(std::io::BufReader::new(f), &mut |m| {
                    source_ids.push(m.message_id.clone())
                })?;
            }
        }
        _ => {
            let root = job
                .source
                .path
                .as_deref()
                .unwrap_or(std::path::Path::new("."));
            for f in crate::maildir::folders(root)? {
                crate::maildir::messages(&f.path, &mut |m| source_ids.push(m.message_id.clone()))?;
            }
        }
    }
    let target = read_target(job, archive)?;
    let mut report = Report {
        source: format!("{:?}", job.source.kind).to_lowercase(),
        expected: source_ids.len() as u64,
        archive_emails: archive.emails.len() as u64,
        target_emails: target.len() as u64,
        ..Report::default()
    };
    let mut archived: HashMap<Option<String>, i64> = HashMap::new();
    for e in archive.emails.values() {
        *archived.entry(e.message_id.clone()).or_default() += 1;
    }
    for id in &source_ids {
        match archived.get_mut(id) {
            Some(n) if *n > 0 => *n -= 1,
            _ => {
                report.not_in_archive += 1;
                note(
                    &mut report,
                    format!("a message with Message-ID {id:?} is not in the archive"),
                );
            }
        }
    }
    let at_target: HashSet<[u8; 32]> = target.iter().map(|t| t.sha256).collect();
    let lasting: HashSet<[u8; 32]> = target
        .iter()
        .filter(|t| t.lasting)
        .map(|t| t.sha256)
        .collect();
    let refused = refused_for_size(archive);
    for (local, e) in &archive.emails {
        let too_big = limit.is_some_and(|max| e.size > max);
        if too_big || (refused.contains(local) && !at_target.contains(&e.sha256)) {
            report.too_large += 1;
            report.expected = report.expected.saturating_sub(1);
        } else if !lasting.contains(&e.sha256)
            && !(at_target.contains(&e.sha256)
                && !e.mailboxes.is_empty()
                && e.mailboxes.iter().all(|m| {
                    let role = archive.mailboxes.get(m).and_then(|x| x.role.as_deref());
                    matches!(role, Some("trash" | "junk"))
                }))
        {
            report.not_at_target += 1;
            let why = if rewritten(e, &target) {
                report.line_ends += 1;
                format!(" as it was sent: {}", crate::lines::REASON)
            } else {
                String::new()
            };
            note(
                &mut report,
                format!("an archived message is not at the target{why}"),
            );
        }
    }
    report.verified = report
        .expected
        .saturating_sub(report.not_in_archive + report.not_at_target.min(report.expected));
    Ok(report)
}

/// What the source lists, told apart: proven, and each reason to stay. The numbers add up.
pub(crate) fn stays(listed: u64, proven: u64, stays: &BTreeMap<String, u64>) -> String {
    use std::fmt::Write;
    let mut s = format!(
        "the source lists {listed}: {proven} proven, {} stay at the source\n",
        listed - proven.min(listed)
    );
    for (why, n) in stays {
        let _ = writeln!(s, "  {n}: {why}");
    }
    s
}

pub fn render(r: &Report) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    if r.receipt.is_some() && r.listed > 0 && r.excepted > 0 {
        let _ = writeln!(
            s,
            "PARTIAL receipt: {} of {} messages the source lists are proven; the others stay at the source",
            r.verified, r.listed
        );
    }
    let _ = writeln!(s, "source: {}", r.source);
    let _ = writeln!(s, "expected at the target: {}", r.expected);
    let _ = writeln!(s, "proven at the target:   {}", r.verified);
    // A sorted run says in one place why each message stays.
    if r.listed > 0 {
        s.push_str(&stays(r.listed, r.verified, &r.stays));
    } else {
        for (why, n) in &r.stays {
            let _ = writeln!(s, "  {n}: {why}");
        }
    }
    // what `stays` names is not said a second time
    let other = |n| if r.listed > 0 { 0 } else { n };
    for (n, label) in [
        (
            r.ignored_deleted,
            "flagged deleted at the source (not imported by design)",
        ),
        (r.not_in_archive, "not in the archive"),
        (
            r.differs_from_archive,
            "archived copy differs from the source",
        ),
        (r.not_at_target, "not at the target"),
        (r.line_ends, &format!("of these: {}", crate::lines::REASON)),
        (r.refused_by_target, "refused by the target"),
        (
            other(r.too_large),
            "larger than the job or the target allows: left at the source, never emptied (not counted above)",
        ),
        (
            r.placement_differs,
            "at the target, in a different mailbox than the archive names",
        ),
        (
            other(r.misplaced),
            "at the target, but not in the folder the table names",
        ),
        (
            other(r.binned),
            "in the trash or spam folder, which empties itself: they stay at the source",
        ),
        (
            other(r.short),
            "at the target, but the source delivered less than the size it lists: they stay at the source",
        ),
        (
            r.surplus,
            "further copies at the target of messages brought: nothing is missing",
        ),
        (
            other(r.flags_differ),
            "keywords changed at the source since they were brought over (run again)",
        ),
        (r.lost, "brought earlier and no longer at the target"),
        (
            other(r.set_aside),
            "in a folder the job leaves out, deleted, or no longer at the source (not counted above)",
        ),
        (
            other(r.left),
            "left at the source by the table (nothing was copied)",
        ),
        (other(r.review), "waiting in review (nothing was copied)"),
    ] {
        if n > 0 {
            let _ = writeln!(s, "  {n}: {label}");
        }
    }
    for p in &r.problems {
        let _ = writeln!(s, "  - {p}");
    }
    match (&r.receipt, r.ok()) {
        (Some(p), _) => {
            let _ = writeln!(s, "verified: receipt written to {p}");
        }
        (None, true) => {
            let _ = writeln!(
                s,
                "verified (no receipt: only an IMAP source can be emptied)"
            );
        }
        (None, false) => {
            let _ = writeln!(
                s,
                "NOT verified: no receipt, and any older receipt was removed"
            );
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::{Email, Mailbox, Refused};

    fn sha(b: u8) -> [u8; 32] {
        [b; 32]
    }

    type EmailRow<'a> = (i64, u64, u8, Option<&'a str>, &'a [i64]);

    /// An archive with INBOX (role inbox) and Receipts, and emails `(local, size, sha, message id, mailboxes)`.
    fn archive(emails: &[EmailRow], imap: &[(&str, u64, u64, i64)]) -> Archive {
        let mut a = Archive::default();
        a.mailboxes.insert(
            1,
            Mailbox {
                name: "INBOX".into(),
                parent: None,
                role: Some("inbox".into()),
            },
        );
        a.mailboxes.insert(
            2,
            Mailbox {
                name: "Receipts".into(),
                parent: None,
                role: None,
            },
        );
        for (id, size, h, mid, boxes) in emails {
            a.emails.insert(
                *id,
                Email {
                    size: *size,
                    sha256: sha(*h),
                    rewritten: None,
                    message_id: mid.map(str::to_owned),
                    mailboxes: boxes.to_vec(),
                },
            );
        }
        for (f, v, u, l) in imap {
            a.imap.insert((f.to_string(), *v, *u), *l);
        }
        a
    }

    fn src(folder: &str, uid: u64, size: u64, mid: Option<&str>) -> SourceMsg {
        SourceMsg {
            folder: folder.into(),
            uidvalidity: 7,
            uid,
            size,
            message_id: mid.map(str::to_owned),
            deleted: false,
            gm_msgid: None,
            sha256: None,
        }
    }

    fn item(h: u8, boxes: &[&str]) -> TargetItem {
        TargetItem {
            blob: format!("b{h}"),
            sha256: sha(h),
            mailboxes: boxes.iter().map(|b| (*b).to_owned()).collect(),
            lasting: !boxes.iter().any(|b| bin_key(b)),
        }
    }

    const INBOX: &str = "role:inbox";
    const RECEIPTS: &str = "path:Receipts";

    #[test]
    fn everything_in_place_is_proven() {
        let a = archive(
            &[(1, 10, 1, Some("a"), &[1]), (2, 20, 2, None, &[2])],
            &[("INBOX", 7, 1, 1), ("Receipts", 7, 4, 2)],
        );
        let s = [src("INBOX", 1, 10, Some("a")), src("Receipts", 4, 20, None)];
        let (r, proven) = compare(
            &s,
            &a,
            &[item(1, &[INBOX]), item(2, &[RECEIPTS]), item(9, &[INBOX])],
            &[],
        );
        assert!(r.ok(), "{r:?}");
        assert_eq!((r.expected, r.verified, r.placement_differs), (2, 2, 0));
        assert_eq!(proven.len(), 2);
    }

    /// The copy a server made by rewriting the line ends proves nothing, and says why.
    #[test]
    fn a_copy_with_rewritten_line_ends_is_no_proof_and_is_named() {
        let mut a = archive(&[(1, 10, 1, Some("a"), &[1])], &[("INBOX", 7, 1, 1)]);
        a.emails.get_mut(&1).unwrap().rewritten = Some((12, sha(2)));
        let (r, proven) = compare(
            &[src("INBOX", 1, 10, Some("a"))],
            &a,
            &[item(2, &[INBOX])],
            &[],
        );
        assert!(!r.ok() && proven.is_empty());
        assert_eq!((r.not_at_target, r.line_ends), (1, 1));
        assert!(render(&r).contains("the server changes its line ends"));
        let (r, _) = compare(
            &[src("INBOX", 1, 10, Some("a"))],
            &a,
            &[item(3, &[INBOX])],
            &[],
        );
        assert_eq!((r.not_at_target, r.line_ends), (1, 0));
    }

    #[test]
    fn a_message_the_target_lacks_is_not_proven() {
        let a = archive(&[(1, 10, 1, Some("a"), &[1])], &[("INBOX", 7, 1, 1)]);
        let (r, proven) = compare(
            &[src("INBOX", 1, 10, Some("a"))],
            &a,
            &[item(2, &[INBOX])],
            &[],
        );
        assert!(!r.ok());
        assert_eq!((r.not_at_target, r.verified), (1, 0));
        assert!(proven.is_empty());
    }

    #[test]
    fn a_message_the_archive_lacks_or_holds_differently_is_not_proven() {
        let a = archive(&[(1, 10, 1, Some("a"), &[1])], &[("INBOX", 7, 1, 1)]);
        let t = [item(1, &[INBOX])];
        let (r, _) = compare(&[src("INBOX", 2, 10, Some("a"))], &a, &t, &[]);
        assert_eq!(r.not_in_archive, 1);
        let (r, _) = compare(&[src("INBOX", 1, 11, Some("a"))], &a, &t, &[]);
        assert_eq!(r.differs_from_archive, 1, "another size");
        let (r, _) = compare(&[src("INBOX", 1, 10, Some("other"))], &a, &t, &[]);
        assert_eq!(r.differs_from_archive, 1, "another Message-ID");
        let mut other_validity = src("INBOX", 1, 10, Some("a"));
        other_validity.uidvalidity = 8;
        let (r, _) = compare(&[other_validity], &a, &t, &[]);
        assert_eq!(
            r.not_in_archive, 1,
            "the folder was renumbered: the UID means another message"
        );
    }

    #[test]
    fn mail_flagged_deleted_at_the_source_is_not_expected() {
        let a = archive(&[], &[]);
        let mut gone = src("INBOX", 1, 10, None);
        gone.deleted = true;
        let (r, _) = compare(&[gone], &a, &[], &[]);
        assert!(r.ok(), "{r:?}");
        assert_eq!((r.expected, r.ignored_deleted), (0, 1));
    }

    #[test]
    fn two_copies_in_one_folder_need_two_copies_at_the_target() {
        let a = archive(
            &[(1, 10, 1, Some("a"), &[1]), (2, 10, 1, Some("a"), &[1])],
            &[("INBOX", 7, 1, 1), ("INBOX", 7, 2, 2)],
        );
        let s = [
            src("INBOX", 1, 10, Some("a")),
            src("INBOX", 2, 10, Some("a")),
        ];
        let (r, _) = compare(&s, &a, &[item(1, &[INBOX])], &[]);
        assert_eq!(
            r.not_at_target, 2,
            "one copy at the target cannot stand for two"
        );
        let second = TargetItem {
            blob: "b1b".into(),
            ..item(1, &[INBOX])
        };
        let (r, proven) = compare(&s, &a, &[item(1, &[INBOX]), second], &[]);
        assert!(r.ok(), "{r:?}");
        assert_ne!(proven[0].blob, proven[1].blob);
    }

    #[test]
    fn one_message_in_two_mailboxes_proves_one_of_the_two_source_messages() {
        let a = archive(
            &[(1, 10, 1, Some("a"), &[1]), (2, 10, 1, Some("a"), &[2])],
            &[("INBOX", 7, 1, 1), ("Receipts", 7, 5, 2)],
        );
        let s = [
            src("INBOX", 1, 10, Some("a")),
            src("Receipts", 5, 10, Some("a")),
        ];
        let (r, proven) = compare(&s, &a, &[item(1, &[INBOX, RECEIPTS])], &[]);
        assert!(r.ok(), "{r:?}");
        assert_eq!((r.verified, r.excepted, proven.len()), (1, 1, 1));
        assert_eq!(r.placement_differs, 0);
    }

    #[test]
    fn content_in_the_wrong_mailbox_is_proven_but_reported() {
        let a = archive(&[(1, 10, 1, Some("a"), &[2])], &[("Receipts", 7, 1, 1)]);
        let (r, proven) = compare(
            &[src("Receipts", 1, 10, Some("a"))],
            &a,
            &[item(1, &[INBOX])],
            &[],
        );
        assert!(r.ok(), "{r:?}");
        assert_eq!((r.verified, r.placement_differs), (1, 1));
        assert_eq!(proven.len(), 1);
    }

    #[test]
    fn a_message_the_target_refused_says_so() {
        let mut a = archive(&[(1, 30_000_000, 1, None, &[1])], &[("INBOX", 7, 1, 1)]);
        a.refused.push(Refused {
            local_id: 1,
            reason: "overSize".into(),
        });
        let (r, _) = compare(&[src("INBOX", 1, 30_000_000, None)], &a, &[], &[]);
        assert_eq!((r.refused_by_target, r.not_at_target), (1, 0));
        assert!(r.problems[0].contains("overSize"), "{:?}", r.problems);
    }

    #[test]
    fn a_copy_in_the_trash_or_junk_is_no_proof() {
        let a = archive(&[(1, 10, 1, Some("a"), &[1])], &[("INBOX", 7, 1, 1)]);
        for bin in ["role:trash", "role:junk"] {
            let (r, proven) = compare(
                &[src("INBOX", 1, 10, Some("a"))],
                &a,
                &[item(1, &[bin])],
                &[],
            );
            assert!(!r.ok() && proven.is_empty(), "{r:?}");
        }
    }

    #[test]
    fn the_report_names_its_problems_in_words() {
        let a = archive(&[], &[]);
        let (r, _) = compare(&[src("INBOX", 1, 10, None)], &a, &[], &[]);
        let text = render(&r);
        assert!(
            text.contains("not in the archive") && text.contains("NOT verified"),
            "{text}"
        );
    }
}
