// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! Getting messages out of the stores a mail program left behind (Apple Mail's `.emlx` files, an Outlook for Mac
//! `.olm` archive, a tree of `.eml` files) into formats any tool reads: one `.eml` file per message, one mbox
//! file, and a `manifest.sha256` that `sha256sum -c` checks.
//!
//! Nothing is read through a mail server and nothing at the input is changed. A message that the store holds as
//! complete RFC 822 text is written byte for byte, never parsed and serialised again. Every source hands its
//! messages to one [`Sink`], so the filter by domain, the file names, the mbox and the manifest are the same
//! for all of them.

pub mod apple;
pub mod eml;
pub mod olm;
pub mod outlook_mac;
pub mod pst;

use crate::error::{Error, Result};
use crate::{headers, mbox, stage};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

/// The address headers the domain filter looks at.
const ADDRESS_HEADERS: [&str; 7] = [
    "from",
    "to",
    "cc",
    "bcc",
    "reply-to",
    "sender",
    "return-path",
];

/// The most unreadable inputs a report names; the count is always complete.
const MAX_NAMED_ERRORS: usize = 50;

#[derive(Debug, Clone)]
pub struct Options {
    /// Keep only messages with an address of one of these domains in an address header. Empty keeps everything.
    pub domains: Vec<String>,
    /// The file name of the mbox inside the output directory.
    pub mbox_name: String,
}

/// One message as a source found it.
pub struct Item {
    /// Where in the source it lives (a folder, an account); counted in the report.
    pub folder: String,
    /// A name for the message, used in the name of its `.eml` file.
    pub name: String,
    /// The message, complete.
    pub raw: Vec<u8>,
}

/// One copied file that is not a message: a body without headers, or an attachment.
#[derive(Debug, Serialize)]
pub struct ExtraFile {
    /// Where the file lives in the source (a path relative to the profile).
    pub source: String,
    /// Where it was stored, relative to the output directory.
    pub stored_as: String,
    pub sha256: String,
    pub size: u64,
    /// The file name suffix (`.pdf`, `.txt`), or an empty string when there is none.
    pub suffix: String,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub scanned: u64,
    pub kept: u64,
    /// Messages the domain filter left out.
    pub filtered_out: u64,
    /// Inputs that could not be read as a message.
    pub unreadable: u64,
    /// The first of them, by name (never their content).
    pub unreadable_names: Vec<String>,
    pub by_folder: BTreeMap<String, u64>,
    pub eml_dir: PathBuf,
    pub mbox: PathBuf,
    pub manifest: PathBuf,
    /// Bodies without headers, copied as they are (Outlook for Mac cache).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bodies: Vec<ExtraFile>,
    /// Attachments copied as they are (Outlook for Mac cache).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<ExtraFile>,
    /// Attachments of rebuilt messages that could not be read (`Folder/3: name`); they are in
    /// their message as a text part saying so. Counted separately, like unreadable messages.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments_unreadable: Vec<String>,
    /// Kept messages that the mail program had downloaded only in part (Apple Mail).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub partial: u64,
    /// Those of them in which nothing is marked as missing and nothing looks missing.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub partial_looks_whole: u64,
    /// What is odd in partial messages without being a proven gap, such as a part that is empty but not marked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub partial_notes: Vec<String>,
}

impl Report {
    pub fn render(&self, filters: &[String]) -> String {
        let mut out = format!(
            "scanned:    {}\nkept:       {}\nfiltered:   {}\nunreadable: {}\nfilter:     {}\nmbox:       {}\neml files:  {}\nmanifest:   {}\n",
            self.scanned,
            self.kept,
            self.filtered_out,
            self.unreadable,
            if filters.is_empty() {
                "(none)".to_owned()
            } else {
                filters.join(", ")
            },
            self.mbox.display(),
            self.eml_dir.display(),
            self.manifest.display()
        );
        if !self.bodies.is_empty() {
            out.push_str(&format!("bodies:     {}\n", self.bodies.len()));
        }
        if !self.attachments.is_empty() {
            out.push_str(&format!("attachments: {}\n", self.attachments.len()));
        }
        if self.partial > 0 {
            out.push_str(&format!(
                "partly downloaded: {} (of these {} appear whole)\n",
                self.partial, self.partial_looks_whole
            ));
            for note in &self.partial_notes {
                out.push_str(&format!("  note: {note}\n"));
            }
        }
        if !self.attachments_unreadable.is_empty() {
            out.push_str(&format!(
                "attachment or structure errors: {}\n",
                self.attachments_unreadable.len()
            ));
            for what in &self.attachments_unreadable {
                out.push_str(&format!("  {what}\n"));
            }
        }
        if !self.by_folder.is_empty() {
            out.push_str("\nmessages per folder:\n");
            let mut rows: Vec<_> = self.by_folder.iter().collect();
            rows.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
            for (name, n) in rows {
                out.push_str(&format!("  {n:6}  {name}\n"));
            }
        }
        if !self.unreadable_names.is_empty() {
            out.push_str("\nunreadable:\n");
            for n in &self.unreadable_names {
                out.push_str(&format!("  {n}\n"));
            }
            if self.unreadable as usize > self.unreadable_names.len() {
                out.push_str(&format!(
                    "  ... and {} more\n",
                    self.unreadable as usize - self.unreadable_names.len()
                ));
            }
        }
        out
    }
}

/// Where the messages of every source end up.
pub struct Sink {
    domains: Vec<String>,
    eml_dir: PathBuf,
    mbox_path: PathBuf,
    manifest_path: PathBuf,
    attachments_path: PathBuf,
    mbox: BufWriter<fs::File>,
    manifest: Vec<(String, String)>,
    used: HashSet<String>,
    report: Report,
}

/// What became of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offered {
    Kept,
    FilteredOut,
    /// It does not look like one; it is counted as unreadable.
    NoMessage,
}

impl Sink {
    /// Prepares the output directory. It must be new or empty: a rerun into a used directory is refused rather
    /// than mixed with what is there.
    pub fn create(out: &Path, opts: &Options) -> Result<Sink> {
        let name = Path::new(&opts.mbox_name);
        if opts.mbox_name.is_empty()
            || name.components().count() != 1
            || RESERVED.contains(&opts.mbox_name.as_str())
        {
            return Err(Error::Config(format!(
                "the mbox name {:?} must be a plain file name",
                opts.mbox_name
            )));
        }
        let domains: Vec<String> = opts
            .domains
            .iter()
            .map(|d| d.trim().trim_start_matches('@').to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        fs::create_dir_all(out)?;
        let eml_dir = out.join("eml");
        let mbox_path = out.join(&opts.mbox_name);
        let manifest_path = out.join("manifest.sha256");
        let attachments_path = out.join("attachments.jsonl");
        // Anything at the place of a file, a link too; and a link at the place of a directory,
        // because it would lead the output elsewhere.
        let taken = |p: &Path| fs::symlink_metadata(p).is_ok();
        let used = |p: &Path| non_empty(p) || (taken(p) && !is_real_dir(p));
        if taken(&mbox_path)
            || taken(&manifest_path)
            || taken(&attachments_path)
            || used(&eml_dir)
            || used(&out.join("bodies"))
            || used(&out.join("attachments"))
        {
            return Err(Error::Refused(format!(
                "{} already holds output of an earlier run; use a new directory",
                out.display()
            )));
        }
        fs::create_dir_all(&eml_dir)?;
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&mbox_path)?;
        Ok(Sink {
            domains,
            eml_dir: eml_dir.clone(),
            mbox_path: mbox_path.clone(),
            manifest_path: manifest_path.clone(),
            attachments_path,
            mbox: BufWriter::new(file),
            manifest: Vec::new(),
            used: HashSet::new(),
            report: Report {
                scanned: 0,
                kept: 0,
                filtered_out: 0,
                unreadable: 0,
                unreadable_names: Vec::new(),
                by_folder: BTreeMap::new(),
                eml_dir,
                mbox: mbox_path,
                manifest: manifest_path,
                bodies: Vec::new(),
                attachments: Vec::new(),
                attachments_unreadable: Vec::new(),
                partial: 0,
                partial_looks_whole: 0,
                partial_notes: Vec::new(),
            },
        })
    }

    /// Notes an input that could not be read; `what` names it (a path inside the source), never its content.
    pub fn unreadable(&mut self, what: impl Into<String>) {
        self.report.scanned += 1;
        self.report.unreadable += 1;
        if self.report.unreadable_names.len() < MAX_NAMED_ERRORS {
            self.report.unreadable_names.push(what.into());
        }
    }

    /// Counts a kept message that was only partly downloaded; `looks_whole` when nothing in it is marked as taken
    /// out, every part has content and every multipart is closed.
    pub fn note_partial(&mut self, looks_whole: bool) {
        self.report.partial += 1;
        self.report.partial_looks_whole += u64::from(looks_whole);
    }

    /// Notes something odd in a partial message that is not a proven gap.
    pub fn note_on_partial(&mut self, what: String) {
        self.report.partial_notes.push(what);
    }

    /// Notes an attachment of a rebuilt message that could not be read. Like an unreadable
    /// message it is named in the report and ends the run with exit 1 (see `main`).
    pub fn note_attachment_unreadable(&mut self, what: impl Into<String>) {
        if self.report.attachments_unreadable.len() < MAX_NAMED_ERRORS {
            self.report.attachments_unreadable.push(what.into());
        } else {
            // The count still has to be right when the names are capped; keep one marker per
            // further attachment so the length stays the count.
            self.report.attachments_unreadable.push(what.into());
        }
    }

    /// Takes one message: filters it, then writes its `.eml` file, its place in the mbox and its manifest line.
    pub fn offer(&mut self, item: Item) -> Result<Offered> {
        if !looks_like_message(&item.raw) {
            self.unreadable(format!("{}/{}", item.folder, item.name));
            return Ok(Offered::NoMessage);
        }
        self.report.scanned += 1;
        if !self.domains.is_empty() && !mentions_domain(&item.raw, &self.domains) {
            self.report.filtered_out += 1;
            return Ok(Offered::FilteredOut);
        }
        let file = self.unique_name(&item.folder, &item.name);
        let path = self.eml_dir.join(&file);
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .and_then(|mut f| f.write_all(&item.raw))
            .map_err(|e| Error::Io(format!("{}: {e}", path.display())))?;
        mbox::write_message(&mut self.mbox, &item.raw)?;
        self.manifest
            .push((stage::sha256(&item.raw), format!("eml/{file}")));
        self.report.kept += 1;
        *self.report.by_folder.entry(item.folder).or_insert(0) += 1;
        Ok(Offered::Kept)
    }

    /// The domain filter, in the form this sink keeps it (lowercase, without a leading `@`).
    pub fn domains(&self) -> &[String] {
        &self.domains
    }

    /// Takes one body without headers: an HTML fragment copied byte for byte into `bodies/`.
    /// The name is made unique like message names, so two bodies whose names become equal after
    /// [`safe_name`] never stop the run. A copy that fails halfway leaves no partial file and is
    /// reported as unreadable. `source` names the file in the source, for the report.
    pub fn offer_body(&mut self, source: &str, stored_as: &str, raw: &[u8]) -> Result<()> {
        let name = self.unique_extra(stored_as);
        let dir = self.out_dir().join("bodies");
        fs::create_dir_all(&dir)?;
        let path = dir.join(&name);
        let opened = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .and_then(|mut f| f.write_all(raw));
        if let Err(e) = opened {
            let _ = fs::remove_file(&path);
            self.unreadable(source.to_owned());
            return Err(Error::Io(format!("{}: {e}", path.display())));
        }
        let hash = stage::sha256(raw);
        self.manifest.push((hash.clone(), format!("bodies/{name}")));
        self.report.bodies.push(ExtraFile {
            source: source.to_owned(),
            stored_as: format!("bodies/{name}"),
            sha256: hash,
            size: raw.len() as u64,
            suffix: suffix_of(&name),
        });
        Ok(())
    }

    /// Copies one attachment file, streaming it so that no whole attachment is held in memory.
    /// It lands in `attachments/` under `stored_as`, made unique the same way message names are.
    /// Returns the name it was stored as, relative to the output directory.
    pub fn offer_attachment(
        &mut self,
        source_path: &Path,
        source: &str,
        wanted: &str,
    ) -> Result<u64> {
        let name = self.unique_extra(wanted);
        let dir = self.out_dir().join("attachments");
        fs::create_dir_all(&dir)?;
        let path = dir.join(&name);
        let (hash, size) = copy_streaming(source_path, &path)?;
        self.manifest
            .push((hash.clone(), format!("attachments/{name}")));
        let stored_as = format!("attachments/{name}");
        self.report.attachments.push(ExtraFile {
            source: source.to_owned(),
            stored_as,
            sha256: hash,
            size,
            suffix: suffix_of(&name),
        });
        Ok(size)
    }

    /// Writes the manifest and closes the files.
    pub fn finish(mut self) -> Result<Report> {
        self.mbox.flush()?;
        let mut text = String::new();
        for (hash, file) in &self.manifest {
            text.push_str(&format!("{hash}  {file}\n"));
        }
        write_new(&self.manifest_path, text.as_bytes())?;
        if !self.report.attachments.is_empty() {
            let mut jsonl = String::new();
            for a in &self.report.attachments {
                jsonl.push_str(&serde_json::to_string(a).map_err(|e| Error::Io(e.to_string()))?);
                jsonl.push('\n');
            }
            write_new(&self.attachments_path, jsonl.as_bytes())?;
        }
        let _ = &self.mbox_path;
        Ok(self.report)
    }

    fn out_dir(&self) -> PathBuf {
        self.manifest_path
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_default()
    }

    /// A unique extra name: `-2`, `-3` go before the suffix (`a-2.pdf`), not after it. The
    /// base is cut at 180 bytes first, the suffix kept whole, so a cut name still ends in it.
    fn unique_extra(&mut self, wanted: &str) -> String {
        let (stem, suffix) = wanted
            .rsplit_once('.')
            .filter(|(head, tail)| {
                !head.is_empty()
                    && !tail.is_empty()
                    && tail.len() <= 12
                    && tail.chars().all(|c| c.is_ascii_alphanumeric())
            })
            .map_or((wanted, ""), |(head, tail)| (head, tail));
        let suffix = if suffix.is_empty() {
            String::new()
        } else {
            format!(".{suffix}")
        };
        let mut base = stem.to_owned();
        let room = 180usize.saturating_sub(suffix.len());
        if base.len() > room {
            base.truncate(room);
            while !base.is_char_boundary(base.len()) {
                base.pop();
            }
        }
        let mut candidate = format!("{base}{suffix}");
        let mut n = 1;
        while !self
            .used
            .insert(format!("extra:{candidate}").to_ascii_lowercase())
        {
            n += 1;
            candidate = format!("{base}-{n}{suffix}");
        }
        candidate
    }

    fn unique_name(&mut self, folder: &str, name: &str) -> String {
        let mut base = if folder == "." || folder.is_empty() {
            sanitize(name)
        } else {
            sanitize(&format!("{folder}__{name}"))
        };
        if base.len() > 180 {
            base.truncate(180);
        }
        let mut candidate = format!("{base}.eml");
        let mut n = 1;
        while !self.used.insert(candidate.to_ascii_lowercase()) {
            n += 1;
            candidate = format!("{base}-{n}.eml");
        }
        candidate
    }
}

/// The names the output uses itself; the mbox cannot have one of them.
const RESERVED: [&str; 5] = [
    "manifest.sha256",
    "attachments.jsonl",
    "eml",
    "bodies",
    "attachments",
];

fn is_zero(n: &u64) -> bool {
    *n == 0
}

fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .and_then(|mut f| f.write_all(bytes))
        .map_err(|e| Error::Io(format!("{}: {e}", path.display())))
}

fn non_empty(dir: &Path) -> bool {
    fs::read_dir(dir).is_ok_and(|mut d| d.next().is_some())
}

/// A plain file name made safe the way message names are, with `/` becoming `__` so a path stays readable.
/// The result never contains a separator and never starts with a dot.
pub fn safe_name(text: &str) -> String {
    sanitize(text)
}

/// The suffix of a stored name (`.pdf`), or an empty string when there is none.
fn suffix_of(name: &str) -> String {
    name.rsplit_once('.')
        .filter(|(head, tail)| {
            !head.is_empty()
                && !tail.is_empty()
                && tail.len() <= 12
                && tail.chars().all(|c| c.is_ascii_alphanumeric())
        })
        .map_or_else(String::new, |(_, tail)| format!(".{tail}"))
}

/// Copies a file in chunks, hashing as it goes; the destination must not exist. A copy that
/// fails halfway removes its partial file before the error is returned.
fn copy_streaming(source: &Path, target: &Path) -> Result<(String, u64)> {
    let mut input = BufReader::new(
        fs::File::open(source).map_err(|e| Error::Io(format!("{}: {e}", source.display())))?,
    );
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(target)
        .map_err(|e| Error::Io(format!("{}: {e}", target.display())))?;
    let mut hasher = Sha256::new();
    let mut size: u64 = 0;
    let mut buf = [0u8; 64 * 1024];
    let result: Result<()> = loop {
        let n = match input.read(&mut buf) {
            Ok(n) => n,
            Err(e) => {
                drop(output);
                let _ = fs::remove_file(target);
                return Err(Error::Io(format!("{}: {e}", source.display())));
            }
        };
        if n == 0 {
            break Ok(());
        }
        if let Err(e) = output.write_all(&buf[..n]) {
            drop(output);
            let _ = fs::remove_file(target);
            return Err(Error::Io(format!("{}: {e}", target.display())));
        }
        hasher.update(&buf[..n]);
        size += n as u64;
    };
    let _ = result;
    let hash: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok((hash, size))
}

/// A file name made of letters, digits, `.`, `_` and `-` only; `/` becomes `__` so a folder path stays readable.
fn sanitize(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '/' => out.push_str("__"),
            c if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') => out.push(c),
            _ => out.push('_'),
        }
    }
    let trimmed = out.trim_start_matches('.');
    if trimmed.is_empty() {
        "message".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Whether the first line of the text is a header line (`Name: value`), which every message starts with.
pub fn looks_like_message(raw: &[u8]) -> bool {
    let first = raw.split(|b| *b == b'\n').next().unwrap_or(&[]);
    match first.iter().position(|b| *b == b':') {
        Some(colon) if colon > 0 => first[..colon]
            .iter()
            .all(|b| (0x21..=0x7e).contains(b) && *b != b':'),
        _ => false,
    }
}

/// Whether an address header of the message names an address of one of the domains (exact match, lowercase).
pub fn mentions_domain(raw: &[u8], domains: &[String]) -> bool {
    ADDRESS_HEADERS.iter().any(|name| {
        headers::values(raw, name).iter().any(|value| {
            headers::addresses(value)
                .iter()
                .any(|a| domains.iter().any(|d| headers::domain(a) == d))
        })
    })
}

/// Refuses an output directory inside the input: the source must stay as it is, and the output would be read as input.
/// Both paths are resolved first; of an output that does not exist yet, the part that exists.
pub fn refuse_output_inside(input: &Path, out: &Path) -> Result<()> {
    let Ok(input) = input.canonicalize() else {
        return Ok(()); // the extraction itself says what is wrong with it
    };
    let out = std::path::absolute(out)?;
    let existing = out
        .ancestors()
        .find_map(|a| Some((a, a.canonicalize().ok()?)));
    // Where `..` leads from a directory that does not exist yet cannot be told.
    let unclear = existing.as_ref().is_some_and(|(a, _)| {
        out.strip_prefix(a)
            .is_ok_and(|rest| rest.components().any(|c| c.as_os_str() == ".."))
    });
    if unclear || existing.is_some_and(|(_, e)| e.starts_with(&input)) {
        return Err(Error::Config(format!(
            "the output {} is, or may be, inside the input; the source is never written to",
            out.display()
        )));
    }
    Ok(())
}

/// Every regular file under `root`, in name order; a symbolic link is never followed. Directories that cannot be
/// read to the end, and entries whose kind is unknown, are returned as the second list.
pub fn walk(root: &Path) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut files = Vec::new();
    let mut bad = Vec::new();
    let mut stack = vec![root.to_owned()];
    while let Some(dir) = stack.pop() {
        let Ok(read) = fs::read_dir(&dir) else {
            bad.push(dir);
            continue;
        };
        for entry in read {
            let Ok(entry) = entry else {
                bad.push(dir.clone());
                continue;
            };
            match entry.file_type() {
                Ok(t) if t.is_dir() => stack.push(entry.path()),
                Ok(t) if t.is_file() => files.push(entry.path()),
                Ok(_) => {}
                Err(_) => bad.push(entry.path()),
            }
        }
    }
    files.sort();
    bad.sort();
    bad.dedup();
    (files, bad)
}

/// `path` relative to `root`, with `/` between the parts.
pub fn relative(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

/// Notes the directories a walk could not read.
pub fn note_bad_dirs(sink: &mut Sink, root: &Path, bad: &[PathBuf]) {
    for dir in bad {
        sink.unreadable(format!("{}/", relative(root, dir)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn the_output_never_leaves_its_directory_and_its_own_names_are_reserved() {
        let base = std::env::temp_dir().join(format!("cmli-sink-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let elsewhere = base.join("elsewhere");
        fs::create_dir_all(&elsewhere).unwrap();
        let options = |mbox: &str| Options {
            domains: Vec::new(),
            mbox_name: mbox.to_owned(),
        };
        for name in RESERVED {
            assert!(
                Sink::create(&base.join("names"), &options(name)).is_err(),
                "{name}"
            );
        }
        for name in RESERVED.into_iter().chain(["extracted.mbox"]) {
            let out = base.join(format!("out-{name}"));
            fs::create_dir_all(&out).unwrap();
            // To a directory for the directories, dangling for the files.
            let target = if name.contains('.') {
                elsewhere.join("new")
            } else {
                elsewhere.clone()
            };
            std::os::unix::fs::symlink(target, out.join(name)).unwrap();
            assert!(
                Sink::create(&out, &options("extracted.mbox")).is_err(),
                "{name}"
            );
        }
        assert!(!non_empty(&elsewhere));
        fs::remove_dir_all(&base).unwrap();
    }

    fn sink(dir: &Path) -> Sink {
        Sink::create(
            dir,
            &Options {
                domains: Vec::new(),
                mbox_name: "extracted.mbox".to_owned(),
            },
        )
        .unwrap()
    }

    #[test]
    fn a_body_whose_name_collides_after_sanitizing_is_made_unique() {
        let dir = std::env::temp_dir().join(format!("cmli-sink-body-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut s = sink(&dir);
        s.offer_body("src/a b.dat", "body.html", b"<p>one</p>")
            .unwrap();
        s.offer_body("src/a_b.dat", "body.html", b"<p>two</p>")
            .unwrap();
        let names: Vec<String> = fs::read_dir(dir.join("bodies"))
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(names.contains(&"body.html".to_owned()), "{names:?}");
        assert!(names.contains(&"body-2.html".to_owned()), "{names:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_unique_number_goes_before_the_suffix_even_after_a_cut() {
        let dir = std::env::temp_dir().join(format!("cmli-sink-attach-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut s = sink(&dir);
        assert_eq!(s.unique_extra("a.pdf"), "a.pdf");
        assert_eq!(s.unique_extra("a.pdf"), "a-2.pdf");
        assert_eq!(s.unique_extra("a.pdf"), "a-3.pdf");
        assert_eq!(s.unique_extra("noext"), "noext");
        assert_eq!(s.unique_extra("noext"), "noext-2");
        let long = format!("{}.pdf", "x".repeat(200));
        let first = s.unique_extra(&long);
        assert_eq!(first.len(), 180, "{first}");
        assert!(first.ends_with(".pdf"), "{first}");
        let second = s.unique_extra(&long);
        assert!(second.ends_with("-2.pdf"), "{second}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_copy_that_fails_halfway_leaves_no_partial_file() {
        let dir = std::env::temp_dir().join(format!("cmli-sink-copy-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let target = dir.join("partial.bin");
        fs::create_dir_all(&dir).unwrap();
        // a directory as the source opens but fails on read, after the target was created:
        // the copy helper must remove that partial file
        let source_dir = dir.join("srcdir");
        fs::create_dir_all(&source_dir).unwrap();
        assert!(copy_streaming(&source_dir, &target).is_err());
        assert!(!target.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_text_report_prints_bodies_and_attachments_only_when_there_are_any() {
        let dir = std::env::temp_dir().join(format!("cmli-sink-report-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let s = sink(&dir);
        let report = s.finish().unwrap();
        let rendered = report.render(&[]);
        assert!(!rendered.contains("bodies:"), "{rendered}");
        assert!(!rendered.contains("attachments:"), "{rendered}");
        assert!(!rendered.contains("attachments unreadable"), "{rendered}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unreadable_attachment_is_named_with_its_folder_and_row() {
        let dir = std::env::temp_dir().join(format!("cmli-sink-note-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut s = sink(&dir);
        s.note_attachment_unreadable("Inbox/3: broken.pdf".to_owned());
        let report = s.finish().unwrap();
        assert_eq!(report.attachments_unreadable, ["Inbox/3: broken.pdf"]);
        let json = serde_json::to_string(&report).unwrap();
        assert!(json.contains("\"attachments_unreadable\""), "{json}");
        let _ = fs::remove_dir_all(&dir);
    }
}
