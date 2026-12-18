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

use crate::error::{Error, Result};
use crate::{headers, mbox, stage};
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{BufWriter, Write};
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
    mbox: BufWriter<fs::File>,
    manifest: Vec<(String, String)>,
    used: HashSet<String>,
    report: Report,
}

impl Sink {
    /// Prepares the output directory. It must be new or empty: a rerun into a used directory is refused rather
    /// than mixed with what is there.
    pub fn create(out: &Path, opts: &Options) -> Result<Sink> {
        let name = Path::new(&opts.mbox_name);
        if opts.mbox_name.is_empty()
            || name.components().count() != 1
            || opts.mbox_name == "manifest.sha256"
            || opts.mbox_name == "eml"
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
        if mbox_path.exists() || manifest_path.exists() || non_empty(&eml_dir) {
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

    /// Takes one message: filters it, then writes its `.eml` file, its place in the mbox and its manifest line.
    pub fn offer(&mut self, item: Item) -> Result<()> {
        if !looks_like_message(&item.raw) {
            self.unreadable(format!("{}/{}", item.folder, item.name));
            return Ok(());
        }
        self.report.scanned += 1;
        if !self.domains.is_empty() && !mentions_domain(&item.raw, &self.domains) {
            self.report.filtered_out += 1;
            return Ok(());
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
        Ok(())
    }

    /// Writes the manifest and closes the files.
    pub fn finish(mut self) -> Result<Report> {
        self.mbox.flush()?;
        let mut text = String::new();
        for (hash, file) in &self.manifest {
            text.push_str(&format!("{hash}  {file}\n"));
        }
        fs::write(&self.manifest_path, text)?;
        let _ = &self.mbox_path;
        Ok(self.report)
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

fn non_empty(dir: &Path) -> bool {
    fs::read_dir(dir).is_ok_and(|mut d| d.next().is_some())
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

/// Every regular file under `root`, in name order; a symbolic link is never followed. Directories that cannot be
/// read are returned by name.
pub fn walk(root: &Path) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut files = Vec::new();
    let mut bad = Vec::new();
    let mut stack = vec![root.to_owned()];
    while let Some(dir) = stack.pop() {
        let Ok(read) = fs::read_dir(&dir) else {
            bad.push(dir);
            continue;
        };
        for entry in read.filter_map(std::result::Result::ok) {
            match entry.file_type() {
                Ok(t) if t.is_dir() => stack.push(entry.path()),
                Ok(t) if t.is_file() => files.push(entry.path()),
                _ => {}
            }
        }
    }
    files.sort();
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
