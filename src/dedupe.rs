// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! Merging several mbox files into one without repeats. A message is a repeat of an earlier one when it has the
//! same Message-ID; a message without one is a repeat when its sender, date, subject and the first 2000 bytes of
//! its body (raw, as stored) are the same. The first copy found wins, inputs in the order given.

use crate::error::{Error, Result};
use crate::{headers, mbox, stage};
use serde::Serialize;
use std::collections::HashSet;
use std::fs;
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

/// How much of a body counts when a message has no Message-ID.
const BODY_BYTES: usize = 2000;

#[derive(Debug, Serialize)]
pub struct InputCount {
    pub path: PathBuf,
    pub total: u64,
    /// Messages this input added: the ones no earlier input held.
    pub kept: u64,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub out: PathBuf,
    pub unique: u64,
    pub inputs: Vec<InputCount>,
}

impl Report {
    pub fn render(&self) -> String {
        let mut out = format!(
            "output: {}  (unique messages: {})\n",
            self.out.display(),
            self.unique
        );
        for i in &self.inputs {
            out.push_str(&format!(
                "  {:6} new / {:6} total from {}\n",
                i.kept,
                i.total,
                i.path.display()
            ));
        }
        out
    }
}

/// What makes two messages the same message.
pub fn fingerprint(raw: &[u8]) -> String {
    if let Some(id) = headers::message_id(raw) {
        return format!("id:{id}");
    }
    let first = |name: &str| {
        headers::values(raw, name)
            .into_iter()
            .next()
            .unwrap_or_default()
    };
    let body_start = ["\r\n\r\n", "\n\n"]
        .iter()
        .filter_map(|sep| {
            raw.windows(sep.len())
                .position(|w| w == sep.as_bytes())
                .map(|p| p + sep.len())
        })
        .min()
        .unwrap_or(raw.len());
    let body: Vec<u8> = raw[body_start..]
        .iter()
        .copied()
        .filter(|b| *b != b'\r')
        .take(BODY_BYTES)
        .collect();
    let mut key = format!("{}|{}|{}|", first("from"), first("date"), first("subject")).into_bytes();
    key.extend_from_slice(&body);
    format!("sha256:{}", stage::sha256(&key))
}

/// Writes the unique messages of the inputs into `out`, which must not exist.
pub fn run(out: &Path, inputs: &[PathBuf]) -> Result<Report> {
    if inputs.is_empty() {
        return Err(Error::Config("name at least one mbox file to read".into()));
    }
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(out)
        .map_err(|e| Error::Io(format!("{}: {e}", out.display())))?;
    match merge(file, inputs) {
        Ok((unique, counts)) => Ok(Report {
            out: out.to_owned(),
            unique,
            inputs: counts,
        }),
        Err(e) => {
            let _ = fs::remove_file(out);
            Err(e)
        }
    }
}

fn merge(file: fs::File, inputs: &[PathBuf]) -> Result<(u64, Vec<InputCount>)> {
    let mut w = BufWriter::new(file);
    let mut seen: HashSet<String> = HashSet::new();
    let mut counts = Vec::new();
    for path in inputs {
        let f = fs::File::open(path).map_err(|e| Error::Io(format!("{}: {e}", path.display())))?;
        let (mut total, mut kept) = (0u64, 0u64);
        mbox::read_messages(BufReader::new(f), &mut |raw| {
            total += 1;
            if seen.insert(fingerprint(&raw)) {
                kept += 1;
                mbox::write_message(&mut w, &raw)?;
            }
            Ok(())
        })
        .map_err(|e| Error::Io(format!("{}: {e}", path.display())))?;
        counts.push(InputCount {
            path: path.clone(),
            total,
            kept,
        });
    }
    w.flush()?;
    Ok((seen.len() as u64, counts))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_message_id_decides_when_there_is_one() {
        let a = b"Message-ID: <x@example.org>\nSubject: one\n\nbody a\n";
        let b = b"Message-Id: <x@example.org>\nSubject: other\n\nbody b\n";
        assert_eq!(fingerprint(a), fingerprint(b));
        assert_ne!(
            fingerprint(a),
            fingerprint(b"Message-ID: <y@example.org>\n\nbody a\n")
        );
    }

    #[test]
    fn without_an_id_sender_date_subject_and_body_decide() {
        let a = b"From: a@example.org\nDate: Mon, 18 Mar 2024 12:00:00 +0000\nSubject: s\n\nsame body\n";
        let crlf = a.iter().fold(Vec::new(), |mut v, b| {
            if *b == b'\n' {
                v.push(b'\r');
            }
            v.push(*b);
            v
        });
        assert_eq!(
            fingerprint(a),
            fingerprint(&crlf),
            "line endings do not matter"
        );
        let other = b"From: a@example.org\nDate: Mon, 18 Mar 2024 12:00:00 +0000\nSubject: s\n\nother body\n";
        assert_ne!(fingerprint(a), fingerprint(other));
        assert!(fingerprint(a).starts_with("sha256:"));
    }

    #[test]
    fn a_message_without_a_body_separator_still_has_a_fingerprint() {
        assert!(fingerprint(b"Subject: only a header").starts_with("sha256:"));
    }
}
