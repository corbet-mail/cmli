// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! The local cache of the newer Outlook for Mac. The message store itself (`HxStore.hxd`) is an
//! undocumented format and is not read; the readable files lying next to it are:
//!
//! * complete `.eml` messages below `Files/S0/<n>/Attachments/`, handed to the sink like the `eml`
//!   source, with the path relative to the profile as their folder;
//! * message bodies below `Files/S0/<n>/EFMData/` as HTML fragments without headers, copied byte
//!   for byte into `bodies/`;
//! * every other file below an `Attachments/` directory, copied byte for byte into `attachments/`.
//!
//! The `--domain` filter applies to the messages and, in the looser form described below, to the
//! bodies. It cannot apply to the attachments: which message an attachment belongs to is recorded
//! only in the closed store, so an attachment is copied whether or not any message was kept. Use
//! `--no-attachments` to leave them out entirely.

use super::{Item, Sink, note_bad_dirs, relative, safe_name, walk};
use crate::error::{Error, Result};
use std::fs;
use std::path::Path;

/// Reads one Outlook for Mac profile directory into the sink.
pub fn run(root: &Path, sink: &mut Sink, no_attachments: bool) -> Result<()> {
    if !root.is_dir() {
        return Err(Error::Config(format!(
            "{} is not a directory",
            root.display()
        )));
    }
    let (files, bad) = walk(root);
    note_bad_dirs(sink, root, &bad);
    for path in files {
        let rel = relative(root, &path);
        let Some(parts) = store_parts(&rel) else {
            continue;
        };
        let (store, area) = parts;
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if area == "EFMData" && name.to_ascii_lowercase().ends_with(".dat") {
            let Ok(raw) = fs::read(&path) else {
                sink.unreadable(rel);
                continue;
            };
            if !sink.domains().is_empty() && !body_mentions_domain(&raw, sink.domains()) {
                continue;
            }
            let stem = strip_dat_suffix(&name).to_owned();
            let stored = format!("S0-{store}__{}.html", safe_name(&stem));
            sink.offer_body(&rel, &stored, &raw)?;
            continue;
        }
        if area != "Attachments" {
            continue;
        }
        if name.to_ascii_lowercase().ends_with(".eml") {
            let Ok(raw) = fs::read(&path) else {
                sink.unreadable(rel);
                continue;
            };
            let folder = folder_of(&rel);
            let stem = path
                .file_stem()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            sink.offer(Item {
                folder,
                name: stem,
                raw,
            })?;
        } else if !no_attachments {
            // The relative path inside Attachments, flattened: "/" becomes "__" and unsafe
            // characters are replaced, the same rule message names follow.
            let within = rel
                .split_once("/Attachments/")
                .map(|(_, rest)| rest.to_owned())
                .unwrap_or_else(|| name.clone());
            let wanted = safe_name(&within.replace('/', "__"));
            if sink.offer_attachment(&path, &rel, &wanted).is_err() {
                let _ = wanted;
                sink.unreadable(rel.clone());
            }
        }
    }
    Ok(())
}

/// `Files/S0/<n>/<area>/...` split into the store number `<n>` and the area name, when the path
/// has that shape. Anything else below the profile is left alone.
fn store_parts(rel: &str) -> Option<(&str, &str)> {
    let mut it = rel.split('/');
    if it.next()? != "Files" || it.next()? != "S0" {
        return None;
    }
    let store = it.next()?;
    if store.is_empty() || !store.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let area = it.next()?;
    if area.is_empty() {
        return None;
    }
    Some((store, area))
}

/// The file name without a `.dat` suffix in any case (`.DAT`, `.Dat`, ...).
fn strip_dat_suffix(name: &str) -> &str {
    let bytes = name.as_bytes();
    if bytes.len() >= 4 && bytes[bytes.len() - 4..].eq_ignore_ascii_case(b".dat") {
        &name[..name.len() - 4]
    } else {
        name
    }
}

/// The folder of a message: its path relative to the profile, without the file name.
fn folder_of(rel: &str) -> String {
    match rel.rsplit_once('/') {
        Some((dir, _)) if !dir.is_empty() => dir.to_owned(),
        _ => ".".to_owned(),
    }
}

/// Whether a body mentions one of the domains, as `@domain` or `.domain`, case-blind. A body is
/// HTML without headers, so there are no address headers to parse; a plain search is all that
/// can be done, and it is deliberately looser than the message filter.
fn body_mentions_domain(raw: &[u8], domains: &[String]) -> bool {
    let haystack = String::from_utf8_lossy(raw).to_ascii_lowercase();
    domains
        .iter()
        .any(|d| haystack.contains(&format!("@{d}")) || haystack.contains(&format!(".{d}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_files_below_a_store_count_as_the_cache() {
        assert_eq!(
            store_parts("Files/S0/2/EFMData/a.dat"),
            Some(("2", "EFMData"))
        );
        assert_eq!(
            store_parts("Files/S0/1282/Attachments/x/y.pdf"),
            Some(("1282", "Attachments"))
        );
        assert_eq!(store_parts("Files/S0/x/EFMData/a.dat"), None);
        assert_eq!(store_parts("Other/S0/2/EFMData/a.dat"), None);
        assert_eq!(store_parts("HxStore.hxd"), None);
    }

    #[test]
    fn a_dat_suffix_in_any_case_is_stripped_from_the_stem() {
        assert_eq!(strip_dat_suffix("body.dat"), "body");
        assert_eq!(strip_dat_suffix("body.DAT"), "body");
        assert_eq!(strip_dat_suffix("body.Dat"), "body");
        assert_eq!(strip_dat_suffix("body.dAt"), "body");
        assert_eq!(strip_dat_suffix("body.txt"), "body.txt");
        assert_eq!(strip_dat_suffix("dat"), "dat");
    }

    #[test]
    fn a_body_filter_matches_at_or_dot_before_the_domain() {
        let domains = vec!["example.org".to_owned()];
        assert!(body_mentions_domain(
            b"<p>write a@Example.ORG</p>",
            &domains
        ));
        assert!(body_mentions_domain(b"<p>www.example.org</p>", &domains));
        assert!(!body_mentions_domain(b"<p>example.org</p>", &domains));
        assert!(!body_mentions_domain(b"<p>nothing here</p>", &domains));
    }
}
