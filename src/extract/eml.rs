// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! A tree of `.eml` files: whatever directory a program left complete messages in (an attachment cache that
//! holds forwarded mail, an export folder). Every file with the extension `.eml` below the directory is read as
//! one message; the folder of a message is its directory relative to the root.

use super::{Item, Sink, note_bad_dirs, relative, walk};
use crate::error::{Error, Result};
use std::fs;
use std::path::Path;

pub fn run(root: &Path, sink: &mut Sink) -> Result<()> {
    if !root.is_dir() {
        return Err(Error::Config(format!(
            "{} is not a directory",
            root.display()
        )));
    }
    let (files, bad) = walk(root);
    note_bad_dirs(sink, root, &bad);
    for path in files {
        if !path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("eml"))
        {
            continue;
        }
        let rel = relative(root, &path);
        let Ok(raw) = fs::read(&path) else {
            sink.unreadable(rel);
            continue;
        };
        let folder = path
            .parent()
            .map(|p| relative(root, p))
            .filter(|f| !f.is_empty())
            .unwrap_or_else(|| ".".to_owned());
        let name = path
            .file_stem()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        sink.offer(Item { folder, name, raw })?;
    }
    Ok(())
}
