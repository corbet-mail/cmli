// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! Apple Mail's `.emlx` files. One file holds one message: a line with the byte count, exactly that many bytes of
//! RFC 822 text, then a property list of Apple's own bookkeeping, which is dropped. A file whose name has
//! `.partial.` in it holds only part of a message (the rest was never downloaded) and is skipped.

use super::{Item, Sink, note_bad_dirs, relative, walk};
use crate::error::Result;
use std::fs;
use std::path::Path;

/// The message inside an `.emlx` file, or `None` when the file is not one (no byte count, or fewer bytes than it
/// announces).
pub fn parse_emlx(bytes: &[u8]) -> Option<&[u8]> {
    let nl = bytes.iter().position(|b| *b == b'\n')?;
    let size: usize = std::str::from_utf8(&bytes[..nl])
        .ok()?
        .trim()
        .parse()
        .ok()?;
    bytes.get(nl + 1..nl + 1 + size)
}

/// The mailbox directory (`Something.mbox`, nearest first) that holds the file, relative to the account directory.
fn mailbox_of(root: &Path, file: &Path) -> String {
    let mut dir = file.parent();
    while let Some(d) = dir {
        if d == root {
            break;
        }
        if d.extension().is_some_and(|e| e == "mbox") {
            return relative(root, d);
        }
        dir = d.parent();
    }
    "unknown".to_owned()
}

/// Reads every `.emlx` file under an Apple Mail account directory into the sink.
pub fn run(root: &Path, sink: &mut Sink) -> Result<()> {
    if !root.is_dir() {
        return Err(crate::error::Error::Config(format!(
            "{} is not a directory",
            root.display()
        )));
    }
    let (files, bad) = walk(root);
    note_bad_dirs(sink, root, &bad);
    for path in files {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if !name.ends_with(".emlx") || name.contains(".partial.") {
            continue;
        }
        let rel = relative(root, &path);
        let Ok(bytes) = fs::read(&path) else {
            sink.unreadable(rel);
            continue;
        };
        let Some(raw) = parse_emlx(&bytes) else {
            sink.unreadable(rel);
            continue;
        };
        sink.offer(Item {
            folder: mailbox_of(root, &path),
            name: name.trim_end_matches(".emlx").to_owned(),
            raw: raw.to_vec(),
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_message_is_the_announced_number_of_bytes() {
        let msg = b"From: a@example.org\nSubject: x\n\nbody\n";
        let mut file = format!("{}\n", msg.len()).into_bytes();
        file.extend_from_slice(msg);
        file.extend_from_slice(b"<?xml version=\"1.0\"?><plist></plist>");
        assert_eq!(parse_emlx(&file), Some(&msg[..]));
    }

    #[test]
    fn a_file_that_is_not_an_emlx_gives_nothing() {
        assert_eq!(parse_emlx(b""), None);
        assert_eq!(parse_emlx(b"hello\nworld"), None);
        assert_eq!(
            parse_emlx(b"100\nshort"),
            None,
            "fewer bytes than announced"
        );
    }
}
