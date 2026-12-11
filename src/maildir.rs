// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! The shape of a Maildir++ tree: its folders, and for each message its size, flags and Message-ID.

use crate::headers;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaildirMsg {
    pub size: u64,
    pub seen: bool,
    pub message_id: Option<String>,
    /// The first bytes of the file: the header lines, never the body's end.
    pub header: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct MaildirFolder {
    /// `INBOX` for the root, otherwise the directory name without its leading dot.
    pub name: String,
    pub path: PathBuf,
}

/// The folders of a Maildir++ tree: the root, and every `.Name` directory that holds `cur` or `new`.
pub fn folders(root: &Path) -> std::io::Result<Vec<MaildirFolder>> {
    let mut out = Vec::new();
    if is_maildir(root) {
        out.push(MaildirFolder {
            name: "INBOX".into(),
            path: root.to_owned(),
        });
    }
    let mut dirs: Vec<_> = fs::read_dir(root)?.filter_map(Result::ok).collect();
    dirs.sort_by_key(|e| e.file_name());
    for entry in dirs {
        let name = entry.file_name().to_string_lossy().into_owned();
        // A symbolic link is never followed: a tree must not lead us out of itself.
        let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
        if is_dir && name.starts_with('.') && name.len() > 1 && is_maildir(&entry.path()) {
            out.push(MaildirFolder {
                name: name[1..].to_owned(),
                path: entry.path(),
            });
        }
    }
    Ok(out)
}

fn is_maildir(dir: &Path) -> bool {
    dir.join("cur").is_dir() || dir.join("new").is_dir()
}

/// The messages of one folder (`cur` and `new`).
pub fn messages(folder: &Path, each: &mut dyn FnMut(MaildirMsg)) -> std::io::Result<()> {
    for sub in ["cur", "new"] {
        let dir = folder.join(sub);
        let Ok(read) = fs::read_dir(&dir) else {
            continue;
        };
        let mut files: Vec<_> = read.filter_map(Result::ok).collect();
        files.sort_by_key(|e| e.file_name());
        for entry in files {
            if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') {
                continue;
            }
            let size = entry.metadata()?.len();
            let mut head = Vec::new();
            fs::File::open(entry.path())?
                .take(64 * 1024)
                .read_to_end(&mut head)?;
            each(MaildirMsg {
                size,
                seen: flags(&name).contains('S'),
                message_id: headers::message_id(&head),
                header: head,
            });
        }
    }
    Ok(())
}

/// The flag letters of a Maildir file name (`...:2,FRS`).
fn flags(name: &str) -> &str {
    name.rsplit_once(":2,").map(|(_, f)| f).unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_come_after_the_info_marker() {
        assert_eq!(flags("1700000000.M1P2.host:2,FS"), "FS");
        assert_eq!(flags("1700000000.M1P2.host"), "");
    }
}
