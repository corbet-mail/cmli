// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! The staging tree: the mail a sorted run has fetched, laid out as a Maildir++ tree so that the copy engine can
//! read it. One file per message, in the directory of the folder the sorter chose for it.
//!
//! * The inbox is the tree's own `cur/`; a folder is a directory `.<name>`, and the engine's own naming
//!   rules decide which of them are the special folders (`Sent`, `Drafts`, `Archive`, `Trash`, `Junk`).
//! * A file is named `<arrival time>.<source folder>-<uidvalidity>-<uid>.cmli:2,<flags>`. The engine reads the
//!   arrival time from the digits the name starts with and the flags from the letters after `2,`. The name
//!   comes from where the message was at the source, so fetching it again gives the same name and never a copy.
//! * Nothing in the tree is ever deleted by this tool: the engine reads a file that vanishes as a message that
//!   was removed, and the staging tree is the proof of what was fetched.
//! * Files and directories are readable by their owner only.

use crate::error::{Error, Result};
use crate::utf7;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// The engine's own names for the special folders, as it maps them to roles.
const ROLE_DIRS: &[(&str, &str)] = &[
    ("sent", "Sent"),
    ("drafts", "Drafts"),
    ("archive", "Archive"),
    ("trash", "Trash"),
    ("junk", "Junk"),
];

fn io(what: &str, path: &Path, e: std::io::Error) -> Error {
    Error::Io(format!("{what} {}: {e}", path.display()))
}

/// The directory of a folder inside the tree, relative to its root. The inbox is the root itself (empty).
/// `kind` and `folder` are the sorter's outcome for the message: `role` with a role name, or `to` with
/// `INBOX` or a folder path (`a/b/c`). The levels of a path are joined with dots, as Maildir++ writes them.
pub fn dir_name(kind: &str, folder: &str) -> String {
    if kind == "role" {
        let canonical = ROLE_DIRS
            .iter()
            .find(|(role, _)| *role == folder)
            .map_or(folder, |(_, dir)| *dir);
        return format!(".{canonical}");
    }
    if folder == "INBOX" {
        return String::new();
    }
    folder
        .split('/')
        .map(|level| format!(".{}", utf7::encode_level(level)))
        .collect()
}

/// The letters of the Maildir flags for a message's IMAP flags, in the order the format asks for. `\Deleted`
/// is dropped: the engine would skip a message marked trashed, and nothing here is thrown away.
pub fn flag_letters(flags: &str) -> String {
    let mut letters: Vec<char> = Vec::new();
    for f in flags.split_whitespace() {
        let letter = match f.to_ascii_lowercase().as_str() {
            "\\draft" => 'D',
            "\\flagged" => 'F',
            "$forwarded" => 'P',
            "\\answered" => 'R',
            "\\seen" => 'S',
            _ => continue,
        };
        if !letters.contains(&letter) {
            letters.push(letter);
        }
    }
    letters.sort_unstable();
    letters.into_iter().collect()
}

/// The file name of a message. `received` is the arrival time in seconds; one that cannot be used (none, zero,
/// before 1970) is written as `0`, which the engine reads as "unknown" and replaces by the message's own `Date`.
pub fn file_name(
    received: Option<i64>,
    source_folder: &str,
    uidvalidity: u64,
    uid: u64,
    flags: &str,
) -> String {
    let digest = Sha256::digest(source_folder.as_bytes());
    let folder: String = digest.iter().take(4).map(|b| format!("{b:02x}")).collect();
    format!(
        "{}.{folder}-{uidvalidity}-{uid}.cmli:2,{}",
        received.filter(|r| *r > 0).unwrap_or(0),
        flag_letters(flags)
    )
}

/// The hex SHA-256 of a message.
pub fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub struct Staging {
    root: PathBuf,
}

fn make_dir(path: &Path) -> Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(path)
        .map_err(|e| io("cannot create", path, e))
}

impl Staging {
    /// The tree at `root`, as it is: nothing is made or changed.
    pub fn at(root: &Path) -> Staging {
        Staging {
            root: root.to_path_buf(),
        }
    }

    /// The tree at `root`; the root is made, with the three directories every Maildir has.
    pub fn open(root: &Path) -> Result<Staging> {
        let s = Staging::at(root);
        s.make_folder("")?;
        Ok(s)
    }

    /// Where a file lives, given its folder directory and its name.
    pub fn path(&self, dir: &str, file: &str) -> PathBuf {
        self.root.join(dir).join("cur").join(file)
    }

    fn make_folder(&self, dir: &str) -> Result<()> {
        let base = self.root.join(dir);
        for sub in ["cur", "new", "tmp"] {
            make_dir(&base.join(sub))?;
        }
        Ok(())
    }

    /// Writes a message into a folder: first under `tmp/`, then renamed into `cur/`, so a file that is there is
    /// whole. A file of the same name is replaced by the same bytes.
    pub fn put(&self, dir: &str, file: &str, bytes: &[u8]) -> Result<()> {
        use std::io::Write;
        // the folders above exist as folders too, also when they hold nothing
        for (i, _) in dir.match_indices('.').skip(1) {
            self.make_folder(&dir[..i])?;
        }
        self.make_folder(dir)?;
        let base = self.root.join(dir);
        let tmp = base.join("tmp").join(file);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options
            .open(&tmp)
            .map_err(|e| io("cannot write", &tmp, e))?;
        f.write_all(bytes)
            .map_err(|e| io("cannot write", &tmp, e))?;
        drop(f);
        let target = self.path(dir, file);
        std::fs::rename(&tmp, &target).map_err(|e| io("cannot move into place", &target, e))
    }

    /// Whether the file is there with exactly this size.
    pub fn holds(&self, dir: &str, file: &str, size: u64) -> bool {
        std::fs::metadata(self.path(dir, file)).is_ok_and(|m| m.is_file() && m.len() == size)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folders_become_maildir_directories_the_engine_reads_back_as_the_same_names() {
        assert_eq!(dir_name("to", "INBOX"), "");
        assert_eq!(dir_name("to", "shop"), ".shop");
        assert_eq!(dir_name("to", "acme.outlet"), ".acme&AC4-outlet");
        assert_eq!(dir_name("to", "a/b.c/d"), ".a.b&AC4-c.d");
        assert_eq!(dir_name("to", "Caf\u{e9} & Bar"), ".Caf&AOk- &- Bar");
        assert_eq!(dir_name("role", "sent"), ".Sent");
        assert_eq!(dir_name("role", "junk"), ".Junk");
        assert_eq!(dir_name("role", "archive"), ".Archive");
    }

    #[test]
    fn imap_flags_become_the_letters_in_the_order_the_format_asks_for() {
        assert_eq!(flag_letters(""), "");
        assert_eq!(flag_letters("\\Seen \\Answered"), "RS");
        assert_eq!(flag_letters("\\Flagged \\Seen \\Draft $Forwarded"), "DFPS");
        assert_eq!(
            flag_letters("\\Deleted \\Seen $Junk custom"),
            "S",
            "a deleted flag is dropped, an unknown keyword is not a Maildir flag"
        );
        assert_eq!(flag_letters("\\seen \\SEEN"), "S");
    }

    #[test]
    fn a_name_carries_the_arrival_time_the_source_place_and_the_flags() {
        let name = file_name(Some(1_710_763_200), "[Gmail]/All Mail", 7, 42, "\\Seen");
        assert!(name.starts_with("1710763200."), "{name}");
        assert!(name.ends_with("-7-42.cmli:2,S"), "{name}");
        assert_eq!(
            name,
            file_name(Some(1_710_763_200), "[Gmail]/All Mail", 7, 42, "\\Seen")
        );
        assert_ne!(
            file_name(Some(1), "INBOX", 7, 42, ""),
            file_name(Some(1), "Other", 7, 42, ""),
            "the same uid in two folders is two messages"
        );
        assert!(file_name(None, "INBOX", 1, 1, "").starts_with("0."));
        assert!(file_name(Some(-5), "INBOX", 1, 1, "").starts_with("0."));
        assert!(!name.contains('/'));
    }

    #[test]
    fn a_message_is_written_whole_into_the_folder_and_rewriting_it_changes_nothing() {
        let root = std::env::temp_dir().join(format!("cmli-stage-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let s = Staging::open(&root).unwrap();
        for dir in ["cur", "new", "tmp"] {
            assert!(root.join(dir).is_dir());
        }
        s.put(".shop", "1.a.cmli:2,S", b"hello").unwrap();
        s.put(".shop", "1.a.cmli:2,S", b"hello").unwrap();
        assert!(s.holds(".shop", "1.a.cmli:2,S", 5));
        assert!(!s.holds(".shop", "1.a.cmli:2,S", 6));
        assert!(!s.holds(".shop", "2.b.cmli:2,", 5));
        assert!(root.join(".shop/new").is_dir() && root.join(".shop/tmp").is_dir());
        assert_eq!(
            std::fs::read_dir(root.join(".shop/tmp")).unwrap().count(),
            0,
            "nothing is left half written"
        );
        s.put("", "3.c.cmli:2,", b"inbox").unwrap();
        s.put(".a.b.c", "4.d.cmli:2,", b"deep").unwrap();
        assert!(root.join(".a/cur").is_dir() && root.join(".a.b/cur").is_dir());
        assert!(root.join("cur/3.c.cmli:2,").is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&root), 0o700);
            assert_eq!(mode(&root.join(".shop/cur/1.a.cmli:2,S")), 0o600);
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}
