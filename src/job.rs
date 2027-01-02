// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! The job file: everything private about one import lives here (and in the secrets it points to).
//! A job names one source and one target account; the tool itself is the same for every input.

use crate::error::{Error, Result};
use crate::secret::{Secret, SecretRef};
use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

/// The forms of the passwords sent; it never prints them.
#[derive(Default)]
struct Used(Mutex<Vec<String>>);

impl std::fmt::Debug for Used {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Used(<redacted>)")
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Job {
    /// The passwords sent so far, see `password`.
    #[serde(skip)]
    used: Used,
    pub source: Source,
    /// Needed by `run`, `verify` and `empty`; the survey and the report do without it.
    pub target: Option<Target>,
    /// Needed by `run`, `verify` and `empty`.
    pub archive: Option<Archive>,
    #[serde(default)]
    pub inventory: Inventory,
    /// The sorting table and the target's addresses; needed by `sort` only.
    pub sorting: Option<Sorting>,
    /// What `place` may touch.
    pub place: Option<Place>,
    #[serde(default)]
    pub engine: Engine,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub receipt: Receipt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceKind {
    /// Any IMAP server (Gmail is recognised by its extension and handled as labels).
    Imap,
    /// A Google Takeout tree, or any tree of `.mbox` files.
    Takeout,
    /// A local Maildir++ tree.
    Maildir,
    /// An account of a JMAP server: mail that is at the target already, to be sorted in place.
    Jmap,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub kind: SourceKind,
    /// `imaps://host[:port]` or `imap://host[:port]` (imap), or the base URL of a JMAP server (jmap).
    pub url: Option<String>,
    pub user: Option<String>,
    pub password: Option<SecretRef>,
    /// The account, by its name in the JMAP session (jmap only). A master-user login is written into `user`,
    /// as in `[target]`.
    pub account: Option<String>,
    /// Authorization identity for a master-user login (imap only).
    pub act_as: Option<String>,
    /// Permit credentials over an `imap://` connection that is not encrypted. Without it the connection must upgrade with STARTTLS or the run is refused; with it no upgrade is attempted (the copy engine behaves the same).
    #[serde(default)]
    pub allow_cleartext: bool,
    /// The directory of a takeout or maildir source.
    pub path: Option<PathBuf>,
    /// Folder roles left out of the import, for example `junk` and `trash`. Decided by the owner of the mail.
    #[serde(default)]
    pub skip_roles: Vec<String>,
    /// Folder name filters (regular expressions), the same meaning as the engine's.
    #[serde(default)]
    pub include: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    /// Base URL of the JMAP server.
    pub url: String,
    /// HTTP Basic user. A master-user login is written `account%administrator`.
    pub user: String,
    pub password: SecretRef,
    /// The account the mail goes into.
    pub account: String,
    /// Accept this SHA-256 fingerprint for a self-signed certificate (a throwaway server).
    pub tls_pin: Option<String>,
}

/// Where the survey keeps what it learns about every message, so that a report or a sorter's dry run can be
/// replayed without the network and an interrupted survey can go on. Without a path the survey keeps it in
/// memory only and says so.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inventory {
    pub path: Option<PathBuf>,
}

/// How the old mail is sorted into the target's addresses.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sorting {
    /// The owner's sorting table (see the README).
    pub table: PathBuf,
    /// The addresses that name the target account (its aliases, without a plus part). A row may send mail only
    /// to `one of these` or to one of these with a plus part. Left out when `[[sorting.account]]` declares several.
    #[serde(default)]
    pub addresses: Vec<String>,
    /// Warn when the outcomes need more folders than this. Default: `[limits] max_mailboxes`.
    pub max_mailboxes: Option<u64>,
    /// The accounts `place` may file into, each with its addresses.
    #[serde(default, rename = "account")]
    pub accounts: Vec<SortAccount>,
    /// Services with few messages share one name.
    pub rare: Option<Rare>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SortAccount {
    /// Its name in the JMAP session.
    pub account: String,
    pub addresses: Vec<String>,
    /// How many folders it may hold; `sorting.max_mailboxes` when left out.
    pub max_mailboxes: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rare {
    pub below: u64,
    pub name: String,
}

impl Sorting {
    fn check(&self) -> Result<()> {
        let bad = |why: &str| Err(Error::Config(why.into()));
        if !self.accounts.is_empty() && !self.addresses.is_empty() {
            return bad("give either sorting.addresses or [[sorting.account]], not both");
        }
        let mut names = std::collections::HashSet::new();
        for a in &self.accounts {
            if a.account.is_empty() || a.addresses.is_empty() {
                return bad(
                    "every [[sorting.account]] needs its `account` and at least one address",
                );
            }
            if !names.insert(&a.account) {
                return bad("two [[sorting.account]] entries name the same account");
            }
        }
        if let Some(rare) = &self.rare
            && (rare.below == 0 || rare.name.is_empty())
        {
            return bad("sorting.rare needs `below` of at least 1 and a `name`");
        }
        Ok(())
    }

    /// Whether the job files into several accounts, which only `sort` and `place` know.
    pub fn one_account(&self, command: &str) -> Result<()> {
        if self.accounts.is_empty() {
            Ok(())
        } else {
            Err(Error::Config(format!(
                "`{command}` works on one account: [[sorting.account]] is for `sort` and `place`"
            )))
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Place {
    /// Folder paths (`a/b`): only messages in or below them are moved.
    pub from: Vec<String>,
    /// Where the moves are written down before they are made. Default: the inventory path with `.place.journal`.
    pub journal: Option<PathBuf>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Archive {
    /// The engine's working file: a full local copy of the source mail. Stays until the owner removes it.
    pub path: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Engine {
    /// The importer program (Vandelay), by name on PATH or by path.
    #[serde(default = "Engine::default_program")]
    pub program: String,
}

impl Engine {
    fn default_program() -> String {
        "vandelay".into()
    }
}

impl Default for Engine {
    fn default() -> Engine {
        Engine {
            program: Engine::default_program(),
        }
    }
}

/// Facts about the target that the survey checks the source against. Copied from the server's declaration.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub max_message_size: Option<u64>,
    pub max_mailboxes: Option<u64>,
    pub max_mailbox_depth: Option<u64>,
    pub max_mailboxes_per_message: Option<u64>,
    /// What the source gives out in a day, for the days a plan names (Google: about 2 500 MB over IMAP).
    pub source_bytes_per_day: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    /// Where `verify` writes its receipt and `empty` reads it. Default: the archive path with `.receipt.json`.
    pub path: Option<PathBuf>,
    /// How old a receipt may be when `empty` uses it, in hours. Default 24.
    pub max_age_hours: Option<u64>,
}

impl Job {
    pub fn load(path: &Path) -> Result<Job> {
        let text = std::fs::read_to_string(path).map_err(|e| {
            Error::Config(format!("cannot read the job file {}: {e}", path.display()))
        })?;
        Job::parse(&text, &path.display().to_string())
    }

    /// Parses a job. A parse error names the line and the problem but never quotes the line itself:
    /// a mistake such as a password written in place of a reference must not be echoed.
    pub fn parse(text: &str, origin: &str) -> Result<Job> {
        let job: Job = toml::from_str(text).map_err(|e| {
            let line = e.span().map_or(0, |s| {
                text[..s.start.min(text.len())].matches('\n').count() + 1
            });
            Error::Config(format!(
                "the job file {origin} is invalid at line {line}: {}",
                e.message()
            ))
        })?;
        job.check()?;
        Ok(job)
    }

    fn check(&self) -> Result<()> {
        let s = &self.source;
        if s.account.is_some() && s.kind != SourceKind::Jmap {
            return Err(Error::Config(
                "source.account belongs to jmap sources".into(),
            ));
        }
        if let Some(sorting) = &self.sorting {
            sorting.check()?;
        }
        match s.kind {
            SourceKind::Jmap => {
                let url = s.url.as_deref().unwrap_or_default();
                if !url.starts_with("https://") && !url.starts_with("http://") {
                    return Err(Error::Config(
                        "source.url of a jmap source must start with https:// or http://".into(),
                    ));
                }
                if s.user.is_none() || s.password.is_none() || s.account.is_none() {
                    return Err(Error::Config(
                        "source.user, source.password and source.account are required for a jmap source".into(),
                    ));
                }
                if s.path.is_some()
                    || s.act_as.is_some()
                    || !s.include.is_empty()
                    || !s.exclude.is_empty()
                    || !s.skip_roles.is_empty()
                {
                    return Err(Error::Config(
                        "a jmap source takes url, user, password and account only".into(),
                    ));
                }
                if self.inventory.path.is_none() {
                    return Err(Error::Config(
                        "a jmap source needs an [inventory] path".into(),
                    ));
                }
            }
            SourceKind::Imap => {
                let url = s.url.as_deref().ok_or_else(|| {
                    Error::Config("source.url is required for an imap source".into())
                })?;
                if !(url.starts_with("imaps://") || url.starts_with("imap://")) {
                    return Err(Error::Config(
                        "source.url must start with imaps:// or imap://".into(),
                    ));
                }
                if s.user.is_none() || s.password.is_none() {
                    return Err(Error::Config(
                        "source.user and source.password are required for an imap source".into(),
                    ));
                }
                if s.path.is_some() {
                    return Err(Error::Config(
                        "source.path belongs to takeout and maildir sources".into(),
                    ));
                }
            }
            SourceKind::Takeout | SourceKind::Maildir => {
                if s.kind == SourceKind::Takeout && (!s.include.is_empty() || !s.exclude.is_empty())
                {
                    return Err(Error::Config(
                        "source.include and source.exclude do not apply to a takeout source".into(),
                    ));
                }
                if !s.skip_roles.is_empty() {
                    return Err(Error::Config(
                        "source.skip_roles belongs to imap sources".into(),
                    ));
                }
                if s.path.is_none() {
                    return Err(Error::Config(
                        "source.path is required for a takeout or maildir source".into(),
                    ));
                }
                if s.url.is_some() || s.user.is_some() || s.password.is_some() || s.act_as.is_some()
                {
                    return Err(Error::Config(
                        "source.url, user, password and act_as belong to imap sources".into(),
                    ));
                }
            }
        }
        if let Some(t) = &self.target
            && s.kind == SourceKind::Imap
            && same_mailbox(s, t)
        {
            return Err(Error::Config(
                "source and target are the same mailbox: emptying the source would remove the only copy"
                    .into(),
            ));
        }
        for pattern in s.include.iter().chain(&s.exclude) {
            regex::Regex::new(pattern).map_err(|e| {
                Error::Config(format!(
                    "the folder filter `{pattern}` is not a regular expression: {e}"
                ))
            })?;
        }
        if let Some(t) = &self.target
            && !t.url.starts_with("https://")
            && !t.url.starts_with("http://")
        {
            return Err(Error::Config(
                "target.url must start with https:// or http://".into(),
            ));
        }
        Ok(())
    }

    /// Reads a password that a sign-in is about to send, and keeps every form it can come back in.
    pub(crate) fn password(
        &self,
        secret: &SecretRef,
        user: &str,
        act_as: Option<&str>,
    ) -> Result<Secret> {
        let password = secret.resolve()?;
        let mut forms = self.used.0.lock().unwrap_or_else(PoisonError::into_inner);
        forms.extend(password.forms(user, act_as));
        // longest first, as `redact` needs them
        forms.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        forms.dedup();
        Ok(password)
    }

    /// The same for the source's password.
    pub(crate) fn source_password(&self) -> Result<Secret> {
        let s = &self.source;
        let secret = s
            .password
            .as_ref()
            .ok_or_else(|| Error::Config("source.password is required".into()))?;
        let user = s.user.as_deref().unwrap_or_default();
        self.password(secret, user, s.act_as.as_deref())
    }

    /// The same for the target's password.
    pub(crate) fn target_password(&self) -> Result<Secret> {
        let t = self.target()?;
        self.password(&t.password, &t.user, None)
    }

    /// Every form of every password a sign-in of this job has sent. Not what the references say by now: a
    /// secret's file may have been replaced or removed while the command ran.
    pub(crate) fn used_forms(&self) -> Vec<String> {
        self.used
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// A text that may hold words of a server, with the passwords that were sent blanked out.
    pub fn redact(&self, text: String) -> String {
        crate::secret::redact(text, &self.used_forms())
    }

    /// The `[target]` table, for the commands that write to or read from the target.
    pub fn target(&self) -> Result<&Target> {
        self.target.as_ref().ok_or_else(|| {
            Error::Config("this command needs a [target] table in the job file".into())
        })
    }

    /// The `[archive]` table, for the commands that work with the engine's file.
    pub fn archive(&self) -> Result<&Archive> {
        self.archive.as_ref().ok_or_else(|| {
            Error::Config("this command needs an [archive] table in the job file".into())
        })
    }

    /// The `[sorting]` table, for the commands that sort.
    pub fn sorting(&self) -> Result<&Sorting> {
        self.sorting.as_ref().ok_or_else(|| {
            Error::Config("this command needs a [sorting] table in the job file".into())
        })
    }

    /// The limits the sorter warns about.
    pub fn sort_limits(&self) -> Limits {
        let mut limits = self.limits.clone();
        if let Some(n) = self.sorting.as_ref().and_then(|s| s.max_mailboxes) {
            limits.max_mailboxes = Some(n);
        }
        limits
    }

    /// The inventory file, for the commands that read or write it.
    pub fn inventory_path(&self) -> Result<&Path> {
        self.inventory.path.as_deref().ok_or_else(|| {
            Error::Config("this command needs an [inventory] path in the job file".into())
        })
    }

    /// Held for as long as a command works on the inventory: two at once would bring messages twice. The system
    /// lets go of it when the program ends, however it ends.
    pub fn lock(&self) -> Result<Option<std::fs::File>> {
        // Without an inventory the receipt and the journal are what two commands would share. A job with
        // neither writes nothing.
        let path = match &self.inventory.path {
            Some(path) => path.clone(),
            None => match self.receipt_path() {
                Ok(path) => path,
                Err(_) => return Ok(None),
            },
        };
        let mut name = path.into_os_string();
        name.push(".lock");
        let failed = |e: std::io::Error| Error::Io(format!("the lock of the job: {e}"));
        if let Some(parent) = Path::new(&name).parent() {
            std::fs::create_dir_all(parent).map_err(failed)?;
        }
        let file = std::fs::File::create(&name).map_err(failed)?;
        match file.try_lock() {
            Ok(()) => Ok(Some(file)),
            Err(std::fs::TryLockError::WouldBlock) => Err(Error::Refused(
                "another cmli is working on this job; wait until it has ended".into(),
            )),
            Err(std::fs::TryLockError::Error(e)) => Err(failed(e)),
        }
    }

    /// What a receipt is tied to beyond the places it names: whose mail is read and put where, every filter
    /// and the sorting table itself. A change of any of them makes `empty` ask for a new `verify`.
    pub fn fingerprint(&self) -> Result<String> {
        use sha2::{Digest, Sha256};
        let s = &self.source;
        let target = self.target.as_ref().map(|t| (&t.url, &t.account));
        let text = format!(
            "{:?}",
            (
                (s.kind, &s.url, &s.user, &s.act_as, &s.account, &s.path),
                (&s.skip_roles, &s.include, &s.exclude),
                (target, &self.sorting, &self.limits),
            )
        );
        let mut hash = Sha256::new();
        hash.update(text.as_bytes());
        if let Some(sorting) = &self.sorting {
            let table = std::fs::read(&sorting.table)
                .map_err(|e| Error::Config(format!("cannot read the sorting table: {e}")))?;
            hash.update(&table);
        }
        Ok(hash.finalize().iter().map(|b| format!("{b:02x}")).collect())
    }

    pub fn receipt_path(&self) -> Result<PathBuf> {
        match &self.receipt.path {
            Some(path) => Ok(path.clone()),
            None => {
                // Beside the archive; a sorted job needs none, so there beside the inventory.
                let beside = match &self.archive {
                    None if self.sorting.is_some() => self.inventory_path()?,
                    _ => &self.archive()?.path,
                };
                let mut name = beside.as_os_str().to_owned();
                name.push(".receipt.json");
                Ok(PathBuf::from(name))
            }
        }
    }
}

/// The host of a URL, in one spelling.
fn host(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let rest = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let rest = rest.rsplit('@').next().unwrap_or_default();
    let host = match rest.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or_default(),
        None => rest.split(':').next().unwrap_or_default(),
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host == "::1" || host.starts_with("127.") {
        "localhost".into()
    } else {
        host
    }
}

/// Whether the job itself shows that source and target are one mailbox. Ports say nothing: one server answers
/// IMAP and JMAP on different ones. Other names of the same mailbox are only found when `empty` runs.
fn same_mailbox(s: &Source, t: &Target) -> bool {
    // `account%administrator` and `account*administrator` are master-user logins
    let account = |login: &str| {
        login
            .split(['%', '*'])
            .next()
            .unwrap_or_default()
            .to_lowercase()
    };
    let from = account(
        s.act_as
            .as_deref()
            .or(s.user.as_deref())
            .unwrap_or_default(),
    );
    host(s.url.as_deref().unwrap_or_default()) == host(&t.url)
        && (from == t.account.to_lowercase()
            || t.user.contains(['%', '*']) && from == account(&t.user))
}

#[cfg(test)]
mod tests {
    use super::*;

    const IMAP: &str = r#"
[source]
kind = "imap"
url = "imaps://imap.example.org"
user = "old@example.org"
password = "env:OLD_PASSWORD"
skip_roles = ["junk", "trash"]

[target]
url = "https://mail.example.net"
user = "admin"
password = "env:NEW_PASSWORD"
account = "someone"

[archive]
path = "/var/tmp/old.sqlite"
"#;

    #[test]
    fn an_imap_job_loads_with_defaults() {
        let job = Job::parse(IMAP, "test").unwrap();
        assert_eq!(job.source.kind, SourceKind::Imap);
        assert_eq!(job.engine.program, "vandelay");
        assert_eq!(
            job.receipt_path().unwrap(),
            PathBuf::from("/var/tmp/old.sqlite.receipt.json")
        );
    }

    #[test]
    fn a_secret_given_as_a_value_is_refused() {
        let text = IMAP.replace("env:OLD_PASSWORD", "hunter2");
        let err = Job::parse(&text, "test").unwrap_err().to_string();
        assert!(!err.contains("hunter2"), "{err}");
        assert!(err.contains("line 6"), "{err}");
    }

    #[test]
    fn a_survey_job_needs_neither_target_nor_archive() {
        let text = "[source]\nkind = \"imap\"\nurl = \"imaps://imap.example.org\"\nuser = \"a\"\npassword = \"file:/dev/shm/x\"\n\n[inventory]\npath = \"/var/tmp/inv.sqlite\"\n";
        let job = Job::parse(text, "test").unwrap();
        assert_eq!(
            job.inventory.path,
            Some(PathBuf::from("/var/tmp/inv.sqlite"))
        );
        assert!(job.target().is_err() && job.archive().is_err());
        assert!(job.receipt_path().is_err());
    }

    #[test]
    fn a_jmap_source_needs_its_account_and_an_inventory_and_takes_no_imap_keys() {
        let text = "[source]\nkind = \"jmap\"\nurl = \"https://mail.example.net\"\nuser = \"admin%someone\"\npassword = \"env:P\"\naccount = \"someone\"\n[inventory]\npath = \"/var/tmp/inv.sqlite\"\n";
        assert_eq!(Job::parse(text, "t").unwrap().source.kind, SourceKind::Jmap);
        for (from, to) in [
            ("account = \"someone\"\n", ""),
            ("https://", "imaps://"),
            ("[inventory]\npath = \"/var/tmp/inv.sqlite\"\n", ""),
            ("account =", "skip_roles = [\"junk\"]\naccount ="),
        ] {
            assert!(Job::parse(&text.replace(from, to), "t").is_err(), "{to}");
        }
        assert!(
            Job::parse(
                &IMAP.replace("skip_roles", "account = \"a\"\nskip_roles"),
                "t"
            )
            .is_err()
        );
    }

    #[test]
    fn a_source_that_is_the_target_mailbox_is_refused_in_every_spelling() {
        let job = |url: &str, user: &str, act_as: &str| {
            let text = IMAP
                .replace("imaps://imap.example.org", url)
                .replace("old@example.org", user)
                .replace("skip_roles", &format!("{act_as}skip_roles"));
            Job::parse(&text, "test")
        };
        for (url, user, act_as) in [
            ("imaps://mail.example.net", "someone", ""),
            ("imaps://MAIL.Example.Net.:993", "SomeOne", ""),
            ("imap://mail.example.net:143/", "someone%master", ""),
            (
                "imaps://mail.example.net",
                "master",
                "act_as = \"someone\"\n",
            ),
        ] {
            let err = job(url, user, act_as).err().map(|e| e.to_string());
            assert!(
                err.is_some_and(|e| e.contains("same mailbox")),
                "{url} {user}"
            );
        }
        assert!(job("imaps://mail.example.net", "other", "").is_ok());
        assert!(job("imaps://imap.example.org", "someone", "").is_ok());
    }

    #[test]
    fn a_job_without_an_inventory_is_locked_too() {
        let dir = std::env::temp_dir().join(format!("cmli-lock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("old.sqlite");
        let job = Job::parse(
            &IMAP.replace("/var/tmp/old.sqlite", path.to_str().unwrap()),
            "t",
        )
        .unwrap();
        let held = job.lock().unwrap();
        assert!(held.is_some() && job.lock().is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unknown_key_is_an_error() {
        let text = format!("{IMAP}\n[extra]\nx = 1\n");
        assert!(Job::parse(&text, "test").is_err());
    }

    #[test]
    fn a_takeout_job_needs_a_path_and_no_imap_keys() {
        let text = IMAP.replace("kind = \"imap\"", "kind = \"takeout\"");
        assert!(Job::parse(&text, "test").is_err());
    }

    #[test]
    fn a_bad_folder_filter_is_found_before_anything_runs() {
        let text = IMAP.replace("skip_roles", "include = [\"(\"]\nskip_roles");
        assert!(
            Job::parse(&text, "test")
                .unwrap_err()
                .to_string()
                .contains("regular expression")
        );
    }
}
