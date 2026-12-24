// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! Drives the copy engine (Vandelay) for one job: source into the local archive, then archive into
//! the target. The engine is a separate program that cmli starts; nothing is linked.
//!
//! What cmli decides here, and the engine's own defaults are left alone everywhere else:
//!
//! * the password travels in the child's environment, never on a command line, and the child never
//!   inherits a credential from cmli's own environment;
//! * the export is limited to mailboxes and emails, and never prunes: the target loses nothing;
//! * an archive that belongs to another source is refused, not adopted;
//! * the child can never prompt (its input is closed);
//! * everything the child prints is shown with the job's secrets masked.

use crate::error::{Error, Result};
use crate::fetch;
use crate::imap::client::{Refusal, classify};
use crate::inventory::Store;
use crate::job::{Job, SourceKind};
use crate::secret::Secret;
use crate::sorting::Table;
use crate::stage::Staging;
use std::ffi::OsString;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Source into the archive.
    Import,
    /// Archive into the target.
    Export,
}

impl Step {
    pub fn name(self) -> &'static str {
        match self {
            Step::Import => "import",
            Step::Export => "export",
        }
    }
}

/// One start of the engine: what to run and which secret to hand over.
pub struct Invocation {
    pub step: Step,
    pub program: String,
    pub args: Vec<OsString>,
    /// Handed over as `VANDELAY_PASSWORD`.
    pub password: Option<Secret>,
}

impl Invocation {
    /// The command line as it is shown to a person. It never holds a secret: there is none on it.
    pub fn display(&self) -> String {
        let mut text = self.program.clone();
        for a in &self.args {
            text.push(' ');
            text.push_str(&a.to_string_lossy());
        }
        text
    }

    pub fn args_lossy(&self) -> Vec<String> {
        self.args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }
}

fn push(args: &mut Vec<OsString>, items: &[&str]) {
    args.extend(items.iter().map(OsString::from));
}

/// The import step for the job's source.
pub fn import_invocation(job: &Job, dry_run: bool) -> Result<Invocation> {
    let s = &job.source;
    let mut args: Vec<OsString> = Vec::new();
    let mut password = None;
    push(&mut args, &["import"]);
    match s.kind {
        SourceKind::Jmap => {
            return Err(Error::Config("a jmap source is not copied".into()));
        }
        SourceKind::Imap => {
            push(&mut args, &["imap", "--url"]);
            args.push(required(&s.url, "source.url")?);
            push(&mut args, &["--auth-basic"]);
            args.push(required(&s.user, "source.user")?);
            password = Some(
                s.password
                    .as_ref()
                    .ok_or_else(|| Error::Config("source.password is required".into()))?
                    .resolve()?,
            );
            if let Some(act_as) = &s.act_as {
                push(&mut args, &["--auth-as"]);
                args.push(act_as.into());
            }
            if s.allow_cleartext {
                push(&mut args, &["--allow-cleartext"]);
            }
            for r in &s.include {
                push(&mut args, &["--include"]);
                args.push(r.into());
            }
            for r in &s.exclude {
                push(&mut args, &["--exclude"]);
                args.push(r.into());
            }
            for r in &s.skip_roles {
                push(&mut args, &["--exclude-special"]);
                args.push(r.into());
            }
        }
        SourceKind::Takeout | SourceKind::Maildir => {
            push(
                &mut args,
                &[if s.kind == SourceKind::Takeout {
                    "takeout"
                } else {
                    "maildir"
                }],
            );
            if s.kind == SourceKind::Maildir {
                for r in &s.include {
                    push(&mut args, &["--include"]);
                    args.push(r.into());
                }
                for r in &s.exclude {
                    push(&mut args, &["--exclude"]);
                    args.push(r.into());
                }
            }
        }
    }
    if dry_run {
        push(&mut args, &["--dry-run"]);
    }
    if s.kind != SourceKind::Imap {
        args.push(required(&s.path, "source.path")?);
    }
    args.push(job.archive()?.path.clone().into());
    Ok(Invocation {
        step: Step::Import,
        program: job.engine.program.clone(),
        args,
        password,
    })
}

/// The import step of a sorted run: the staging tree into the archive. It is the same engine, reading a
/// Maildir++ tree that this tool wrote, so the sorter's decision is made before the engine sees a message.
pub fn staged_import_invocation(job: &Job, dry_run: bool) -> Result<Invocation> {
    let mut args: Vec<OsString> = Vec::new();
    push(&mut args, &["import", "maildir"]);
    if dry_run {
        push(&mut args, &["--dry-run"]);
    }
    args.push(job.staging()?.into());
    args.push(job.archive()?.path.clone().into());
    Ok(Invocation {
        step: Step::Import,
        program: job.engine.program.clone(),
        args,
        password: None,
    })
}

/// The export step: mail only, nothing pruned, no flag rewriting on mail the target already has.
pub fn export_invocation(job: &Job, dry_run: bool) -> Result<Invocation> {
    let t = job.target()?;
    let mut args: Vec<OsString> = Vec::new();
    push(&mut args, &["export", "--url"]);
    args.push((&t.url).into());
    push(&mut args, &["--auth-basic"]);
    args.push((&t.user).into());
    push(&mut args, &["--account-name"]);
    args.push((&t.account).into());
    push(&mut args, &["--objects", "mailbox,email"]);
    if let Some(pin) = &t.tls_pin {
        push(&mut args, &["--tls-pin"]);
        args.push(pin.into());
    }
    if dry_run {
        push(&mut args, &["--dry-run"]);
    }
    args.push(job.archive()?.path.clone().into());
    Ok(Invocation {
        step: Step::Export,
        program: job.engine.program.clone(),
        args,
        password: Some(t.password.resolve()?),
    })
}

fn required<T: AsRef<std::ffi::OsStr>>(value: &Option<T>, name: &str) -> Result<OsString> {
    value
        .as_ref()
        .map(|v| v.as_ref().to_owned())
        .ok_or_else(|| Error::Config(format!("{name} is required")))
}

/// What the engine did.
#[derive(Debug)]
pub struct Outcome {
    pub status: i32,
    /// The provider asked us to stop for a while.
    pub wall: bool,
    /// The last lines the engine printed, secrets masked.
    pub tail: Vec<String>,
}

const TAIL_LINES: usize = 12;

/// Masks every secret in a line. A secret shorter than four characters is not masked: it would
/// blank out unrelated text, and no real credential is that short.
pub fn mask(line: &str, secrets: &[&str]) -> String {
    let mut out = line.to_owned();
    for s in secrets.iter().filter(|s| s.len() >= 4) {
        out = out.replace(s, "***");
    }
    out
}

/// Starts the engine and relays its output line by line to `out`, secrets masked. Returns when it exits.
pub fn execute(inv: &Invocation, secrets: &[&str], out: &mut dyn Write) -> Result<Outcome> {
    let mut cmd = Command::new(&inv.program);
    cmd.args(&inv.args)
        .env_remove("VANDELAY_PASSWORD")
        .env_remove("VANDELAY_TOKEN")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(p) = &inv.password {
        cmd.env("VANDELAY_PASSWORD", p.expose());
    }
    let mut child = spawn(&mut cmd, &inv.program)?;
    let (tx, rx) = mpsc::channel::<String>();
    let mut readers = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        readers.push(relay(stdout, tx.clone()));
    }
    if let Some(stderr) = child.stderr.take() {
        readers.push(relay(stderr, tx.clone()));
    }
    drop(tx);
    let mut tail: Vec<String> = Vec::new();
    let mut wall = false;
    for line in rx {
        let line = mask(&line, secrets);
        let _ = writeln!(out, "  {} | {line}", inv.step.name());
        if classify(None, &line) == Refusal::Wall {
            wall = true;
        }
        tail.push(line);
        if tail.len() > TAIL_LINES {
            tail.remove(0);
        }
    }
    for r in readers {
        let _ = r.join();
    }
    let status = child
        .wait()
        .map_err(|e| Error::Engine(format!("waiting for the engine failed: {e}")))?;
    Ok(Outcome {
        status: status.code().unwrap_or(-1),
        wall,
        tail,
    })
}

fn relay<R: std::io::Read + Send + 'static>(
    stream: R,
    tx: mpsc::Sender<String>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stream);
        let mut buf = Vec::new();
        loop {
            buf.clear();
            match reader.read_until(b'\n', &mut buf) {
                Ok(0) | Err(_) => return,
                Ok(_) => {
                    let line = String::from_utf8_lossy(&buf).trim_end().to_owned();
                    if tx.send(line).is_err() {
                        return;
                    }
                }
            }
        }
    })
}

/// A program that is being replaced answers "text file busy" for a moment; wait it out briefly.
fn spawn(cmd: &mut Command, program: &str) -> Result<std::process::Child> {
    let mut attempts = 0;
    loop {
        match cmd.spawn() {
            Ok(child) => return Ok(child),
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && attempts < 20 => {
                attempts += 1;
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                return Err(Error::Engine(format!(
                    "cannot start the engine `{program}`: {e} (set engine.program in the job file)"
                )));
            }
        }
    }
}

/// The engine's exit statuses, in words.
fn describe(status: i32) -> &'static str {
    match status {
        1 => "its command line was refused",
        2 => "it could not connect",
        3 => "the account was not found or the login was refused",
        4 => "the archive belongs to a different source; use a new archive file for a new source",
        5 => "some objects failed; a rerun continues where this one stopped",
        6 => "a prune was aborted",
        7 => "the archive file could not be used",
        8 => "it was interrupted",
        _ => "it ended abnormally",
    }
}

/// Turns the engine's outcome into success, a pause (the provider's wall) or a failure.
pub fn judge(inv: &Invocation, o: &Outcome) -> Result<()> {
    if o.status == 0 {
        return Ok(());
    }
    let last = o
        .tail
        .iter()
        .rev()
        .find(|l| !l.trim().is_empty())
        .cloned()
        .unwrap_or_default();
    if o.wall {
        return Err(Error::Wall(format!(
            "the provider stopped the {} step (last answer: {last}); run again later, it resumes",
            inv.step.name()
        )));
    }
    Err(Error::Engine(format!(
        "the {} step ended with status {}: {} (last line: {last})",
        inv.step.name(),
        o.status,
        describe(o.status)
    )))
}

#[derive(Debug, Default)]
pub struct RunOptions {
    /// Plan only: the engine writes nothing.
    pub dry_run: bool,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct RunReport {
    pub imported: bool,
    pub exported: bool,
    /// Steps not run, with the reason.
    pub skipped: Vec<String>,
    /// A sorted run: what was fetched from the source into the staging tree.
    pub fetched: Option<fetch::FetchReport>,
    /// A sorted run: what is still to be fetched (shown by a dry run).
    pub plan: Option<fetch::Plan>,
    /// Things the person running it should know.
    pub notes: Vec<String>,
}

/// Runs the job: the import, then the export. Both are safe to repeat; a rerun converges.
pub fn run(job: &Job, opts: &RunOptions, out: &mut dyn Write) -> Result<RunReport> {
    if job.source.kind == SourceKind::Jmap {
        return Err(Error::Config(
            "a jmap source is at the target already: there is nothing to copy (use `cmli place`)"
                .into(),
        ));
    }
    if let Some(sorting) = &job.sorting {
        sorting.one_account("run")?;
        let imap = crate::imap::Options {
            allow_cleartext: job.source.allow_cleartext,
            ..crate::imap::Options::default()
        };
        return run_sorted(job, opts, imap, out);
    }
    preflight(job)?;
    // Both secrets are read before anything starts, so a missing one fails now and not after hours.
    let import = import_invocation(job, opts.dry_run)?;
    let export = export_invocation(job, opts.dry_run)?;
    let secrets: Vec<&str> = [&import, &export]
        .iter()
        .filter_map(|i| i.password.as_ref().map(|p| p.expose()))
        .collect();
    let mut report = RunReport::default();
    // The engine creates an empty archive file even for a dry run, so what counts is whether one was there before.
    let archive_existed = job.archive()?.path.exists();

    let _ = writeln!(out, "import: {}", import.display());
    judge(&import, &execute(&import, &secrets, out)?)?;
    report.imported = true;

    if opts.dry_run && !archive_existed {
        // A dry run copies nothing into the archive, so there is nothing yet to plan an export from.
        report.skipped.push(
            "export: a dry run copies nothing into the archive, so there is nothing to plan it from"
                .into(),
        );
        return Ok(report);
    }
    let _ = writeln!(out, "export: {}", export.display());
    judge(&export, &execute(&export, &secrets, out)?)?;
    report.exported = true;
    Ok(report)
}

/// The outcomes in the inventory must be the ones this table gives, over a survey that was read to the end.
pub(crate) fn check_outcomes(store: &Store, table: &Table) -> Result<()> {
    let count: i64 = store
        .db()
        .query_row("SELECT COUNT(*) FROM outcomes", [], |r| r.get(0))
        .map_err(|e| Error::Io(format!("the inventory: {e}")))?;
    if count == 0 {
        return Err(Error::Refused(
            "the inventory holds no outcomes: run `cmli sort` first".into(),
        ));
    }
    if store.meta("table_hash")?.as_deref() != Some(table.hash.as_str()) {
        return Err(Error::Refused(
            "the outcomes in the inventory were made with another version of the sorting table: run `cmli sort` again".into(),
        ));
    }
    let unfinished: i64 = store
        .db()
        .query_row(
            "SELECT COUNT(*) FROM folders WHERE done = 0 AND read = 1",
            [],
            |r| r.get(0),
        )
        .map_err(|e| Error::Io(format!("the inventory: {e}")))?;
    if unfinished > 0 {
        return Err(Error::Refused(format!(
            "the survey did not finish reading {unfinished} folders, so the outcomes miss mail: run the survey again, then sort"
        )));
    }
    let outstanding: i64 = store
        .db()
        .query_row(
            "SELECT COUNT(*) FROM messages WHERE id NOT IN (SELECT message FROM outcomes)",
            [],
            |r| r.get(0),
        )
        .map_err(|e| Error::Io(format!("the inventory: {e}")))?;
    if outstanding > 0 {
        return Err(Error::Refused(format!(
            "{outstanding} messages of the inventory have no outcome (the survey ran after the sort): run `cmli sort` again"
        )));
    }
    Ok(())
}

/// A run that follows the sorter: fetch only the messages it kept into the staging tree, then the engine's
/// import of that tree and its export to the target. Every step can be repeated.
pub fn run_sorted(
    job: &Job,
    opts: &RunOptions,
    imap: crate::imap::Options,
    out: &mut dyn Write,
) -> Result<RunReport> {
    if job.source.kind != SourceKind::Imap {
        return Err(Error::Config(
            "a sorted run reads an IMAP source; a Takeout or Maildir tree is not supported by it yet".into(),
        ));
    }
    preflight(job)?;
    let sorting = job.sorting()?;
    let table = Table::for_job(sorting)?;
    let mut store = Store::open_existing_rw(job.inventory_path()?)?;
    check_outcomes(&store, &table)?;
    let staging_path = job.staging()?;
    let staging = Staging::at(&staging_path);
    let plan = fetch::plan(&store, &staging)?;
    if plan.moved > 0 {
        return Err(Error::Refused(format!(
            "{} messages were fetched into another folder than the sorting table now names. They are at the target \
             already and a run does not move mail there: change the table back, or move them at the target by hand",
            plan.moved
        )));
    }
    let mut report = RunReport::default();
    let review: i64 = store
        .db()
        .query_row(
            "SELECT COUNT(*) FROM outcomes WHERE kind = 'review'",
            [],
            |r| r.get(0),
        )
        .map_err(|e| Error::Io(format!("the inventory: {e}")))?;
    if review > 0 {
        report.notes.push(format!(
            "{review} messages wait in review: nothing is fetched or imported for them"
        ));
    }
    // Both secrets are read before anything starts, so a missing one fails now and not after hours.
    let import = staged_import_invocation(job, opts.dry_run)?;
    let export = export_invocation(job, opts.dry_run)?;
    job.source
        .password
        .as_ref()
        .ok_or_else(|| Error::Config("source.password is required".into()))?
        .resolve()?;
    let secrets: Vec<&str> = export.password.iter().map(|p| p.expose()).collect();

    if opts.dry_run {
        report.skipped.push(format!(
            "fetch: {} messages ({} bytes) would be read into {}, {} are already there",
            plan.todo,
            plan.todo_bytes,
            staging_path.display(),
            plan.done
        ));
        report.skipped.push(format!("import: {}", import.display()));
        report.skipped.push(format!("export: {}", export.display()));
        report.plan = Some(plan);
        return Ok(report);
    }

    let staging = Staging::open(&staging_path)?;
    let fetched = fetch::run(job, &mut store, &plan, &staging, imap, out)?;
    if fetched.vanished > 0 {
        report.notes.push(format!(
            "{} kept messages were no longer at the source when they were asked for; run the survey and sort again to account for them",
            fetched.vanished
        ));
    }
    report.fetched = Some(fetched);
    drop(store);

    let _ = writeln!(out, "import: {}", import.display());
    judge(&import, &execute(&import, &secrets, out)?)?;
    report.imported = true;
    let _ = writeln!(out, "export: {}", export.display());
    judge(&export, &execute(&export, &secrets, out)?)?;
    report.exported = true;
    Ok(report)
}

fn preflight(job: &Job) -> Result<()> {
    let archive = &job.archive()?.path;
    let parent = archive
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if !parent.is_dir() {
        return Err(Error::Config(format!(
            "the folder for the archive does not exist: {}",
            parent.display()
        )));
    }
    if archive.is_dir() {
        return Err(Error::Config(format!(
            "the archive path is a directory: {}",
            archive.display()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job(source: &str) -> Job {
        let text = format!(
            "[source]\n{source}\n\n[target]\nurl = \"https://mail.example.net\"\nuser = \"admin%person\"\npassword = \"file:/dev/null\"\naccount = \"person\"\n\n[archive]\npath = \"/var/tmp/cmli/a.sqlite\"\n"
        );
        Job::parse(&text, "test").unwrap()
    }

    /// A scratch directory that removes itself.
    struct Scratch(std::path::PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn imap_job() -> (Job, Scratch) {
        // References to files with content, so that the secrets can be read.
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "cmli-engine-unit-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let (source_pw, target_pw) = (dir.join("source.pw"), dir.join("target.pw"));
        std::fs::write(&source_pw, "source-secret\n").unwrap();
        std::fs::write(&target_pw, "target-secret\n").unwrap();
        let mut j = job(&format!(
            "kind = \"imap\"\nurl = \"imaps://imap.example.org\"\nuser = \"person@example.org\"\npassword = \"file:{}\"\nskip_roles = [\"junk\", \"trash\"]\nexclude = [\"^Old\"]",
            source_pw.display()
        ));
        j.target.as_mut().unwrap().password = crate::secret::SecretRef::File(target_pw);
        (j, Scratch(dir))
    }

    #[test]
    fn the_import_names_the_source_and_never_carries_the_password() {
        let (j, _scratch) = imap_job();
        let inv = import_invocation(&j, false).unwrap();
        let args = inv.args_lossy();
        assert_eq!(&args[..2], ["import", "imap"]);
        assert!(
            args.windows(2)
                .any(|w| w == ["--url", "imaps://imap.example.org"])
        );
        assert!(
            args.windows(2)
                .any(|w| w == ["--auth-basic", "person@example.org"])
        );
        assert_eq!(args.iter().filter(|a| *a == "--exclude-special").count(), 2);
        assert!(args.windows(2).any(|w| w == ["--exclude", "^Old"]));
        assert_eq!(args.last().unwrap(), "/var/tmp/cmli/a.sqlite");
        assert!(inv.password.is_some());
        assert!(!inv.display().contains("secret"), "{}", inv.display());
        assert!(
            !args
                .iter()
                .any(|a| a.starts_with("--auth-password") || a == "--allow-source-change")
        );
    }

    #[test]
    fn the_export_is_mail_only_and_never_prunes() {
        let (j, _scratch) = imap_job();
        let inv = export_invocation(&j, false).unwrap();
        let args = inv.args_lossy();
        assert_eq!(args[0], "export");
        assert!(args.windows(2).any(|w| w == ["--objects", "mailbox,email"]));
        assert!(args.windows(2).any(|w| w == ["--account-name", "person"]));
        assert!(
            args.windows(2)
                .any(|w| w == ["--auth-basic", "admin%person"])
        );
        for forbidden in [
            "--prune",
            "--yes",
            "--update-keywords",
            "--auth-password",
            "--allow-invalid-certs",
        ] {
            assert!(
                !args.iter().any(|a| a == forbidden),
                "{forbidden} must never be passed"
            );
        }
        assert!(!inv.display().contains("secret"));
    }

    #[test]
    fn a_dry_run_and_a_pinned_certificate_reach_the_engine() {
        let (mut j, _scratch) = imap_job();
        j.target.as_mut().unwrap().tls_pin = Some("ab:cd".into());
        let args = export_invocation(&j, true).unwrap().args_lossy();
        assert!(args.iter().any(|a| a == "--dry-run"));
        assert!(args.windows(2).any(|w| w == ["--tls-pin", "ab:cd"]));
        assert!(
            import_invocation(&j, true)
                .unwrap()
                .args_lossy()
                .iter()
                .any(|a| a == "--dry-run")
        );
    }

    #[test]
    fn takeout_and_maildir_sources_name_their_tree_before_the_archive() {
        let t =
            import_invocation(&job("kind = \"takeout\"\npath = \"/data/takeout\""), false).unwrap();
        assert_eq!(
            t.args_lossy(),
            [
                "import",
                "takeout",
                "/data/takeout",
                "/var/tmp/cmli/a.sqlite"
            ]
        );
        assert!(t.password.is_none());
        let m = import_invocation(
            &job("kind = \"maildir\"\npath = \"/data/mail\"\nexclude = [\"^Spam\"]"),
            false,
        )
        .unwrap();
        assert_eq!(
            m.args_lossy(),
            [
                "import",
                "maildir",
                "--exclude",
                "^Spam",
                "/data/mail",
                "/var/tmp/cmli/a.sqlite"
            ]
        );
    }

    #[test]
    fn options_an_engine_source_cannot_honour_are_refused_at_load() {
        let text = |extra: &str| {
            format!(
                "[source]\nkind = \"takeout\"\npath = \"/d\"\n{extra}\n[target]\nurl = \"https://m.example.net\"\nuser = \"a\"\npassword = \"env:X\"\naccount = \"p\"\n[archive]\npath = \"/a\"\n"
            )
        };
        assert!(Job::parse(&text("exclude = [\"x\"]"), "t").is_err());
        assert!(Job::parse(&text("skip_roles = [\"junk\"]"), "t").is_err());
        assert!(Job::parse(&text(""), "t").is_ok());
    }

    #[test]
    fn secrets_are_masked_in_what_the_engine_prints() {
        assert_eq!(
            mask("login failed for hunter22 (hunter22)", &["hunter22"]),
            "login failed for *** (***)"
        );
        assert_eq!(
            mask("abc", &["a"]),
            "abc",
            "a secret that short is not masked"
        );
        assert_eq!(mask("nothing here", &["hunter22"]), "nothing here");
    }

    #[test]
    fn an_exit_status_is_judged_by_what_the_engine_said() {
        let inv = import_invocation(&job("kind = \"takeout\"\npath = \"/d\""), false).unwrap();
        let ok = Outcome {
            status: 0,
            wall: false,
            tail: vec![],
        };
        assert!(judge(&inv, &ok).is_ok());
        let wall = Outcome {
            status: 5,
            wall: true,
            tail: vec!["[ALERT] bandwidth".into()],
        };
        let e = judge(&inv, &wall).unwrap_err();
        assert!(matches!(e, Error::Wall(_)));
        assert_eq!(e.status(), 75);
        let failed = Outcome {
            status: 4,
            wall: false,
            tail: vec!["x".into()],
        };
        let e = judge(&inv, &failed).unwrap_err().to_string();
        assert!(e.contains("different source"), "{e}");
    }
}
