// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! A sorted run: only the messages the sorter kept are fetched, into a Maildir tree laid out as the sorter
//! decided, and the engine then reads that tree. The source is a throwaway server on a loopback port and the
//! engine a stand-in program that records how it was started.

use crate::fake_imap::{Fake, State, folder, msg};
use crate::inventory::{gmail_account, quick};
use crate::support::{TempDir, mail};
use cmli::engine::{self, RunOptions};
use cmli::error::Error;
use cmli::inventory::Store;
use cmli::job::Job;
use cmli::sorting::{self, Table};
use cmli::survey;
use std::path::PathBuf;

const TARGET_SECRET: &str = "target-secret-value";

/// The throwaway Gmail account's table: what he sent, drafts, spam and trash left alone, the shop, the bank,
/// people he wrote to. One message (the colleague) is taken by no row and waits in review.
const GMAIL_TABLE: &str = r#"
version = 1

[[row]]
name = "what he sent"
role = "sent"
when = { sent = true }

[[row]]
name = "drafts"
role = "drafts"
when = { label = "\\Draft" }

[[row]]
name = "spam and trash stay where they are"
leave = true
when = { folder = ["[Gmail]/Spam", "[Gmail]/Trash"] }

[[row]]
name = "shop"
to = "me+shop@example.org"
when = { plus = "shop" }

[[row]]
name = "bank"
to = "me+bank@example.org"
when = { plus = "bank", from_domain = "example.com" }

[[row]]
name = "people he wrote to"
to = "me@example.org"
when = { he_wrote = true }
"#;

struct Setup {
    dir: TempDir,
    job_file: PathBuf,
    staging: PathBuf,
}

impl Setup {
    fn job(&self) -> Job {
        Job::load(&self.job_file).unwrap()
    }

    fn inventory(&self) -> PathBuf {
        self.dir.path().join("inventory.sqlite")
    }

    fn engine_log(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("engine.log")).unwrap_or_default()
    }

    fn sort(&self) -> sorting::SortReport {
        let job = self.job();
        let s = job.sorting().unwrap();
        let table = Table::load(&s.table, &s.addresses).unwrap();
        let mut store = Store::open_existing_rw(&self.inventory()).unwrap();
        sorting::record(&mut store, &table, &job.limits).unwrap()
    }

    fn survey(&self) {
        survey::run_with(&self.job(), quick()).unwrap();
    }

    fn files(&self, dir: &str) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.staging.join(dir).join("cur"))
            .map(|d| {
                d.flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        names
    }

    fn count(&self, sql: &str) -> i64 {
        rusqlite::Connection::open(self.inventory())
            .unwrap()
            .query_row(sql, [], |r| r.get(0))
            .unwrap()
    }
}

fn setup(label: &str, url: &str, table: &str) -> Setup {
    let dir = TempDir::new(label);
    let source_pw = dir.write("source.pw", "pw\n");
    let target_pw = dir.write("target.pw", format!("{TARGET_SECRET}\n"));
    let table_file = dir.write("table.toml", table);
    let log = dir.path().join("engine.log");
    let engine = dir.executable(
        "engine",
        &format!(
            "#!/bin/sh\necho \"$*\" >> '{log}'\necho \"password=${{VANDELAY_PASSWORD-none}}\" >> '{log}'\n",
            log = log.display()
        ),
    );
    let staging = dir.path().join("archive.sqlite.maildir");
    let job_file = dir.write(
        "job.toml",
        format!(
            "[source]\nkind = \"imap\"\nurl = \"{url}\"\nuser = \"user\"\npassword = \"file:{}\"\nallow_cleartext = true\n\n[inventory]\npath = \"{}\"\n\n[sorting]\ntable = \"{}\"\naddresses = [\"me@example.org\"]\n\n[target]\nurl = \"https://mail.example.net\"\nuser = \"admin%person\"\npassword = \"file:{}\"\naccount = \"person\"\n\n[archive]\npath = \"{}\"\n\n[engine]\nprogram = \"{}\"\n",
            source_pw.display(),
            dir.path().join("inventory.sqlite").display(),
            table_file.display(),
            target_pw.display(),
            dir.path().join("archive.sqlite").display(),
            engine.display()
        ),
    );
    Setup {
        dir,
        job_file,
        staging,
    }
}

fn run(s: &Setup) -> Result<engine::RunReport, Error> {
    engine::run_sorted(&s.job(), &RunOptions::default(), quick(), &mut Vec::new())
}

/// An account without Gmail's extension: an inbox and a folder `Old`, three and two messages.
fn plain_account() -> State {
    let m = |id: &str, from: &str| {
        mail(
            &[
                ("Message-ID", id),
                ("From", from),
                ("To", "me@example.org"),
                ("Subject", "hello"),
            ],
            "body of the message",
        )
    };
    State {
        user: "user".into(),
        password: "pw".into(),
        folders: vec![
            folder(
                "INBOX",
                &[],
                vec![
                    msg(1, &["\\Seen"], m("<i1@x>", "a@x.example"))
                        .dated("01-Jan-2020 10:00:00 +0000"),
                    msg(2, &[], m("<i2@x>", "b@x.example")).dated("02-Jan-2020 10:00:00 +0000"),
                    msg(
                        3,
                        &["\\Seen", "\\Answered", "\\Flagged"],
                        m("<i3@x>", "c@x.example"),
                    )
                    .dated("03-Jan-2020 10:00:00 +0000"),
                ],
            ),
            folder(
                "Old",
                &[],
                vec![
                    msg(10, &["\\Seen"], m("<o1@x>", "d@x.example"))
                        .dated("01-Feb-2019 10:00:00 +0000"),
                    msg(11, &["\\Seen"], m("<o2@x>", "e@x.example"))
                        .dated("02-Feb-2019 10:00:00 +0000"),
                ],
            ),
        ],
        ..State::default()
    }
}

const PLAIN_TABLE: &str = r#"
version = 1
[[row]]
name = "inbox"
to = "me@example.org"
when = { folder = "INBOX" }
[[row]]
name = "old"
to = "me+old.mail@example.org"
when = { folder = "Old" }
"#;

#[test]
fn a_sorted_run_fetches_only_what_was_kept_into_the_folders_the_sorter_chose() {
    let fake = Fake::start(gmail_account());
    let s = setup("fetch-gmail", &fake.url(), GMAIL_TABLE);
    s.survey();
    let sorted = s.sort();
    assert_eq!(sorted.totals.to_fetch_messages, 7);

    let before = fake.verbs().len();
    let report = run(&s).unwrap();
    let fetched = report.fetched.as_ref().unwrap();
    assert_eq!(fetched.fetched, 7);
    assert_eq!(fetched.vanished, 0);
    assert!(report.imported && report.exported);
    assert!(
        report
            .notes
            .iter()
            .any(|n| n.contains("1 messages wait in review")),
        "{:?}",
        report.notes
    );

    // the source was only read: no store, no copy, no expunge, nothing selected for writing
    let verbs = fake.verbs()[before..].to_vec();
    for verb in &verbs {
        assert!(
            matches!(
                verb.as_str(),
                "CAPABILITY" | "LOGIN" | "AUTHENTICATE" | "EXAMINE" | "UID FETCH" | "LOGOUT"
            ),
            "unexpected command {verb}: {verbs:?}"
        );
    }
    // only the folder with kept mail was opened, and only the kept uids were asked for
    assert_eq!(verbs.iter().filter(|v| *v == "EXAMINE").count(), 1);
    let log = fake.fetch_log();
    let asks: Vec<&String> = log.iter().filter(|l| l.starts_with("UID FETCH")).collect();
    assert_eq!(asks.len(), 1, "{asks:?}");
    assert!(asks[0].starts_with("UID FETCH 1:6,8 "), "{}", asks[0]);
    assert!(asks[0].contains("BODY.PEEK[]"), "{}", asks[0]);

    // the tree: the inbox is the root, folders are `.name`, special folders have the engine's own names
    assert_eq!(s.files("").len(), 2, "two messages from people he wrote to");
    assert_eq!(s.files(".shop").len(), 2);
    assert_eq!(s.files(".bank").len(), 1);
    assert_eq!(s.files(".Sent").len(), 1);
    assert_eq!(s.files(".Drafts").len(), 1);
    assert!(!s.staging.join(".Trash").exists() && !s.staging.join(".Junk").exists());
    let shop = s.files(".shop");
    assert!(shop[0].starts_with("1619863200."), "{shop:?}"); // 01-May-2021 10:00 UTC
    assert!(
        shop[0].ends_with(".cmli:2,"),
        "unread has no flag: {shop:?}"
    );
    assert!(shop[1].ends_with(".cmli:2,S"), "{shop:?}");
    // the bytes are the message as the source holds it
    let kept = std::fs::read(s.staging.join(".bank/cur").join(&s.files(".bank")[0])).unwrap();
    assert!(String::from_utf8_lossy(&kept).contains("Message-ID: <b1@x>"));
    // and the inventory knows every file with its digest
    assert_eq!(
        s.count("SELECT COUNT(*) FROM fetched WHERE state = 'kept' AND length(sha256) = 64"),
        7
    );

    // the engine got the tree, then the target, and only the export has a password
    let engine_log = s.engine_log();
    let lines: Vec<&str> = engine_log.lines().collect();
    assert_eq!(lines.len(), 4, "{engine_log}");
    assert!(
        lines[0].starts_with("import maildir ") && lines[0].contains("archive.sqlite.maildir"),
        "{engine_log}"
    );
    assert_eq!(lines[1], "password=none");
    assert!(lines[2].starts_with("export "), "{engine_log}");
    assert_eq!(lines[3], format!("password={TARGET_SECRET}"));
    // staging files are private
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(s.staging.join(".bank/cur").join(&s.files(".bank")[0]))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // a second run fetches nothing and reads nothing, and the engine is started again (it converges)
    let before = fake.verbs().len();
    let again = run(&s).unwrap();
    assert_eq!(again.fetched.as_ref().unwrap().fetched, 0);
    assert_eq!(again.fetched.as_ref().unwrap().already, 7);
    assert_eq!(
        fake.verbs().len(),
        before,
        "not even a connection is opened"
    );
    assert_eq!(s.files(".shop").len(), 2);
    assert_eq!(s.engine_log().lines().count(), 8);
}

#[test]
fn a_run_that_hits_the_wall_goes_on_where_it_stopped_and_never_fetches_twice() {
    let fake = Fake::start(plain_account());
    let s = setup("fetch-wall", &fake.url(), PLAIN_TABLE);
    s.survey();
    s.sort();
    // the second folder's command meets the provider's bandwidth wall
    fake.state.lock().unwrap().refuse_body_from = Some((
        2,
        "ALERT".into(),
        "Account exceeded command or bandwidth limits.".into(),
    ));
    let err = run(&s).unwrap_err();
    assert!(matches!(err, Error::Wall(_)), "{err}");
    assert_eq!(err.status(), 75);
    assert_eq!(s.files("").len(), 3, "the first folder arrived");
    assert!(s.files(".old&AC4-mail").is_empty());
    assert_eq!(s.count("SELECT COUNT(*) FROM fetched"), 3);
    assert_eq!(
        s.engine_log(),
        "",
        "the engine is not started on a part of the mail"
    );

    fake.state.lock().unwrap().refuse_body_from = None;
    let asked_before = fake
        .fetch_log()
        .iter()
        .filter(|l| l.starts_with("UID FETCH"))
        .count();
    let report = run(&s).unwrap();
    let fetched = report.fetched.unwrap();
    assert_eq!((fetched.fetched, fetched.already), (2, 3));
    assert_eq!(
        s.files(".old&AC4-mail").len(),
        2,
        "a dot in a plus part is one folder name"
    );
    let asks: Vec<String> = fake
        .fetch_log()
        .into_iter()
        .filter(|l| l.starts_with("UID FETCH"))
        .skip(asked_before)
        .collect();
    assert_eq!(asks.len(), 1);
    assert!(asks[0].starts_with("UID FETCH 10:11 "), "{}", asks[0]);
    assert_eq!(s.engine_log().lines().count(), 4);
    // flags and arrival time survive in the name
    let inbox = s.files("");
    assert!(
        inbox[0].starts_with("1577872800.") && inbox[0].ends_with(":2,S"),
        "{inbox:?}"
    );
    assert!(inbox[1].ends_with(":2,"), "{inbox:?}");
    assert!(inbox[2].ends_with(":2,FRS"), "{inbox:?}");
}

#[test]
fn a_file_that_is_missing_or_cut_short_is_fetched_again() {
    let fake = Fake::start(plain_account());
    let s = setup("fetch-damaged", &fake.url(), PLAIN_TABLE);
    s.survey();
    s.sort();
    run(&s).unwrap();
    let files = s.files("");
    std::fs::remove_file(s.staging.join("cur").join(&files[0])).unwrap();
    std::fs::write(s.staging.join("cur").join(&files[1]), b"cut").unwrap();
    let report = run(&s).unwrap();
    assert_eq!(report.fetched.unwrap().fetched, 2);
    assert_eq!(s.files(""), files, "the same names, never a copy");
    let whole = std::fs::read(s.staging.join("cur").join(&files[1])).unwrap();
    assert!(String::from_utf8_lossy(&whole).contains("Message-ID: <i2@x>"));
}

#[test]
fn a_renumbered_folder_is_refused_and_a_vanished_message_is_counted_not_retried() {
    let fake = Fake::start(plain_account());
    let s = setup("fetch-changes", &fake.url(), PLAIN_TABLE);
    s.survey();
    s.sort();
    {
        let mut st = fake.state.lock().unwrap();
        st.folders
            .iter_mut()
            .find(|f| f.name == "Old")
            .unwrap()
            .uidvalidity = 2000;
    }
    let err = run(&s).unwrap_err();
    assert!(matches!(err, Error::Refused(_)), "{err}");
    assert!(err.to_string().contains("renumbered"), "{err}");
    assert!(err.to_string().contains("Old"), "{err}");
    assert_eq!(s.engine_log(), "");

    {
        let mut st = fake.state.lock().unwrap();
        let f = st.folders.iter_mut().find(|f| f.name == "Old").unwrap();
        f.uidvalidity = 1000;
        f.messages.retain(|m| m.uid != 11);
    }
    let report = run(&s).unwrap();
    let fetched = report.fetched.as_ref().unwrap();
    assert_eq!(fetched.vanished, 1);
    assert!(
        report
            .notes
            .iter()
            .any(|n| n.contains("no longer at the source")),
        "{:?}",
        report.notes
    );
    assert_eq!(
        s.count("SELECT COUNT(*) FROM fetched WHERE state = 'gone'"),
        1
    );
    let again = run(&s).unwrap();
    assert_eq!(again.fetched.unwrap().fetched, 0);
    assert_eq!(again.notes.len(), 0, "it is not asked for again");
}

#[test]
fn the_outcomes_must_exist_and_belong_to_the_table_and_a_whole_survey() {
    let fake = Fake::start(plain_account());
    let s = setup("fetch-checks", &fake.url(), PLAIN_TABLE);
    s.survey();
    let err = run(&s).unwrap_err();
    assert!(matches!(err, Error::Refused(_)), "{err}");
    assert!(err.to_string().contains("cmli sort"), "{err}");

    s.sort();
    // the table is edited after the sort: the outcomes are no longer its outcomes
    let table = s.dir.path().join("table.toml");
    let text = std::fs::read_to_string(&table).unwrap();
    std::fs::write(&table, text.replace("me+old.mail@", "me+older@")).unwrap();
    let err = run(&s).unwrap_err();
    assert!(err.to_string().contains("another version"), "{err}");
    std::fs::write(&table, text).unwrap();

    // a survey after the sort adds messages without an outcome
    fake.state
        .lock()
        .unwrap()
        .folders
        .iter_mut()
        .find(|f| f.name == "Old")
        .unwrap()
        .messages
        .push(msg(
            12,
            &[],
            mail(&[("Message-ID", "<o3@x>"), ("From", "f@x.example")], "late"),
        ));
    s.survey();
    let err = run(&s).unwrap_err();
    assert!(err.to_string().contains("no outcome"), "{err}");
    assert!(!s.staging.exists(), "nothing was written");
    assert_eq!(s.engine_log(), "");
}

#[test]
fn a_dry_run_plans_and_writes_nothing_and_starts_nothing() {
    let fake = Fake::start(gmail_account());
    let s = setup("fetch-dry", &fake.url(), GMAIL_TABLE);
    s.survey();
    s.sort();
    let before = fake.verbs().len();
    let report = engine::run_sorted(
        &s.job(),
        &RunOptions { dry_run: true },
        quick(),
        &mut Vec::new(),
    )
    .unwrap();
    let plan = report.plan.as_ref().unwrap();
    assert_eq!((plan.kept, plan.todo, plan.done), (7, 7, 0));
    assert_eq!(plan.dirs[".shop"], 2);
    assert_eq!(plan.dirs[""], 2);
    assert_eq!(plan.dirs[".Sent"], 1);
    assert!(plan.todo_bytes > 500);
    assert!(!report.imported && !report.exported && report.fetched.is_none());
    assert_eq!(fake.verbs().len(), before, "no connection");
    assert!(!s.staging.exists());
    assert_eq!(s.engine_log(), "");
    let text = cmli::fetch::render(plan);
    assert!(text.contains("7 to fetch"), "{text}");
    assert!(text.contains("(inbox)") && text.contains(".shop"), "{text}");

    // the command shows the same
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_cmli"))
        .args(["run", "--dry-run", "--job"])
        .arg(&s.job_file)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(text.contains("7 to fetch"), "{text}");
    assert!(text.contains("note: 1 messages wait in review"), "{text}");
}

#[test]
fn a_sorted_run_needs_an_imap_source() {
    let s = setup("fetch-source", "imap://127.0.0.1:1", PLAIN_TABLE);
    let text = std::fs::read_to_string(&s.job_file).unwrap();
    let (_, rest) = text.split_once("[inventory]").unwrap();
    std::fs::write(
        &s.job_file,
        format!("[source]\nkind = \"takeout\"\npath = \"/nonexistent\"\n\n[inventory]{rest}"),
    )
    .unwrap();
    let err = run(&s).unwrap_err();
    assert!(matches!(err, Error::Config(_)), "{err}");
    assert!(err.to_string().contains("IMAP source"), "{err}");
}

#[test]
fn mail_that_is_at_the_target_is_not_moved_by_a_changed_table() {
    let fake = Fake::start(plain_account());
    let s = setup("fetch-moved", &fake.url(), PLAIN_TABLE);
    s.survey();
    s.sort();
    run(&s).unwrap();
    let engine_calls = s.engine_log().lines().count();
    // the table now sends the inbox's mail to a folder: it is at the target already, in the inbox
    let table = s.dir.path().join("table.toml");
    let text = std::fs::read_to_string(&table).unwrap();
    std::fs::write(
        &table,
        text.replace("to = \"me@example.org\"", "to = \"me+later@example.org\""),
    )
    .unwrap();
    s.sort();
    let err = run(&s).unwrap_err();
    assert!(matches!(err, Error::Refused(_)), "{err}");
    assert!(err.to_string().contains("3 messages"), "{err}");
    assert!(err.to_string().contains("does not move mail"), "{err}");
    assert_eq!(
        s.engine_log().lines().count(),
        engine_calls,
        "the engine did not run"
    );
    assert!(
        !s.staging.join(".later").exists(),
        "nothing was fetched into the new folder"
    );
}
