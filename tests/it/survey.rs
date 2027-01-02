// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

use crate::fake_imap::{Fake, State, folder, msg};
use crate::support::{TempDir, message};
use cmli::error::Error;
use cmli::imap::Options;
use cmli::inventory::Store;
use cmli::job::Job;
use cmli::survey;
use std::time::Duration;

fn quick() -> Options {
    Options {
        allow_cleartext: true,
        retry_base: Duration::from_millis(1),
        ..Options::default()
    }
}

fn imap_job(dir: &TempDir, url: &str, extra_source: &str, limits: &str) -> Job {
    let secret = dir.write("source.secret", "pw\n");
    let text = format!(
        "[source]\nkind = \"imap\"\nurl = \"{url}\"\nuser = \"user\"\npassword = \"file:{}\"\n{extra_source}\n\n[target]\nurl = \"https://mail.example.net\"\nuser = \"admin\"\npassword = \"env:NOT_USED\"\naccount = \"someone\"\n\n[archive]\npath = \"{}\"\n\n[limits]\n{limits}\n",
        secret.display(),
        dir.path().join("archive.sqlite").display()
    );
    Job::parse(&text, "test").unwrap()
}

fn gmail_state() -> State {
    let a = message("a@x", "one", "hello");
    let b = message("b@x", "two", "world");
    let big = message("c@x", "three", &"x".repeat(2000));
    let no_id = b"From: a@example.org\r\nSubject: no id\r\n\r\nbody\r\n".to_vec();
    State {
        user: "user".into(),
        password: "pw".into(),
        gmail: true,
        folders: vec![
            folder("[Gmail]", &["\\Noselect", "\\HasChildren"], vec![]),
            folder(
                "INBOX",
                &[],
                vec![msg(1, &[], a.clone()), msg(2, &["\\Seen"], b.clone())],
            ),
            folder("Receipts", &[], vec![msg(1, &["\\Seen"], b.clone())]),
            folder(
                "[Gmail]/All Mail",
                &["\\All"],
                vec![
                    msg(1, &[], a.clone()),
                    msg(2, &["\\Seen"], b),
                    msg(3, &["\\Seen"], big),
                    msg(4, &["\\Seen"], no_id),
                ],
            ),
            folder(
                "[Gmail]/Spam",
                &["\\Junk"],
                vec![msg(1, &[], message("s@x", "spam", "buy"))],
            ),
            folder(
                "[Gmail]/Trash",
                &["\\Trash"],
                vec![msg(1, &[], message("t@x", "gone", "bye"))],
            ),
        ],
        ..State::default()
    }
}

#[test]
fn a_gmail_survey_reads_through_all_mail_and_only_reads() {
    let dir = TempDir::new("gmail");
    let fake = Fake::start(gmail_state());
    let job = imap_job(
        &dir,
        &fake.url(),
        "skip_roles = [\"junk\", \"trash\"]",
        "max_message_size = 1000",
    );
    let s = survey::run_with(&job, quick()).unwrap();

    assert_eq!(s.enumeration, "all-mail");
    let by = |n: &str| {
        s.folders
            .iter()
            .find(|f| f.name == n)
            .unwrap_or_else(|| panic!("{n}"))
    };
    assert!(by("[Gmail]/All Mail").imported);
    assert_eq!(by("[Gmail]/All Mail").messages, 4);
    assert!(!by("INBOX").imported, "a label is read through All Mail");
    assert!(
        by("INBOX")
            .left_out_because
            .as_deref()
            .unwrap()
            .contains("All Mail")
    );
    assert!(!by("[Gmail]/Spam").imported);
    assert!(
        by("[Gmail]/Spam")
            .left_out_because
            .as_deref()
            .unwrap()
            .contains("junk")
    );
    assert!(!by("[Gmail]/Trash").imported);
    assert!(
        s.folders.iter().all(|f| f.name != "[Gmail]"),
        "a folder that cannot be opened is not listed"
    );
    assert_eq!(s.totals.messages, 4);
    assert_eq!(s.totals.over_size_limit, 1);
    assert_eq!(s.totals.without_message_id, 1);
    assert_eq!(s.totals.unseen, 1);
    assert_eq!(
        s.totals.mailboxes_to_create, 1,
        "Receipts is the one label that becomes a mailbox"
    );
    assert!(
        s.notes.iter().any(|n| n.contains("larger than")),
        "{:?}",
        s.notes
    );

    let verbs = fake.verbs();
    for v in &verbs {
        assert!(
            [
                "CAPABILITY",
                "AUTHENTICATE",
                "LIST",
                "EXAMINE",
                "UID SEARCH",
                "FETCH",
                "LOGOUT"
            ]
            .contains(&v.as_str()),
            "a survey sent {v}"
        );
    }
    assert!(verbs.iter().any(|v| v == "EXAMINE"));
}

#[test]
fn a_plain_imap_survey_reads_every_folder_it_is_allowed_to() {
    let dir = TempDir::new("plain");
    let state = State {
        user: "user".into(),
        password: "pw".into(),
        folders: vec![
            folder(
                "INBOX",
                &[],
                vec![
                    msg(1, &[], message("a@x", "a", "1")),
                    msg(2, &["\\Seen"], message("a@x", "a again", "2")),
                ],
            ),
            folder(
                "Sent",
                &["\\Sent"],
                vec![msg(1, &["\\Seen"], message("s@x", "s", "3"))],
            ),
            folder(
                "Old",
                &[],
                vec![msg(1, &["\\Seen"], message("o@x", "o", "4"))],
            ),
        ],
        ..State::default()
    };
    let fake = Fake::start(state);
    let job = imap_job(&dir, &fake.url(), "exclude = [\"^Old$\"]", "");
    let s = survey::run_with(&job, quick()).unwrap();
    assert_eq!(s.enumeration, "folders");
    assert_eq!(s.totals.messages, 3);
    assert_eq!(s.totals.folders_read, 2);
    let inbox = s.folders.iter().find(|f| f.name == "INBOX").unwrap();
    assert_eq!(
        (inbox.messages, inbox.unseen, inbox.repeated_message_id),
        (2, 1, 1)
    );
    assert!(!s.folders.iter().find(|f| f.name == "Old").unwrap().imported);
}

#[test]
fn only_a_whole_listing_of_the_folder_drops_a_message_from_the_inventory() {
    let dir = TempDir::new("vanished");
    let state = State {
        user: "user".into(),
        password: "pw".into(),
        folders: vec![folder(
            "INBOX",
            &[],
            (1..=4)
                .map(|n| msg(n, &[], message(&format!("m{n}@x"), "s", "1")))
                .collect(),
        )],
        ..State::default()
    };
    let fake = Fake::start(state);
    let kept = format!("[inventory]\npath = {:?}", dir.path().join("inv.sqlite"));
    let job = imap_job(&dir, &fake.url(), "", &kept);
    survey::run_with(&job, quick()).unwrap();
    let uids = || -> Vec<i64> {
        let store = Store::open_existing(job.inventory_path().unwrap()).unwrap();
        let mut st = store
            .db()
            .prepare("SELECT uid FROM messages ORDER BY uid")
            .unwrap();
        let rows = st.query_map([], |r| r.get(0)).unwrap();
        rows.map(|r| r.unwrap()).collect()
    };
    // a uid that FETCH leaves out, with nothing removed: it stays
    fake.state.lock().unwrap().fetch_omits = Some(2);
    survey::run_with(&job, quick()).unwrap();
    assert_eq!(uids(), [1, 2, 3, 4]);

    // one is removed at the source, and the listing is cut, then refused: the run fails and drops nothing
    fake.state.lock().unwrap().folders[0].messages.remove(2);
    fake.state.lock().unwrap().search_short = 1;
    let cut = survey::run_with(&job, quick()).unwrap_err().to_string();
    assert!(cut.contains("nothing was dropped"), "{cut}");
    assert_eq!(uids(), [1, 2, 3, 4]);
    fake.state.lock().unwrap().search_short = 0;
    fake.state.lock().unwrap().refuse_search = true;
    assert!(survey::run_with(&job, quick()).is_err());
    assert_eq!(uids(), [1, 2, 3, 4]);

    // the whole listing: only the removed one goes, also while FETCH still leaves another out
    fake.state.lock().unwrap().refuse_search = false;
    survey::run_with(&job, quick()).unwrap();
    assert_eq!(uids(), [1, 2, 4]);
}

#[test]
fn a_bandwidth_wall_ends_the_survey_for_later_and_keeps_the_exit_status() {
    let dir = TempDir::new("wall");
    let mut state = gmail_state();
    state.refuse_fetch_from = Some((
        2,
        "ALERT".into(),
        "Account exceeded command or bandwidth limits. (Failure)".into(),
    ));
    let fake = Fake::start(state);
    let job = imap_job(&dir, &fake.url(), "", "");
    let err = survey::run_with(&job, quick()).unwrap_err();
    assert!(matches!(err, Error::Wall(_)), "{err}");
    assert_eq!(err.status(), 75);
}

#[test]
fn a_busy_server_is_waited_out_and_the_survey_completes() {
    let dir = TempDir::new("busy");
    let mut state = gmail_state();
    state.transient_fetches = 2;
    let fake = Fake::start(state);
    let job = imap_job(&dir, &fake.url(), "skip_roles = [\"junk\", \"trash\"]", "");
    let s = survey::run_with(&job, quick()).unwrap();
    assert_eq!(s.totals.messages, 4);
}

#[test]
fn a_server_that_stays_busy_is_not_waited_on_forever() {
    let dir = TempDir::new("stuck");
    let mut state = gmail_state();
    state.transient_fetches = 1000;
    let fake = Fake::start(state);
    let job = imap_job(&dir, &fake.url(), "", "");
    let opts = Options {
        retry_attempts: 3,
        ..quick()
    };
    let err = survey::run_with(&job, opts).unwrap_err();
    assert!(matches!(err, Error::Wall(_)), "{err}");
}

#[test]
fn a_refused_login_names_the_refusal_and_never_the_password() {
    let dir = TempDir::new("login");
    let mut state = gmail_state();
    state.password = "something else".into();
    let fake = Fake::start(state);
    let job = imap_job(&dir, &fake.url(), "", "");
    let err = survey::run_with(&job, quick()).unwrap_err().to_string();
    assert!(err.contains("login was refused"), "{err}");
    assert!(!err.contains("pw"), "{err}");
}

#[test]
fn a_takeout_tree_is_counted_by_file_and_by_label() {
    let dir = TempDir::new("takeout");
    let mbox = "From 111@xxx Mon Mar 18 12:00:00 +0000 2024\nMessage-ID: <a@x>\nX-Gmail-Labels: Inbox,Unread\nSubject: one\n\nbody\n\nFrom 222@xxx Tue Mar 19 12:00:00 +0000 2024\nMessage-ID: <b@x>\nX-Gmail-Labels: Inbox,\"Receipts, 2021\"\nSubject: two\n\nbody\n";
    dir.write("Takeout/Mail/All mail Including Spam and Trash.mbox", mbox);
    dir.write("Takeout/Calendar/me.ics", "BEGIN:VCALENDAR\n");
    let text = format!(
        "[source]\nkind = \"takeout\"\npath = \"{}\"\n\n[target]\nurl = \"https://mail.example.net\"\nuser = \"a\"\npassword = \"env:X\"\naccount = \"x\"\n\n[archive]\npath = \"{}\"\n",
        dir.path().join("Takeout").display(),
        dir.path().join("a.sqlite").display()
    );
    let job = Job::parse(&text, "test").unwrap();
    let s = survey::run(&job).unwrap();
    assert_eq!(s.totals.messages, 2);
    assert_eq!(s.totals.unseen, 1);
    assert_eq!(s.labels["Inbox"], 2);
    assert_eq!(s.labels["Receipts, 2021"], 1);
    assert!(
        s.notes.iter().any(|n| n.contains("calendar or contact")),
        "{:?}",
        s.notes
    );
}

#[test]
fn a_maildir_tree_is_counted_by_folder() {
    let dir = TempDir::new("maildir");
    dir.write("mail/cur/1700000000.M1.host:2,S", message("a@x", "a", "1"));
    dir.write("mail/new/1700000001.M2.host", message("b@x", "b", "2"));
    dir.write(
        "mail/.Work/cur/1700000002.M3.host:2,S",
        message("c@x", "c", "3"),
    );
    std::fs::create_dir_all(dir.path().join("mail/tmp")).unwrap();
    let text = format!(
        "[source]\nkind = \"maildir\"\npath = \"{}\"\n\n[target]\nurl = \"https://mail.example.net\"\nuser = \"a\"\npassword = \"env:X\"\naccount = \"x\"\n\n[archive]\npath = \"{}\"\n",
        dir.path().join("mail").display(),
        dir.path().join("a.sqlite").display()
    );
    let s = survey::run(&Job::parse(&text, "test").unwrap()).unwrap();
    assert_eq!(s.totals.messages, 3);
    assert_eq!(s.totals.unseen, 1);
    assert_eq!(
        s.folders
            .iter()
            .map(|f| f.name.as_str())
            .collect::<Vec<_>>(),
        ["INBOX", "Work"]
    );
}

#[test]
fn the_command_prints_json_and_a_bad_job_exits_with_the_usage_status() {
    let dir = TempDir::new("cli");
    let fake = Fake::start(gmail_state());
    let job = imap_job(&dir, &fake.url(), "skip_roles = [\"junk\", \"trash\"]", "");
    let secret_path = dir.path().join("source.secret");
    let job_file = dir.write(
        "job.toml",
        format!(
            "[source]\nkind = \"imap\"\nurl = \"{}\"\nuser = \"user\"\npassword = \"file:{}\"\nallow_cleartext = true\nskip_roles = [\"junk\", \"trash\"]\n\n[target]\nurl = \"https://mail.example.net\"\nuser = \"a\"\npassword = \"env:X\"\naccount = \"x\"\n\n[archive]\npath = \"{}\"\n",
            fake.url(),
            secret_path.display(),
            dir.path().join("a.sqlite").display()
        ),
    );
    let _ = job;
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_cmli"))
        .args(["survey", "--json", "--job"])
        .arg(&job_file)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["totals"]["messages"], 4);

    let bad = dir.write(
        "bad.toml",
        "[source]\nkind = \"imap\"\npassword = \"hunter2\"\n",
    );
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_cmli"))
        .args(["survey", "--job"])
        .arg(&bad)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&out.stderr).contains("hunter2"));
}

#[test]
fn credentials_are_not_sent_in_the_clear_unless_the_job_allows_it() {
    let dir = TempDir::new("clear");
    let fake = Fake::start(gmail_state());
    let job = imap_job(&dir, &fake.url(), "", "");
    let opts = Options {
        allow_cleartext: false,
        ..quick()
    };
    let err = survey::run_with(&job, opts).unwrap_err();
    assert!(matches!(err, Error::Refused(_)), "{err}");
    assert!(err.to_string().contains("allow_cleartext"), "{err}");
    assert!(
        !fake
            .verbs()
            .iter()
            .any(|v| v == "AUTHENTICATE" || v == "LOGIN"),
        "no login may be sent"
    );
}

#[test]
fn a_partial_answer_while_subjects_are_read_again_loses_no_row() {
    let dir = TempDir::new("backfill");
    let state = State {
        user: "user".into(),
        password: "pw".into(),
        folders: vec![folder(
            "INBOX",
            &[],
            (1..=4)
                .map(|n| msg(n, &[], message(&format!("m{n}@x"), "s", "1")))
                .collect(),
        )],
        ..State::default()
    };
    let fake = Fake::start(state);
    let path = dir.path().join("inv.sqlite");
    let job = imap_job(
        &dir,
        &fake.url(),
        "",
        &format!("[inventory]\npath = {path:?}"),
    );
    survey::run_with(&job, quick()).unwrap();
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch(
            "UPDATE messages SET subject = NULL; DELETE FROM meta WHERE key = 'subjects';",
        )
        .unwrap();
    let count = |what: &str| -> i64 {
        rusqlite::Connection::open(&path)
            .unwrap()
            .query_row(&format!("SELECT COUNT(*) FROM messages {what}"), [], |r| {
                r.get(0)
            })
            .unwrap()
    };
    fake.state.lock().unwrap().fetch_omits = Some(2);
    survey::run_with(&job, quick()).unwrap();
    assert_eq!((count(""), count("WHERE subject IS NULL")), (4, 1));
    // delivered again, it gets its subject
    fake.state.lock().unwrap().fetch_omits = None;
    survey::run_with(&job, quick()).unwrap();
    assert_eq!((count(""), count("WHERE subject IS NULL")), (4, 0));
}

fn four(dir: &TempDir, state: impl FnOnce(&mut State)) -> (Fake, std::path::PathBuf, Job) {
    let mut s = State {
        user: "user".into(),
        password: "pw".into(),
        folders: vec![folder(
            "INBOX",
            &[],
            (1..=4)
                .map(|n| msg(n, &[], message(&format!("m{n}@x"), "s", "1")))
                .collect(),
        )],
        ..State::default()
    };
    state(&mut s);
    let fake = Fake::start(s);
    let path = dir.path().join("inv.sqlite");
    let job = imap_job(
        dir,
        &fake.url(),
        "",
        &format!("[inventory]\npath = {path:?}"),
    );
    (fake, path, job)
}

fn held(path: &std::path::Path) -> Vec<i64> {
    let db = rusqlite::Connection::open(path).unwrap();
    let mut st = db.prepare("SELECT uid FROM messages ORDER BY uid").unwrap();
    st.query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

#[test]
fn a_message_left_out_of_an_answer_is_asked_for_by_uid() {
    let dir = TempDir::new("omit");
    let (_fake, path, job) = four(&dir, |s| s.fetch_omits = Some(2));
    survey::run_with(&job, quick()).unwrap();
    assert_eq!(held(&path), [1, 2, 3, 4]);
}

#[test]
fn new_flags_nobody_asked_for_are_not_the_message() {
    let dir = TempDir::new("flags");
    let (_fake, path, job) = four(&dir, |s| {
        s.fetch_omits = Some(2);
        s.fetch_flags_instead = true;
    });
    survey::run_with(&job, quick()).unwrap();
    assert_eq!(held(&path), [1, 2, 3, 4]);
    let bare: i64 = rusqlite::Connection::open(&path)
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM messages WHERE size = 0 OR received IS NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(bare, 0);
}

#[test]
fn mail_that_arrives_while_a_folder_is_listed_is_read_and_not_called_undelivered() {
    let dir = TempDir::new("arrives");
    let (fake, path, job) = four(&dir, |_| {});
    fake.state.lock().unwrap().mail_on_open = 5;
    survey::run_with(&job, quick()).unwrap();
    assert_eq!(held(&path), [1, 2, 3, 4, 5, 6, 7, 8, 9]);
}

#[test]
fn a_gmail_label_called_like_a_folder_of_gmail_is_a_label() {
    let dir = TempDir::new("called");
    let mut state = gmail_state();
    let mine = state
        .folders
        .iter()
        .find(|f| f.name == "Receipts")
        .unwrap()
        .clone();
    state
        .folders
        .retain(|f| !f.attrs.iter().any(|a| a == "\\Junk" || a == "\\Trash"));
    for name in ["Spam", "Work/Trash"] {
        let mut label = mine.clone();
        label.name = name.into();
        state.folders.push(label);
    }
    let fake = Fake::start(state);
    let path = dir.path().join("inv.sqlite");
    let job = imap_job(
        &dir,
        &fake.url(),
        "",
        &format!("[inventory]\npath = {path:?}"),
    );
    let s = survey::run_with(&job, quick()).unwrap();
    // only what All Mail holds, once, and the line that Gmail's own two are not shown
    assert_eq!(held(&path), [1, 2, 3, 4]);
    for name in ["Spam", "Trash"] {
        let line = format!("does not show {name} to IMAP");
        assert!(s.notes.iter().any(|n| n.contains(&line)), "{:?}", s.notes);
    }
}

#[test]
fn a_message_never_delivered_leaves_the_folder_unfinished_and_is_named() {
    let dir = TempDir::new("never");
    let (fake, path, job) = four(&dir, |s| s.fetch_never = Some(2));
    let err = survey::run_with(&job, quick()).unwrap_err().to_string();
    assert!(err.contains("INBOX (uid 2)"), "{err}");
    assert_eq!(held(&path), [1, 3, 4]);
    let done: i64 = rusqlite::Connection::open(&path)
        .unwrap()
        .query_row("SELECT done FROM folders", [], |r| r.get(0))
        .unwrap();
    assert_eq!(done, 0);
    fake.state.lock().unwrap().fetch_never = None;
    survey::run_with(&job, quick()).unwrap();
    assert_eq!(held(&path), [1, 2, 3, 4]);
}

#[test]
fn a_hole_in_an_older_inventory_is_found_also_when_the_counts_agree() {
    let dir = TempDir::new("hole");
    let (fake, path, job) = four(&dir, |_| {});
    survey::run_with(&job, quick()).unwrap();
    // one row is missing and another message has left the source: three rows, three messages
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute("DELETE FROM messages WHERE uid = 2", [])
        .unwrap();
    fake.state.lock().unwrap().folders[0].messages.remove(3);
    survey::run_with(&job, quick()).unwrap();
    assert_eq!(held(&path), [1, 2, 3]);
}

#[test]
fn a_large_folder_is_listed_in_uid_ranges() {
    let dir = TempDir::new("pieces");
    let (fake, path, job) = four(&dir, |_| {});
    let opts = Options {
        search_piece: 2,
        ..quick()
    };
    survey::run_with(&job, opts.clone()).unwrap();
    fake.state.lock().unwrap().folders[0].messages.remove(1);
    survey::run_with(&job, opts).unwrap();
    assert_eq!(held(&path), [1, 3, 4]);
}

#[test]
fn gmail_without_all_mail_is_refused_and_hidden_spam_and_trash_are_named() {
    let dir = TempDir::new("hidden");
    let mut state = gmail_state();
    let all = state.folders.clone();
    state
        .folders
        .retain(|f| !f.attrs.iter().any(|a| a == "\\All"));
    let fake = Fake::start(state);
    let job = imap_job(&dir, &fake.url(), "", "");
    let err = survey::run_with(&job, quick()).unwrap_err().to_string();
    assert!(
        err.contains("Show in IMAP") && err.contains("All Mail"),
        "{err}"
    );
    assert!(!fake.verbs().iter().any(|v| v == "FETCH"), "{err}");

    fake.state.lock().unwrap().folders = all;
    let s = survey::run_with(&job, quick()).unwrap();
    assert!(
        !s.notes.iter().any(|n| n.contains("not read")),
        "{:?}",
        s.notes
    );
    fake.state
        .lock()
        .unwrap()
        .folders
        .retain(|f| !f.attrs.iter().any(|a| a == "\\Junk" || a == "\\Trash"));
    let s = survey::run_with(&job, quick()).unwrap();
    for name in ["Spam", "Trash"] {
        let line = format!("does not show {name} to IMAP");
        assert!(s.notes.iter().any(|n| n.contains(&line)), "{:?}", s.notes);
    }
}

/// What the folder lists and does not describe was there all the same: a message seen beside another is not
/// that one moved.
#[test]
fn a_message_that_is_listed_and_not_described_is_noted_as_seen() {
    let dir = TempDir::new("undescribed");
    let raw = |id: &str| message(id, id, "body");
    let fake = Fake::start(State {
        user: "user".into(),
        password: "pw".into(),
        fetch_never: Some(2),
        folders: vec![folder(
            "INBOX",
            &[],
            vec![msg(1, &[], raw("a@x")), msg(2, &[], raw("b@x"))],
        )],
        ..State::default()
    });
    let path = dir.path().join("inventory.sqlite");
    let mut job = imap_job(&dir, &fake.url(), "", "");
    job.inventory.path = Some(path.clone());
    survey::run_with(&job, quick()).unwrap_err();
    let seen: Vec<i64> = rusqlite::Connection::open(&path)
        .unwrap()
        .prepare("SELECT uid FROM sighted ORDER BY uid")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(seen, [1, 2]);
}
