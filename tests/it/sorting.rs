// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! The sorter: the owner's table decides where every message of an inventory goes. The inventory is made by
//! a survey of a throwaway server and everything after that works from the file alone.

use crate::fake_imap::Fake;
use crate::inventory::{gmail_account, job_text, quick};
use crate::support::TempDir;
use cmli::error::Error;
use cmli::inventory::Store;
use cmli::job::{Job, Limits};
use cmli::sorting::{self, Table};
use cmli::survey;

const ADDRESSES: &[&str] = &["me@example.org"];

/// The table of the worked example in the README, written for the throwaway account.
const TABLE: &str = r#"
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

fn addresses() -> Vec<String> {
    ADDRESSES.iter().map(|a| (*a).to_owned()).collect()
}

/// Surveys the throwaway account into an inventory file in `dir` and returns the file's path.
fn inventory(dir: &TempDir) -> std::path::PathBuf {
    let fake = Fake::start(gmail_account());
    let job = Job::parse(&job_text(dir, &fake.url(), "user", ""), "test").unwrap();
    survey::run_with(&job, quick()).unwrap();
    dir.path().join("inventory.sqlite")
}

fn count(path: &std::path::Path, sql: &str) -> i64 {
    rusqlite::Connection::open(path)
        .unwrap()
        .query_row(sql, [], |r| r.get(0))
        .unwrap()
}

fn stat<'a>(r: &'a sorting::SortReport, name: &str) -> &'a sorting::RowStat {
    r.rows
        .iter()
        .find(|s| s.name == name)
        .unwrap_or_else(|| panic!("no row `{name}` in {:?}", r.rows))
}

#[test]
fn a_dry_run_decides_every_message_and_writes_nothing() {
    let dir = TempDir::new("sort-dry");
    let path = inventory(&dir);
    let before = std::fs::read(&path).unwrap();
    let table = Table::parse(TABLE, &addresses()).unwrap();
    let store = Store::open_existing(&path).unwrap();
    let r = sorting::dry_run(&store, &table, &Limits::default()).unwrap();

    assert!(!r.recorded);
    assert_eq!(r.totals.messages, 10);
    assert_eq!(stat(&r, "what he sent").messages, 1);
    assert_eq!(stat(&r, "drafts").messages, 1);
    assert_eq!(stat(&r, "spam and trash stay where they are").messages, 2);
    assert_eq!(stat(&r, "shop").messages, 2);
    assert_eq!(stat(&r, "bank").messages, 1);
    assert_eq!(stat(&r, "people he wrote to").messages, 2);
    assert_eq!(r.unmatched.messages, 1, "the colleague: nobody decided yet");
    assert_eq!(r.unmatched.kind, "review");
    assert_eq!(r.totals.to_fetch_messages, 7);
    assert_eq!(r.totals.left_messages, 2);
    assert_eq!(r.totals.review_messages, 1);
    assert_eq!(
        r.totals.to_fetch_messages + r.totals.left_messages + r.totals.review_messages,
        r.totals.messages,
        "every message has exactly one outcome"
    );
    assert_eq!(
        r.totals.to_fetch_bytes + r.totals.left_bytes + r.totals.review_bytes,
        r.totals.bytes
    );

    // the folders the kept mail needs: tags are top-level folders, the rest are roles and the inbox
    let folders: Vec<&str> = r.folders.iter().map(|f| f.folder.as_str()).collect();
    assert_eq!(folders, ["INBOX", "drafts", "sent", "bank", "shop"]);
    assert_eq!(
        r.folders
            .iter()
            .find(|f| f.folder == "shop")
            .unwrap()
            .messages,
        2
    );
    assert_eq!(stat(&r, "shop").folder.as_deref(), Some("shop"));
    assert_eq!(stat(&r, "shop").first.as_deref(), Some("2021-05-01"));
    assert_eq!(stat(&r, "shop").last.as_deref(), Some("2022-06-01"));
    assert_eq!(stat(&r, "shop").top_senders[0].0, "shop@news.example.com");
    assert!(
        r.warnings.iter().any(|w| w.contains("wait in review")),
        "{:?}",
        r.warnings
    );

    let text = sorting::render(&r);
    assert!(text.starts_with("dry run: nothing is written"), "{text}");
    assert!(text.contains("me+shop@example.org"), "{text}");
    assert!(text.contains("role sent"), "{text}");
    assert!(text.contains("leave (not kept)"), "{text}");

    assert_eq!(
        std::fs::read(&path).unwrap(),
        before,
        "the file is untouched"
    );
    assert_eq!(
        count(
            &path,
            "SELECT COUNT(*) FROM sqlite_master WHERE name = 'outcomes'"
        ),
        1
    );
    assert_eq!(count(&path, "SELECT COUNT(*) FROM outcomes"), 0);
}

#[test]
fn recording_gives_each_message_one_outcome_and_a_new_table_replaces_the_old() {
    let dir = TempDir::new("sort-record");
    let path = inventory(&dir);
    let table = Table::parse(TABLE, &addresses()).unwrap();
    let mut store = Store::open_existing_rw(&path).unwrap();
    let r = sorting::record(&mut store, &table, &Limits::default()).unwrap();
    assert!(r.recorded);
    assert!(sorting::render(&r).starts_with("outcomes recorded in the inventory"));
    drop(store);

    assert_eq!(count(&path, "SELECT COUNT(*) FROM outcomes"), 10);
    assert_eq!(
        count(
            &path,
            "SELECT COUNT(*) FROM messages WHERE id NOT IN (SELECT message FROM outcomes)"
        ),
        0
    );
    assert_eq!(
        count(
            &path,
            "SELECT COUNT(*) FROM outcomes WHERE kind = 'to' AND folder = 'shop' AND target = 'me+shop@example.org'"
        ),
        2
    );
    assert_eq!(
        count(
            &path,
            "SELECT COUNT(*) FROM outcomes WHERE kind = 'leave' AND folder IS NULL"
        ),
        2
    );
    assert_eq!(
        count(
            &path,
            "SELECT COUNT(*) FROM outcomes WHERE kind = 'review' AND row IS NULL"
        ),
        1
    );
    assert_eq!(
        count(
            &path,
            "SELECT COUNT(*) FROM outcomes WHERE kind = 'role' AND folder = 'sent' AND row = 1"
        ),
        1
    );
    let hash: String = rusqlite::Connection::open(&path)
        .unwrap()
        .query_row("SELECT value FROM meta WHERE key = 'table_hash'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(hash, table.hash);

    // a second table: everything not sent is left; the old outcomes are replaced, never added to
    let other = Table::parse(
        "version = 1\nunmatched = \"leave\"\n[[row]]\nname = \"mine\"\nrole = \"sent\"\nwhen = { sent = true }\n",
        &addresses(),
    )
    .unwrap();
    let mut store = Store::open_existing_rw(&path).unwrap();
    let r = sorting::record(&mut store, &other, &Limits::default()).unwrap();
    assert_eq!(r.unmatched.messages, 9);
    assert_eq!(r.unmatched.kind, "leave");
    assert!(
        !r.warnings.iter().any(|w| w.contains("review")),
        "{:?}",
        r.warnings
    );
    drop(store);
    assert_eq!(count(&path, "SELECT COUNT(*) FROM outcomes"), 10);
    assert_eq!(
        count(&path, "SELECT COUNT(*) FROM outcomes WHERE kind = 'leave'"),
        9
    );
    assert_ne!(hash, other.hash);
}

#[test]
fn the_first_matching_row_wins_and_a_row_that_can_never_match_is_called_out() {
    let dir = TempDir::new("sort-order");
    let path = inventory(&dir);
    let table = Table::parse(
        r#"
version = 1
[[row]]
name = "everything from the shop"
to = "me+shop@example.org"
when = { from_domain = "example.com" }

[[row]]
name = "the shop's newsletter again"
to = "me+newsletter@example.org"
when = { list_id = "*example.com*" }

[[row]]
name = "nobody writes from here"
leave = true
when = { from = "*@nowhere.invalid" }
"#,
        &addresses(),
    )
    .unwrap();
    let store = Store::open_existing(&path).unwrap();
    let r = sorting::dry_run(&store, &table, &Limits::default()).unwrap();
    // the registrable domain example.com covers news.example.com, bank@example.com and the trashed one
    assert_eq!(stat(&r, "everything from the shop").messages, 4);
    assert_eq!(stat(&r, "the shop's newsletter again").messages, 0);
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("the shop's newsletter again") && w.contains("shadowed")),
        "{:?}",
        r.warnings
    );
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("nobody writes from here") && w.contains("matches no message")),
        "{:?}",
        r.warnings
    );
}

#[test]
fn a_row_can_take_a_message_in_any_one_of_several_ways() {
    let dir = TempDir::new("sort-alternatives");
    let path = inventory(&dir);
    let store = Store::open_existing(&path).unwrap();
    let table = |when: &str| {
        Table::parse(
            &format!(
                "version = 1\n[[row]]\nname = \"either\"\nto = \"me+either@example.org\"\nwhen = {when}\n"
            ),
            &addresses(),
        )
        .unwrap()
    };
    let taken = |when: &str| {
        let r = sorting::dry_run(&store, &table(when), &Limits::default()).unwrap();
        r.rows.iter().find(|s| s.name == "either").unwrap().messages
    };
    // the shop (2) and the bank (1) are three different messages
    assert_eq!(taken(r#"[{ plus = "shop" }, { plus = "bank" }]"#), 3);
    // two ways that reach the same message take it once
    assert_eq!(
        taken(r#"[{ plus = "bank" }, { from_domain = "example.com", plus = "bank" }]"#),
        1
    );
    // all conditions of one alternative must hold: the shop wrote nothing itself
    assert_eq!(
        taken(r#"[{ plus = "shop", sent = true }, { plus = "bank" }]"#),
        1
    );
    // a single table still reads as before
    assert_eq!(taken(r#"{ plus = "shop" }"#), 2);
}

#[test]
fn the_target_limits_show_up_as_warnings_before_anything_is_imported() {
    let dir = TempDir::new("sort-limits");
    let path = inventory(&dir);
    let table = Table::parse(TABLE, &addresses()).unwrap();
    let limits = Job::parse(
        "[source]\nkind = \"maildir\"\npath = \"/nonexistent\"\n[limits]\nmax_mailboxes = 1\nmax_message_size = 100\n",
        "test",
    )
    .unwrap()
    .limits;
    let store = Store::open_existing(&path).unwrap();
    let r = sorting::dry_run(&store, &table, &limits).unwrap();
    assert!(
        r.warnings.iter().any(|w| w.contains("target allows 1")),
        "{:?}",
        r.warnings
    );
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("larger than the target's limit")),
        "{:?}",
        r.warnings
    );
}

#[test]
fn a_table_that_is_wrong_is_refused_before_the_inventory_is_opened() {
    let dir = TempDir::new("sort-refuse");
    let err = |text: &str| -> String {
        let file = dir.write("table.toml", text);
        match Table::load(&file, &addresses()) {
            Err(Error::Config(m)) => m,
            other => panic!("expected a configuration error, got {other:?}"),
        }
    };
    assert!(
        err("version = 1\n[[row]]\nname = \"x\"\nto = \"you@example.org\"\n")
            .contains("not an address of the target account")
    );
    assert!(
        err("version = 1\n[[row]]\nname = \"x\"\nto = \"me+a/b@example.org\"\n")
            .contains("cannot be a folder name")
    );
    assert!(err("version = 1\n[[row]]\nname = \"x\"\n").contains("exactly one"));
    let missing = Table::load(&dir.path().join("none.toml"), &addresses());
    assert!(matches!(missing, Err(Error::Config(_))));
}

#[test]
fn the_sort_command_works_from_the_files_alone_and_a_job_without_sorting_says_so() {
    let dir = TempDir::new("sort-cli");
    let path = inventory(&dir);
    let table = dir.write("table.toml", TABLE);
    let secret = dir.write("source.secret", "pw\n");
    let job = dir.write(
        "job.toml",
        format!(
            "[source]\nkind = \"imap\"\nurl = \"imap://127.0.0.1:1\"\nuser = \"user\"\npassword = \"file:{}\"\nallow_cleartext = true\n\n[inventory]\npath = \"{}\"\n\n[sorting]\ntable = \"{}\"\naddresses = [\"me@example.org\"]\n",
            secret.display(),
            path.display(),
            table.display()
        ),
    );
    let run = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_cmli"))
            .args(args)
            .arg("--job")
            .arg(&job)
            .output()
            .unwrap()
    };
    let before = std::fs::read(&path).unwrap();
    let out = run(&["sort", "--dry-run"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(text.contains("dry run: nothing is written"), "{text}");
    assert!(text.contains("10 messages"), "{text}");
    assert!(text.contains("7 to fetch"), "{text}");
    assert_eq!(std::fs::read(&path).unwrap(), before);

    let out = run(&["sort", "--json"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["recorded"], true);
    assert_eq!(json["totals"]["to_fetch_messages"], 7);
    assert_eq!(count(&path, "SELECT COUNT(*) FROM outcomes"), 10);

    // no [sorting] table: a usage error that names the table
    let plain = dir.write(
        "plain.toml",
        job_text(&dir, "imap://127.0.0.1:1", "user", ""),
    );
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_cmli"))
        .args(["sort", "--dry-run", "--job"])
        .arg(&plain)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("[sorting]"));
}

#[test]
fn a_row_can_ask_for_the_subject_and_an_inventory_without_subjects_says_survey_again() {
    let dir = TempDir::new("sort-subject");
    let mut account = gmail_account();
    let first = &mut account
        .folders
        .iter_mut()
        .find(|f| !f.messages.is_empty())
        .unwrap()
        .messages;
    for (i, subject) in ["=?utf-8?q?Your_invoice_=E2=82=AC5?=", "Weekly\r\n letter"]
        .iter()
        .enumerate()
    {
        let mut raw = format!("Subject: {subject}\r\n").into_bytes();
        raw.extend_from_slice(&first[i].raw);
        first[i].raw = raw;
    }
    let fake = Fake::start(account);
    let job = Job::parse(&job_text(&dir, &fake.url(), "user", ""), "test").unwrap();
    survey::run_with(&job, quick()).unwrap();
    let path = dir.path().join("inventory.sqlite");
    assert!(fake.fetch_log().iter().any(|f| f.contains(" SUBJECT)")));
    let table = Table::parse(
        "version = 1\n[[row]]\nname = \"bills\"\nto = \"me+bills@example.org\"\nwhen = { subject = \"*invoice*\" }\n[[row]]\nname = \"letters\"\nleave = true\nwhen = { subject = \"weekly letter\" }\n",
        &addresses(),
    )
    .unwrap();
    let store = Store::open_existing(&path).unwrap();
    let r = sorting::dry_run(&store, &table, &Limits::default()).unwrap();
    assert_eq!(stat(&r, "bills").messages, 1);
    assert_eq!(stat(&r, "letters").messages, 1);
    drop(store);

    // an inventory as the tool wrote it before subjects were kept
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch(
        "ALTER TABLE messages DROP COLUMN subject; DELETE FROM meta WHERE key = 'subjects';",
    )
    .unwrap();
    drop(db);
    let store = Store::open_existing(&path).unwrap();
    let e = sorting::dry_run(&store, &table, &Limits::default()).unwrap_err();
    assert!(e.to_string().contains("survey again"), "{e}");
    assert!(!e.to_string().contains("invoice"), "{e}");
    let without = Table::parse(TABLE, &addresses()).unwrap();
    assert!(sorting::dry_run(&store, &without, &Limits::default()).is_ok());
    drop(store);

    // the next survey reads the old messages once more and keeps their identity
    let mut store = Store::open_existing_rw(&path).unwrap();
    sorting::record(&mut store, &without, &Limits::default()).unwrap();
    drop(store);
    survey::run_with(&job, quick()).unwrap();
    assert_eq!(count(&path, "SELECT COUNT(*) FROM messages"), 10);
    assert_eq!(
        count(&path, "SELECT COUNT(*) FROM messages WHERE subject IS NULL"),
        0
    );
    assert_eq!(
        count(
            &path,
            "SELECT COUNT(*) FROM outcomes o JOIN messages m ON m.id = o.message"
        ),
        10,
        "a message read again keeps its row"
    );
    let store = Store::open_existing(&path).unwrap();
    assert_eq!(
        stat(
            &sorting::dry_run(&store, &table, &Limits::default()).unwrap(),
            "bills"
        )
        .messages,
        1
    );
}

#[test]
fn a_service_row_names_folders_after_the_sender_and_lists_the_domains_that_share_a_name() {
    let dir = TempDir::new("sort-service");
    let path = inventory(&dir);
    let table = Table::parse(
        "version = 1\nunmatched = \"leave\"\n[services]\nexample = [\"example.net\"]\n[[row]]\nname = \"by service\"\nto = \"me+from+{service}@example.org\"\nwhen = { sent = false }\n",
        &addresses(),
    )
    .unwrap();
    let limits = Job::parse(
        "[source]\nkind = \"maildir\"\npath = \"/nonexistent\"\n[sorting]\ntable = \"t\"\naddresses = [\"me@example.org\"]\nmax_mailboxes = 1\n",
        "test",
    )
    .unwrap()
    .sort_limits();
    let mut store = Store::open_existing_rw(&path).unwrap();
    let r = sorting::record(&mut store, &table, &limits).unwrap();
    let shared = r
        .services
        .iter()
        .find(|s| s.folder == "from/example")
        .unwrap_or_else(|| panic!("{:?}", r.services));
    assert_eq!(
        shared.domains,
        ["example.com", "example.net", "example.org"],
        "{:?}",
        r.services
    );
    assert!(r.folders.iter().any(|f| f.folder == "from/example"));
    assert!(
        r.warnings.iter().any(|w| w.contains("target allows 1")),
        "{:?}",
        r.warnings
    );
    let text = sorting::render(&r);
    assert!(text.contains("folder by {service}"), "{text}");
    drop(store);
    assert!(
        count(
            &path,
            "SELECT COUNT(*) FROM outcomes WHERE target = 'me+from+example@example.org' AND folder = 'from/example'"
        ) > 0
    );

    // a name from [services] that only differs by case from a folder of the table is refused
    let clash = Table::parse(
        "version = 1\n[services]\nShop = [\"example.com\"]\n[[row]]\nname = \"a\"\nto = \"me+shop@example.org\"\nwhen = { plus = \"shop\" }\n[[row]]\nname = \"b\"\nto = \"me+{service}@example.org\"\n",
        &addresses(),
    )
    .unwrap();
    let store = Store::open_existing(&path).unwrap();
    let e = sorting::dry_run(&store, &clash, &Limits::default()).unwrap_err();
    assert!(e.to_string().contains("only by case"), "{e}");
}

#[test]
fn a_complete_table_gives_every_message_a_folder() {
    let dir = TempDir::new("sort-complete");
    let path = inventory(&dir);
    let table = Table::parse(
        "version = 1\ncomplete = true\nunmatched = \"me+rest@example.org\"\n[[row]]\nname = \"mine\"\nrole = \"sent\"\nwhen = { sent = true }\n",
        &addresses(),
    )
    .unwrap();
    let mut store = Store::open_existing_rw(&path).unwrap();
    let r = sorting::record(&mut store, &table, &Limits::default()).unwrap();
    assert_eq!(r.totals.to_fetch_messages, 10);
    assert_eq!((r.totals.left_messages, r.totals.review_messages), (0, 0));
    assert_eq!(r.unmatched.kind, "to");
    drop(store);
    assert_eq!(
        count(&path, "SELECT COUNT(*) FROM outcomes WHERE folder = 'rest'"),
        9
    );
}

#[test]
fn place_refuses_before_it_connects_when_the_job_or_the_outcomes_are_not_fit() {
    let dir = TempDir::new("place-refuse");
    let inventory = dir.path().join("account.sqlite");
    let table = dir.write(
        "table.toml",
        "version = 1\ncomplete = true\nunmatched = \"me+rest@example.org\"\n",
    );
    dir.write("pw", "x\n");
    let job = |extra: &str| {
        Job::parse(
            &format!(
                "[source]\nkind = \"jmap\"\nurl = \"http://127.0.0.1:1\"\nuser = \"me\"\npassword = \"file:{}\"\naccount = \"me\"\n[inventory]\npath = \"{}\"\n[sorting]\ntable = \"{}\"\naddresses = [\"me@example.org\"]\n{extra}",
                dir.path().join("pw").display(),
                inventory.display(),
                table.display()
            ),
            "test",
        )
        .unwrap()
    };
    let place = |job: &Job| {
        cmli::place::run(job, None, Default::default(), &mut Vec::new())
            .unwrap_err()
            .to_string()
    };
    assert!(place(&job("")).contains("[place] from"));
    let ready = job("[place]\nfrom = [\"Old\"]\n");
    drop(Store::open(Some(&inventory), "jmap:elsewhere").unwrap());
    assert!(place(&ready).contains("another source"));
    std::fs::remove_file(&inventory).unwrap();
    let mut store = Store::open(Some(&inventory), "jmap:http://127.0.0.1:1:me:me").unwrap();
    assert!(place(&ready).contains("no outcomes"));
    let folder = store
        .begin_folder(
            &cmli::inventory::FolderInfo {
                name: "Old".into(),
                read: true,
                ..Default::default()
            },
            0,
            0,
            true,
        )
        .unwrap();
    let message = |uid| cmli::inventory::Rec {
        uid,
        jmap: Some((format!("m{uid}"), "a".into())),
        ..Default::default()
    };
    store.add_chunk(folder.id, &[message(1)]).unwrap();
    store.finish_folder(folder.id).unwrap();
    let parsed = Table::load(&table, &addresses()).unwrap();
    sorting::record(&mut store, &parsed, &Limits::default()).unwrap();
    store.add_chunk(folder.id, &[message(2)]).unwrap();
    store.finish_folder(folder.id).unwrap();
    assert!(place(&ready).contains("no outcome"));
    let journal = dir.path().join("none");
    let e =
        cmli::place::undo(&ready, &journal, None, Default::default(), &mut Vec::new()).unwrap_err();
    assert!(e.to_string().contains("no journal"), "{e}");

    let imap = Job::parse(&job_text(&dir, "imap://127.0.0.1:1", "user", ""), "test").unwrap();
    assert!(place(&imap).contains("jmap source"));
}
