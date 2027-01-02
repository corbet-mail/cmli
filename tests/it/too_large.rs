// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! Messages the target will not take: counted in a dry run, in an export and by `verify`, which leaves them
//! out of the receipt. The target is a stand-in JMAP server, the archive is written here as the engine
//! writes it.

use crate::fake_imap::{Fake, State, folder, msg};
use crate::support::{TempDir, message};
use base64::Engine as _;
use cmli::engine::{self, RunOptions};
use cmli::imap::Options;
use cmli::job::Job;
use cmli::journal::{Journal, Record, State as Step};
use cmli::receipt::Receipt;
use cmli::verify;
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::time::Duration;

/// A JMAP server holding `messages` in the inbox and advertising `max_upload`.
fn jmap(max_upload: u64, messages: Vec<Vec<u8>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let url = base.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut out = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);
            loop {
                let mut head = String::new();
                if reader.read_line(&mut head).unwrap_or(0) == 0 {
                    break;
                }
                let mut length = 0;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = n.trim().parse().unwrap();
                    }
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                let answer = if head.starts_with("GET") {
                    json!({
                        "apiUrl": format!("{url}/api"),
                        "accounts": {"a": {"name": "person"}},
                        "capabilities": {
                            "urn:ietf:params:jmap:core": {"maxSizeUpload": max_upload},
                            "urn:ietf:params:jmap:blob": {}
                        }
                    })
                } else {
                    respond(&serde_json::from_slice(&body).unwrap(), &messages)
                };
                let text = answer.to_string();
                write!(
                    out,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{text}",
                    text.len()
                )
                .unwrap();
            }
        }
    });
    base
}

fn respond(request: &Value, messages: &[Vec<u8>]) -> Value {
    let ids: Vec<String> = (0..messages.len()).map(|i| i.to_string()).collect();
    let responses: Vec<Value> = request["methodCalls"]
        .as_array()
        .unwrap()
        .iter()
        .map(|call| {
            let name = call[0].as_str().unwrap();
            let result = match name {
                "Mailbox/get" => json!({"list": [{"id": "in", "name": "Inbox", "role": "inbox"}]}),
                "Email/query" => json!({"ids": ids}),
                "Email/get" => json!({"list": messages.iter().enumerate().map(|(i, m)| json!({
                    "id": i.to_string(), "blobId": i.to_string(), "size": m.len(),
                    "mailboxIds": {"in": true}
                })).collect::<Vec<_>>()}),
                _ => json!({"list": call[1]["ids"].as_array().unwrap().iter().map(|id| {
                    let i: usize = id.as_str().unwrap().parse().unwrap();
                    json!({"id": id, "digest:sha-256": base64::engine::general_purpose::STANDARD
                        .encode(Sha256::digest(&messages[i]))})
                }).collect::<Vec<_>>()}),
            };
            json!([name, result, call[2]])
        })
        .collect();
    json!({ "methodResponses": responses })
}

/// The engine's archive: message `uid` of INBOX for each entry.
fn archive(path: &std::path::Path, messages: &[Vec<u8>]) {
    let db = Connection::open(path).unwrap();
    db.execute_batch(
        "CREATE TABLE mailboxes(id INTEGER PRIMARY KEY, name TEXT, parent_id INTEGER, role TEXT);
         CREATE TABLE blobs(id INTEGER PRIMARY KEY, data BLOB);
         CREATE TABLE emails(id INTEGER PRIMARY KEY, mailbox_ids TEXT, blob_id INTEGER);
         CREATE TABLE sync_id_imap(type_name TEXT, folder TEXT, uidvalidity INTEGER, uid INTEGER, local_id INTEGER);
         CREATE TABLE export_refused(type_name TEXT, local_id INTEGER, reason TEXT);
         INSERT INTO mailboxes VALUES(1, 'INBOX', NULL, 'inbox');",
    )
    .unwrap();
    for (i, m) in messages.iter().enumerate() {
        let id = i as i64 + 1;
        db.execute("INSERT INTO blobs VALUES(?1, ?2)", params![id, m])
            .unwrap();
        db.execute("INSERT INTO emails VALUES(?1, '[1]', ?1)", [id])
            .unwrap();
        db.execute(
            "INSERT INTO sync_id_imap VALUES('email', 'INBOX', 1000, ?1, ?1)",
            [id],
        )
        .unwrap();
    }
}

struct Case {
    dir: TempDir,
    fake: Fake,
    messages: Vec<Vec<u8>>,
}

/// Three messages in INBOX: a small one, one above 300 bytes, and a small one the target turns down.
fn case() -> Case {
    let messages = vec![
        message("a@x", "a", "body"),
        message("b@x", "b", &"long ".repeat(100)),
        message("c@x", "c", "body"),
    ];
    let fake = Fake::start(State {
        gmail: false,
        user: "user".into(),
        password: "pw".into(),
        folders: vec![folder(
            "INBOX",
            &[],
            messages
                .iter()
                .enumerate()
                .map(|(i, m)| msg(i as u64 + 1, &[], m.clone()))
                .collect(),
        )],
        ..State::default()
    });
    Case {
        dir: TempDir::new("large"),
        fake,
        messages,
    }
}

fn job(c: &Case, target: &str, declared: Option<u64>, engine: &str) -> Job {
    let pw = c.dir.write("pw", "pw");
    let limits = declared.map_or(String::new(), |n| {
        format!("[limits]\nmax_message_size = {n}\n")
    });
    let text = format!(
        "[source]\nkind = \"imap\"\nurl = \"{}\"\nuser = \"user\"\npassword = \"file:{}\"\nallow_cleartext = true\n\n[target]\nurl = \"{target}\"\nuser = \"admin\"\npassword = \"file:{}\"\naccount = \"person\"\n\n[archive]\npath = \"{}\"\n\n[engine]\nprogram = \"{engine}\"\n{limits}",
        c.fake.url(),
        pw.display(),
        pw.display(),
        c.dir.path().join("archive.sqlite").display()
    );
    Job::parse(&text, "test").unwrap()
}

#[test]
fn verify_counts_them_and_leaves_them_out_of_the_receipt() {
    let c = case();
    archive(&c.dir.path().join("archive.sqlite"), &c.messages);
    Connection::open(c.dir.path().join("archive.sqlite"))
        .unwrap()
        .execute(
            "INSERT INTO export_refused VALUES('Email', 3, 'overSize')",
            [],
        )
        .unwrap();
    // The session's own limit counts when the job declares none, and the smaller of the two when it does.
    for (advertised, declared) in [(300, None), (100_000, Some(300))] {
        let target = jmap(advertised, vec![c.messages[0].clone()]);
        let j = job(&c, &target, declared, "true");
        let report = verify::run(
            &j,
            Options {
                allow_cleartext: true,
                retry_base: Duration::from_millis(1),
                ..Options::default()
            },
        )
        .unwrap();
        assert!(report.ok(), "{:?}", report.problems);
        assert_eq!(
            (report.too_large, report.expected, report.verified),
            (2, 1, 1)
        );
        assert!(verify::render(&report).contains("2: larger than the job or the target allows"));
        let r = Receipt::read(&j.receipt_path().unwrap()).unwrap();
        assert_eq!(r.folders[0].messages.len(), 1);
        assert_eq!(r.folders[0].messages[0].0, 1);
        assert_eq!((r.too_large, r.target_limit), (2, Some(300)));
    }
}

#[test]
fn a_dry_run_names_how_many_there_are() {
    let c = case();
    let target = jmap(300, Vec::new());
    let engine = c.dir.executable("engine", "#!/bin/sh\nexit 0\n");
    let j = job(&c, &target, None, &engine.display().to_string());
    let report = engine::run(&j, &RunOptions { dry_run: true }, &mut Vec::new()).unwrap();
    assert_eq!(report.too_large, Some(1), "{:?}", report.notes);
    assert!(
        report
            .notes
            .iter()
            .any(|n| n.starts_with("1 messages are larger")),
        "{:?}",
        report.notes
    );
}

/// The engine is a stand-in whose export ends partly failed; the target holds `at_target` of the messages.
fn export_that_fails(at_target: &[usize]) -> (cmli::error::Result<engine::RunReport>, Case) {
    let c = case();
    archive(&c.dir.path().join("archive.sqlite"), &c.messages);
    let target = jmap(
        300,
        at_target.iter().map(|i| c.messages[*i].clone()).collect(),
    );
    let program = c.dir.executable(
        "engine",
        "#!/bin/sh\n[ \"$1\" = export ] && exit 5\nexit 0\n",
    );
    let j = job(&c, &target, None, &program.display().to_string());
    (engine::run(&j, &RunOptions::default(), &mut Vec::new()), c)
}

#[test]
fn a_run_that_failed_only_on_messages_too_big_counts_and_names_them() {
    let (report, _c) = export_that_fails(&[0, 2]);
    let report = report.unwrap();
    assert!(report.exported);
    assert_eq!(report.too_large, Some(1));
    assert!(
        report.stays[0].starts_with("INBOX uid 2 ("),
        "{:?}",
        report.stays
    );
    // Anything else missing, or nothing missing at all, still ends the run.
    for at_target in [&[0][..], &[0, 1, 2], &[1, 2]] {
        let (report, _c) = export_that_fails(at_target);
        assert!(report.is_err(), "{at_target:?}");
    }
}

#[test]
fn a_partly_failed_export_with_nothing_missing_and_nothing_over_the_limit_is_an_error() {
    let c = case();
    archive(&c.dir.path().join("archive.sqlite"), &c.messages);
    let target = jmap(1_000_000, c.messages.clone());
    let program = c.dir.executable(
        "engine",
        "#!/bin/sh\n[ \"$1\" = export ] && exit 5\nexit 0\n",
    );
    let j = job(&c, &target, None, &program.display().to_string());
    let err = engine::run(&j, &RunOptions::default(), &mut Vec::new()).unwrap_err();
    assert!(err.to_string().contains("status 5"), "{err}");
}

/// `empty` acts on whatever receipt it finds, so a check removes the earlier one before anything else and
/// stops when it cannot.
#[test]
fn no_check_goes_on_beside_an_earlier_receipt() {
    for sorted in [false, true] {
        let dir = TempDir::new("old-receipt");
        let extra = if sorted {
            "[inventory]\npath = \"INV\"\n\n[sorting]\ntable = \"nowhere\"\naddresses = [\"me@example.org\"]\n"
        } else {
            ""
        };
        let base = dir.path().join("archive.sqlite").display().to_string();
        let inventory = dir.path().join("inventory.sqlite").display().to_string();
        let job = Job::parse(
            &format!(
                "[source]\nkind = \"imap\"\nurl = \"imap://127.0.0.1:9\"\nuser = \"u\"\npassword = \"file:pw\"\nallow_cleartext = true\n\n[target]\nurl = \"http://127.0.0.1:9\"\nuser = \"a\"\npassword = \"file:pw\"\naccount = \"person\"\n\n[archive]\npath = \"{base}\"\n\n{}",
                extra.replace("INV", &inventory)
            ),
            "test",
        )
        .unwrap();
        let path = job.receipt_path().unwrap();
        // no archive, no table, no server: the check cannot succeed
        std::fs::write(&path, "old").unwrap();
        assert!(verify::run(&job, Default::default()).is_err());
        assert!(!path.exists(), "sorted={sorted}");
        std::fs::create_dir(&path).unwrap();
        let err = verify::run(&job, Default::default()).unwrap_err();
        assert!(err.to_string().contains("cannot be removed"), "{err}");
    }
}

/// The archive names a message by folder, UIDVALIDITY and uid, and so does the archive of any other mailbox.
#[test]
fn a_mail_without_message_id_is_compared_by_its_content() {
    // no header, or one that names nothing
    let plain = |id: &str, word: &str| format!("{id}Subject: note\r\n\r\n{word}\r\n").into_bytes();
    let nothing = "Message-ID: <>\r\n";
    for (id, archived, proven, listed) in [
        ("", plain("", "ours"), 1, true),
        ("", plain("", "else"), 0, true),
        (nothing, plain(nothing, "else"), 0, true),
        // the same Message-ID and size, and another body
        (
            "Message-ID: <m@example.org>\r\n",
            plain("Message-ID: <m@example.org>\r\n", "else"),
            0,
            true,
        ),
        // brought only when asked for by its uid
        (nothing, plain("Message-ID: <<>>\r\n", "el"), 0, false),
    ] {
        let mut c = case();
        c.messages = vec![archived];
        c.fake.state.lock().unwrap().folders[0].messages = vec![msg(1, &[], plain(id, "ours"))];
        if !listed {
            c.fake.state.lock().unwrap().listing_omits = Some(1);
        }
        archive(&c.dir.path().join("archive.sqlite"), &c.messages);
        let target = jmap(100_000, c.messages.clone());
        let report = verify::run(
            &job(&c, &target, None, "true"),
            Options {
                allow_cleartext: true,
                retry_base: Duration::from_millis(1),
                ..Options::default()
            },
        )
        .unwrap();
        assert_eq!(report.verified, proven, "{:?}", report.problems);
        assert_eq!(report.differs_from_archive, 1 - proven);
    }
}

/// INBOX holds `at_source` of two messages that are the same byte for byte, the archive both, the target
/// `at_target` emails of them.
fn twins(at_source: &[u64], at_target: usize) -> (Case, Job) {
    let mut c = case();
    c.messages = vec![message("t@x", "t", "body"); 2];
    c.fake.state.lock().unwrap().folders[0].messages = at_source
        .iter()
        .map(|uid| msg(*uid, &[], c.messages[0].clone()))
        .collect();
    archive(&c.dir.path().join("archive.sqlite"), &c.messages);
    let target = jmap(100_000, c.messages[..at_target].to_vec());
    let job = job(&c, &target, None, "true");
    (c, job)
}

/// `empty` took uid 1: the copy that proved it is still its own.
fn took_the_first(c: &Case, job: &Job) {
    let record = Record {
        gm: None,
        folder: "INBOX".into(),
        uidvalidity: 1000,
        uid: 1,
        sha256: Sha256::digest(&c.messages[0])
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
        size: c.messages[0].len() as u64,
        server: job.target().unwrap().url.clone(),
        account: "person".into(),
    };
    let journal = Journal::of(job).unwrap();
    journal.record(Step::Moved, &[record]).unwrap();
}

fn checked(job: &Job) -> verify::Report {
    let opts = Options {
        allow_cleartext: true,
        retry_base: Duration::from_millis(1),
        ..Options::default()
    };
    verify::run(job, opts).unwrap()
}

#[test]
fn each_of_two_identical_messages_is_proven_by_a_copy_of_its_own() {
    let (_c, job) = twins(&[1, 2], 2);
    assert!(checked(&job).ok());
    let receipt = Receipt::read(&job.receipt_path().unwrap()).unwrap();
    let copies = &receipt.folders[0].arrived;
    assert_ne!(copies[&1].blob, copies[&2].blob);
}

#[test]
fn the_copy_of_a_message_that_empty_took_proves_no_other() {
    let (c, job) = twins(&[2], 1);
    took_the_first(&c, &job);
    let report = checked(&job);
    assert!(report.ok(), "{report:?}");
    assert_eq!((report.verified, report.excepted), (0, 1));
    assert!(verify::render(&report).contains("1: the copy at the target of these bytes"));
    let receipt = Receipt::read(&job.receipt_path().unwrap()).unwrap();
    assert!(receipt.folders.is_empty(), "{:?}", receipt.folders);
}

#[test]
fn a_message_that_empty_took_and_the_target_no_longer_holds_stops_the_receipt() {
    let (c, job) = twins(&[], 0);
    took_the_first(&c, &job);
    let report = checked(&job);
    assert!(!report.ok() && report.lost == 1, "{report:?}");
    assert!(!job.receipt_path().unwrap().exists());
}
