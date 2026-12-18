// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! `extract` and `dedupe` on small synthetic stores: invented addresses and words only.

use super::support::TempDir;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output};

fn cmli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_cmli"))
        .args(args)
        .output()
        .unwrap()
}

fn msg(from: &str, to: &str, subject: &str, id: Option<&str>, body: &str) -> String {
    let id = id
        .map(|i| format!("Message-ID: <{i}>\n"))
        .unwrap_or_default();
    format!(
        "From: {from}\nTo: {to}\nDate: Mon, 18 Mar 2024 12:00:00 +0000\nSubject: {subject}\n{id}\n{body}\n"
    )
}

fn emlx(raw: &str) -> Vec<u8> {
    let mut v = format!("{}\n", raw.len()).into_bytes();
    v.extend_from_slice(raw.as_bytes());
    v.extend_from_slice(b"<?xml version=\"1.0\"?><plist version=\"1.0\"><dict/></plist>\n");
    v
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

fn read(p: impl AsRef<Path>) -> String {
    String::from_utf8(std::fs::read(p).unwrap()).unwrap()
}

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

#[test]
fn apple_mail_is_extracted_filtered_and_listed() {
    let t = TempDir::new("apple");
    let inside = msg(
        "A One <one@example.org>",
        "x@other.example",
        "inside",
        Some("m1@x"),
        "hello\nFrom a body line",
    );
    let outside = msg(
        "two@other.example",
        "y@other.example",
        "outside",
        Some("m2@x"),
        "bye",
    );
    t.write("acct/Inbox.mbox/uuid/Data/Messages/1.emlx", emlx(&inside));
    t.write("acct/Inbox.mbox/uuid/Data/Messages/2.emlx", emlx(&outside));
    t.write(
        "acct/Sent.mbox/Messages/1.emlx",
        emlx(&inside.replace("m1@x", "m3@x")),
    );
    t.write("acct/Inbox.mbox/Messages/3.partial.emlx", emlx(&inside));
    t.write("acct/Inbox.mbox/Messages/4.emlx", b"not an emlx file");
    t.write("acct/Inbox.mbox/Messages/notes.txt", "ignored");
    let out = t.path().join("out");
    let acct = t.path().join("acct");
    let args = [
        "extract",
        "apple-mail",
        s(&acct),
        "--out",
        s(&out),
        "--domain",
        "@Example.org",
    ];

    let r = cmli(&args);
    let stdout = String::from_utf8_lossy(&r.stdout).into_owned();
    // the malformed file ends in a failure status, after everything else was written
    assert_eq!(
        r.status.code(),
        Some(1),
        "{stdout} {}",
        String::from_utf8_lossy(&r.stderr)
    );
    assert!(stdout.contains("scanned:    4"), "{stdout}");
    assert!(stdout.contains("kept:       2"), "{stdout}");
    assert!(stdout.contains("filtered:   1"), "{stdout}");
    assert!(stdout.contains("unreadable: 1"), "{stdout}");
    assert!(stdout.contains("Inbox.mbox/Messages/4.emlx"), "{stdout}");

    // every message is written as it was, nothing re-serialised
    let files = names(&out.join("eml"));
    assert_eq!(files, ["Inbox.mbox__1.eml", "Sent.mbox__1.eml"]);
    assert_eq!(read(out.join("eml/Inbox.mbox__1.eml")), inside);

    // the mbox holds both; the body line that looks like a separator is quoted
    let mbox = read(out.join("extracted.mbox"));
    assert_eq!(mbox.lines().filter(|l| l.starts_with("From ")).count(), 2);
    assert!(mbox.contains("\n>From a body line\n"));
    let mut ids = Vec::new();
    cmli::mbox::scan(mbox.as_bytes(), &mut |m| ids.push(m.message_id.unwrap())).unwrap();
    assert_eq!(ids, ["m1@x", "m3@x"]);

    // the manifest lists each file with the hash of its bytes
    let manifest = read(out.join("manifest.sha256"));
    assert_eq!(manifest.lines().count(), 2);
    for line in manifest.lines() {
        let (hash, file) = line.split_once("  ").unwrap();
        assert_eq!(
            hash,
            cmli::stage::sha256(&std::fs::read(out.join(file)).unwrap())
        );
    }

    // a second run into the same directory is refused and changes nothing
    let again = cmli(&args);
    assert_eq!(again.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&again.stderr).contains("refused"));
    assert_eq!(names(&out.join("eml")).len(), 2);
}

#[test]
fn an_eml_tree_is_read_with_its_folders_and_equal_names_do_not_collide() {
    let t = TempDir::new("eml");
    let a = msg("a@example.org", "b@example.org", "a", Some("a@x"), "one");
    let b = msg("c@example.org", "b@example.org", "b", Some("b@x"), "two");
    let c = msg("d@example.org", "b@example.org", "c", Some("c@x"), "three");
    t.write("tree/S0/2/Attachments/1.eml", &a);
    t.write("tree/S0/1282/Attachments/1.EML", &b);
    t.write("tree/top.eml", &c);
    t.write("tree/S0/2/Attachments/doc.pdf", "ignored");
    // two folders whose names differ only in a character that is not allowed in file names
    t.write("tree/x y/1.eml", &a);
    t.write("tree/x_y/1.eml", &b);
    let out = t.path().join("out");
    let r = cmli(&[
        "extract",
        "eml",
        s(&t.path().join("tree")),
        "--out",
        s(&out),
        "--mbox-name",
        "all.mbox",
    ]);
    assert_eq!(
        r.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&r.stderr)
    );
    let files = names(&out.join("eml"));
    assert_eq!(files.len(), 5, "{files:?}");
    assert!(files.contains(&"top.eml".to_owned()), "{files:?}");
    assert!(files.contains(&"S0__2__Attachments__1.eml".to_owned()));
    assert!(files.contains(&"S0__1282__Attachments__1.eml".to_owned()));
    assert!(files.contains(&"x_y__1.eml".to_owned()) && files.contains(&"x_y__1-2.eml".to_owned()));
    let mut count = 0;
    cmli::mbox::scan(read(out.join("all.mbox")).as_bytes(), &mut |_| count += 1).unwrap();
    assert_eq!(count, 5);
    let json = cmli(&[
        "extract",
        "eml",
        s(&t.path().join("tree")),
        "--out",
        s(&t.path().join("out2")),
        "--json",
    ]);
    let v: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(v["kept"], 5);
}

fn olm(entries: &[(&str, &str, zip::CompressionMethod)]) -> Vec<u8> {
    let mut buf = std::io::Cursor::new(Vec::new());
    {
        let mut z = zip::ZipWriter::new(&mut buf);
        for (name, content, method) in entries {
            z.start_file(
                *name,
                zip::write::SimpleFileOptions::default().compression_method(*method),
            )
            .unwrap();
            z.write_all(content.as_bytes()).unwrap();
        }
        z.finish().unwrap();
    }
    buf.into_inner()
}

#[test]
fn an_olm_archive_gives_its_messages_whole_or_rebuilt() {
    use zip::CompressionMethod::{Deflated, Stored};
    let t = TempDir::new("olm");
    let whole = "<emailMessage><OPFMessageCopyMimeBlob>From: one@example.org\nTo: x@other.example\nSubject: whole\nMessage-ID: &lt;w@x&gt;\n\ntext\n</OPFMessageCopyMimeBlob></emailMessage>";
    let rebuilt = "<emailMessage><OPFMessageCopySubject>fields only</OPFMessageCopySubject><OPFMessageCopySenderAddress>two@example.org</OPFMessageCopySenderAddress><OPFMessageCopyBody>words</OPFMessageCopyBody></emailMessage>";
    let elsewhere = "<emailMessage><OPFMessageCopySubject>other</OPFMessageCopySubject><OPFMessageCopySenderAddress>three@other.example</OPFMessageCopySenderAddress></emailMessage>";
    let bytes = olm(&[
        (
            "Accounts/acct1/Inbox/Messages/message_1.xml",
            whole,
            Deflated,
        ),
        (
            "Accounts/acct1/Inbox/Messages/message_2.xml",
            rebuilt,
            Stored,
        ),
        (
            "Accounts/acct2/Inbox/Messages/message_1.xml",
            elsewhere,
            Deflated,
        ),
        (
            "Accounts/acct2/Inbox/Messages/message_2.xml",
            "<broken",
            Stored,
        ),
        ("Accounts/acct1/Contacts/c.xml", "<c/>", Stored),
    ]);
    let archive = t.write("archive.olm", bytes);
    let out = t.path().join("out");
    let r = cmli(&[
        "extract",
        "olm",
        s(&archive),
        "--out",
        s(&out),
        "--domain",
        "example.org",
    ]);
    let stdout = String::from_utf8_lossy(&r.stdout).into_owned();
    assert_eq!(r.status.code(), Some(1), "{stdout}");
    assert!(stdout.contains("kept:       2"), "{stdout}");
    assert!(stdout.contains("filtered:   1"), "{stdout}");
    assert!(
        stdout.contains("Accounts/acct2/Inbox/Messages/message_2.xml"),
        "{stdout}"
    );
    let whole_eml = read(out.join("eml/acct1__Inbox__Messages__message_1.eml"));
    assert!(
        whole_eml.starts_with("From: one@example.org\n") && !whole_eml.contains("X-Cmli-Rebuilt")
    );
    let rebuilt_eml = read(out.join("eml/acct1__Inbox__Messages__message_2.eml"));
    assert!(
        rebuilt_eml.contains("X-Cmli-Rebuilt: olm\n")
            && rebuilt_eml.contains("Subject: fields only\n")
    );

    let not_zip = t.write("plain.olm", "this is not a zip file");
    let bad = cmli(&[
        "extract",
        "olm",
        s(&not_zip),
        "--out",
        s(&t.path().join("o3")),
    ]);
    assert_eq!(bad.status.code(), Some(1));
}

#[test]
fn dedupe_merges_mboxes_once_per_message_and_refuses_to_overwrite() {
    let t = TempDir::new("dedupe");
    let a = msg(
        "a@example.org",
        "b@example.org",
        "first",
        Some("a@x"),
        "one\nFrom a body line",
    );
    let b = msg("a@example.org", "b@example.org", "second", None, "two");
    let c = msg(
        "a@example.org",
        "b@example.org",
        "third",
        Some("c@x"),
        "three",
    );
    let mut one = Vec::new();
    let mut two = Vec::new();
    for m in [&a, &b] {
        cmli::mbox::write_message(&mut one, m.as_bytes()).unwrap();
    }
    // the second file repeats both (the id one with other text, the one without an id exactly) and adds one
    for m in [&b, &a.replace("one", "changed"), &c] {
        cmli::mbox::write_message(&mut two, m.as_bytes()).unwrap();
    }
    let f1 = t.write("one.mbox", one);
    let f2 = t.write("two.mbox", two);
    let out = t.path().join("merged.mbox");
    let r = cmli(&["dedupe", "--out", s(&out), s(&f1), s(&f2)]);
    let stdout = String::from_utf8_lossy(&r.stdout).into_owned();
    assert_eq!(
        r.status.code(),
        Some(0),
        "{stdout} {}",
        String::from_utf8_lossy(&r.stderr)
    );
    assert!(stdout.contains("unique messages: 3"), "{stdout}");
    assert!(stdout.contains("     2 new /      2 total"), "{stdout}");
    assert!(stdout.contains("     1 new /      3 total"), "{stdout}");
    let mut back = Vec::new();
    cmli::mbox::read_messages(read(&out).as_bytes(), &mut |m| {
        back.push(String::from_utf8(m).unwrap());
        Ok(())
    })
    .unwrap();
    assert_eq!(
        back,
        [a.clone(), b, c],
        "first copy wins, order kept, quoting undone"
    );

    let again = cmli(&["dedupe", "--out", s(&out), s(&f1)]);
    assert_eq!(again.status.code(), Some(1));
    assert_eq!(
        read(&out)
            .lines()
            .filter(|l| l.starts_with("From "))
            .count(),
        3,
        "the existing file is untouched"
    );
    let missing = cmli(&[
        "dedupe",
        "--out",
        s(&t.path().join("m2.mbox")),
        s(&t.path().join("none.mbox")),
    ]);
    assert_eq!(missing.status.code(), Some(1));
    assert!(
        !t.path().join("m2.mbox").exists(),
        "a failed run leaves no partial output"
    );
}
