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
fn apple_mail_partial_messages_are_kept_and_what_is_missing_is_named() {
    let t = TempDir::new("apple-partial");
    let taken_out = |n: usize| {
        let mut m = String::from(
            "From: a@example.org\nSubject: s\nContent-Type: multipart/mixed; boundary=b\n\n--b\n\nwords\n",
        );
        for i in 0..n {
            m.push_str(&format!(
                "--b\nContent-Type: application/pdf; name=p{i}.pdf\nX-Apple-Content-Length: 9\n\n\n"
            ));
        }
        m + "--b--\n"
    };
    let data = "acct/Inbox.mbox/uuid/Data/1";
    // whole: both parts are beside it
    t.write(
        &format!("{data}/Messages/7.partial.emlx"),
        emlx(&taken_out(2)),
    );
    t.write(&format!("{data}/Attachments/7/2/p0.pdf"), "first");
    t.write(&format!("{data}/Attachments/7/3/p0.pdf"), "second");
    let (acct, out) = (t.path().join("acct"), t.path().join("out"));
    let r = cmli(&[
        "extract",
        "apple-mail",
        s(&acct),
        "--out",
        s(&out),
        "--json",
    ]);
    assert_eq!(r.status.code(), Some(0));
    let v: serde_json::Value = serde_json::from_slice(&r.stdout).unwrap();
    assert_eq!((&v["kept"], &v["partial"]), (&1.into(), &1.into()));
    assert_eq!(
        read(out.join("eml/Inbox.mbox__7.partial.eml")),
        taken_out(2)
    );
    assert_eq!(
        read(out.join("attachments/Inbox.mbox__7__2__p0.pdf")),
        "first"
    );
    assert_eq!(
        read(out.join("attachments/Inbox.mbox__7__3__p0.pdf")),
        "second"
    );

    // one of three was never downloaded; a message the filter drops takes no files along
    t.write(
        &format!("{data}/Messages/8.partial.emlx"),
        emlx(&taken_out(3)),
    );
    t.write(&format!("{data}/Attachments/8/2/p0.pdf"), "one");
    t.write(&format!("{data}/Attachments/8/3/p1.pdf"), "two");
    // a second file of one part does not stand in for another part
    t.write(&format!("{data}/Attachments/8/3/more.pdf"), "three");
    // the header's name in a text is no missing part, but it is noted; the next one is whole
    let quoted = "From: a@example.org\nSubject: s\n\nX-Apple-Content-Length: 9\n";
    t.write(&format!("{data}/Messages/9.partial.emlx"), emlx(quoted));
    let plain = "From: a@example.org\nSubject: s\n\nwords\n";
    t.write(&format!("{data}/Messages/10.partial.emlx"), emlx(plain));
    let out = t.path().join("out2");
    let r = cmli(&[
        "extract",
        "apple-mail",
        s(&acct),
        "--out",
        s(&out),
        "--json",
    ]);
    assert_eq!(r.status.code(), Some(1));
    let v: serde_json::Value = serde_json::from_slice(&r.stdout).unwrap();
    assert_eq!(
        v["attachments_unreadable"],
        serde_json::json!(["Inbox.mbox/8: part 4 (application/pdf) is not on the disk"])
    );
    assert_eq!(
        (&v["partial"], &v["partial_looks_whole"]),
        (&4.into(), &1.into())
    );
    assert_eq!(
        v["partial_notes"],
        serde_json::json!([
            "Inbox.mbox/9: 1 lines mark a part as taken out, but only 0 belong to a known part"
        ])
    );
    // nothing is marked, but the message has no end
    let cut = "From: a@example.org\nContent-Type: multipart/mixed; boundary=b\n\n--b\n\nwords\n";
    t.write("cut/Inbox.mbox/Messages/1.partial.emlx", emlx(cut));
    // a file of the Finder is not the missing part; a multipart that was taken out
    let more = [
        (
            "a",
            "Content-Type: application/pdf\nX-Apple-Content-Length: 9\n\n\n",
            "part 1 (application/pdf) is not on the disk",
        ),
        (
            "b",
            "Content-Type: multipart/mixed; boundary=c\nX-Apple-Content-Length: 9\n\n--c\n\nwords\n--c--\n",
            "part 1 (multipart/mixed) is not on the disk",
        ),
    ];
    for (name, part, want) in more {
        let m = format!(
            "From: a@example.org\nContent-Type: multipart/mixed; boundary=b\n\n--b\n{part}--b--\n"
        );
        t.write(
            &format!("{name}/Inbox.mbox/1/Messages/1.partial.emlx"),
            emlx(&m),
        );
        let file = ".DS_Store";
        t.write(&format!("{name}/Inbox.mbox/1/Attachments/1/1/{file}"), "x");
        let (acct, out) = (t.path().join(name), t.path().join(format!("out-{name}")));
        let r = cmli(&[
            "extract",
            "apple-mail",
            s(&acct),
            "--out",
            s(&out),
            "--json",
        ]);
        assert_eq!(r.status.code(), Some(1), "{name}");
        let v: serde_json::Value = serde_json::from_slice(&r.stdout).unwrap();
        assert_eq!(
            v["attachments_unreadable"],
            serde_json::json!([format!("Inbox.mbox/1: {want}")])
        );
        assert!(v.get("partial_looks_whole").is_none(), "{name}");
    }
    // a mail attached to a mail is an attachment, not a message of the mailbox
    let m = "From: a@example.org\nContent-Type: multipart/mixed; boundary=b\n\n--b\nContent-Type: application/octet-stream\nX-Apple-Content-Length: 9\n\n\n--b--\n";
    t.write("f/Inbox.mbox/1/Messages/7.partial.emlx", emlx(m));
    t.write("f/Inbox.mbox/1/Attachments/7/1/42.partial.emlx", emlx(m));
    let (acct, out) = (t.path().join("f"), t.path().join("out-f"));
    let r = cmli(&[
        "extract",
        "apple-mail",
        s(&acct),
        "--out",
        s(&out),
        "--json",
    ]);
    assert_eq!(r.status.code(), Some(0));
    assert_eq!(names(&out.join("eml")), ["Inbox.mbox__7.partial.eml"]);
    assert_eq!(
        names(&out.join("attachments")),
        ["Inbox.mbox__7__1__42.partial.emlx"]
    );
    // a message without a number takes no other message's files; a `._` file is an attachment unless it is AppleDouble
    let marked =
        "From: a@example.org\nContent-Type: application/pdf\nX-Apple-Content-Length: 9\n\n\n";
    let words = "From: a@example.org\n\nwords\n";
    t.write("g/Inbox.mbox/1/Messages/.partial.emlx", emlx(words));
    t.write(
        "g/Inbox.mbox/1/Attachments/7/1/other.pdf",
        "of another message",
    );
    t.write("h/Inbox.mbox/1/Messages/1.partial.emlx", emlx(marked));
    t.write("h/Inbox.mbox/1/Attachments/1/1/._report.pdf", "%PDF-1.7 x");
    t.write("i/Inbox.mbox/1/Messages/1.partial.emlx", emlx(marked));
    t.write(
        "i/Inbox.mbox/1/Attachments/1/1/._report.pdf",
        b"\x00\x05\x16\x07\x00\x02",
    );
    for (name, code, copied) in [("g", 1, true), ("h", 0, true), ("i", 1, true)] {
        let (acct, out) = (t.path().join(name), t.path().join(format!("out-{name}")));
        let r = cmli(&[
            "extract",
            "apple-mail",
            s(&acct),
            "--out",
            s(&out),
            "--json",
        ]);
        assert_eq!(r.status.code(), Some(code), "{name}");
        assert_eq!(out.join("attachments").exists(), copied, "{name}");
    }
    // a sidecar of AppleDouble beside a message is no message, and the plain report names what is missing
    t.write("j/Inbox.mbox/1/Messages/7.partial.emlx", emlx(marked));
    t.write(
        "j/Inbox.mbox/1/Messages/._7.partial.emlx",
        b"\x00\x05\x16\x07\x00\x02",
    );
    let (acct, out) = (t.path().join("j"), t.path().join("out-j"));
    let r = cmli(&["extract", "apple-mail", s(&acct), "--out", s(&out)]);
    let text = String::from_utf8_lossy(&r.stdout).into_owned();
    assert_eq!(r.status.code(), Some(1));
    assert!(text.contains("unreadable: 0"), "{text}");
    assert!(
        text.contains("Inbox.mbox/7: part 1 (application/pdf) is not on the disk"),
        "{text}"
    );
    // the files of a damaged message are saved; a filter cannot judge them, so with one they are only named
    t.write("k/Inbox.mbox/1/Messages/7.partial.emlx", "999\nFrom: cut");
    t.write("k/Inbox.mbox/1/Attachments/7/2/invoice.pdf", "x");
    t.write("k/Inbox.mbox/1/Attachments/8/2/42.emlx", emlx(words));
    let (acct, out) = (t.path().join("k"), t.path().join("out-k"));
    let r = cmli(&["extract", "apple-mail", s(&acct), "--out", s(&out)]);
    let text = String::from_utf8_lossy(&r.stdout).into_owned();
    assert_eq!(r.status.code(), Some(1));
    assert!(
        text.contains("kept:       0") && text.contains("unreadable: 1"),
        "{text}"
    );
    assert!(
        text.contains(
            "1 files belong to no readable message (1 copied): Inbox.mbox/1/Attachments/8/2/42.emlx"
        ),
        "{text}"
    );
    assert_eq!(
        names(&out.join("attachments")),
        ["Inbox.mbox__7__2__invoice.pdf", "Inbox.mbox__8__2__42.emlx"]
    );
    let out = t.path().join("out-k2");
    let r = cmli(&[
        "extract",
        "apple-mail",
        s(&acct),
        "--out",
        s(&out),
        "--domain",
        "example.org",
    ]);
    let text = String::from_utf8_lossy(&r.stdout).into_owned();
    assert!(
        text.contains("judge them): Inbox.mbox/1/Attachments/7/2/invoice.pdf"),
        "{text}"
    );
    assert!(!out.join("attachments").exists());
    // files beside a whole message are copied too
    t.write("l/Inbox.mbox/1/Messages/7.emlx", emlx(words));
    t.write("l/Inbox.mbox/1/Attachments/7/2/a.pdf", "x");
    let (acct, out) = (t.path().join("l"), t.path().join("out-l"));
    let r = cmli(&["extract", "apple-mail", s(&acct), "--out", s(&out)]);
    assert_eq!(r.status.code(), Some(0));
    assert_eq!(names(&out.join("attachments")), ["Inbox.mbox__7__2__a.pdf"]);
    // whole messages come first in the mbox, so removing duplicates keeps the whole one; a mailbox may be called
    // Attachments; a length that cannot be read is noted
    let no_length = marked.replace("Length: 9", "Length: many");
    t.write("m/Archive.mbox/1/Messages/7.partial.emlx", emlx(&no_length));
    t.write("m/Archive.mbox/1/Attachments/7/1/a.pdf", "x");
    t.write("m/Sent.mbox/Messages/42.emlx", emlx(words));
    t.write(
        "m/Attachments/2024/Receipts.mbox/Messages/7.emlx",
        emlx(words),
    );
    t.write("m/Attachments/2024/Receipts.mbox/Info.plist", "x");
    // a mailbox mailed as an attachment stays one
    t.write(
        "m/Archive.mbox/1/Attachments/7/1/Old.mbox/Messages/8.emlx",
        emlx(words),
    );
    let (acct, out) = (t.path().join("m"), t.path().join("out-m"));
    let r = cmli(&[
        "extract",
        "apple-mail",
        s(&acct),
        "--out",
        s(&out),
        "--json",
    ]);
    assert_eq!(r.status.code(), Some(0));
    let v: serde_json::Value = serde_json::from_slice(&r.stdout).unwrap();
    assert_eq!(v["kept"], 3);
    assert_eq!(
        v["partial_notes"],
        serde_json::json!([
            "Archive.mbox/7: part 1 (application/pdf) has no readable length, its size is not checked"
        ])
    );
    let mbox = read(out.join("extracted.mbox"));
    assert!(
        mbox.find("application/pdf").unwrap() > mbox.rfind("words").unwrap(),
        "{mbox}"
    );
    // a whole message beside a damaged partial one: the files are copied once
    t.write("n/Inbox.mbox/1/Messages/7.emlx", emlx(words));
    t.write("n/Inbox.mbox/1/Messages/7.partial.emlx", "999\nFrom: cut");
    t.write("n/Inbox.mbox/1/Attachments/7/2/invoice.pdf", "x");
    // attachments of a mailbox inside a mailbox called Attachments
    t.write(
        "o/Attachments/2024/R.mbox/Messages/7.partial.emlx",
        emlx(marked),
    );
    t.write("o/Attachments/2024/R.mbox/Attachments/7/1/invoice.pdf", "x");
    // nothing but a sidecar is left: saved, but no error
    t.write("p/Inbox.mbox/1/Messages/1.emlx", emlx(words));
    t.write(
        "p/Inbox.mbox/1/Attachments/7/._2",
        b"\x00\x05\x16\x07\x00\x02",
    );
    for (name, code, files) in [
        ("n", 1, "Inbox.mbox__7__2__invoice.pdf"),
        ("o", 0, "Attachments__2024__R.mbox__7__1__invoice.pdf"),
        ("p", 0, "Inbox.mbox__._2"),
    ] {
        let (acct, out) = (t.path().join(name), t.path().join(format!("out-{name}")));
        let r = cmli(&["extract", "apple-mail", s(&acct), "--out", s(&out)]);
        assert_eq!(r.status.code(), Some(code), "{name}");
        assert_eq!(names(&out.join("attachments")), [files], "{name}");
    }
    // of two partial messages the one in which nothing looks missing comes first
    t.write("q/A.mbox/Messages/7.partial.emlx", emlx(marked));
    t.write("q/B.mbox/Messages/9.partial.emlx", emlx(words));
    let (acct, out) = (t.path().join("q"), t.path().join("out-q"));
    cmli(&["extract", "apple-mail", s(&acct), "--out", s(&out)]);
    let mbox = read(out.join("extracted.mbox"));
    assert!(
        mbox.find("application/pdf").unwrap() > mbox.find("words").unwrap(),
        "{mbox}"
    );
    // of two incomplete ones the one with less missing comes first
    let two = |html: &str| {
        format!(
            "From: a@example.org\nContent-Type: multipart/alternative; boundary=b\n\n--b\n\n\n--b\nContent-Type: text/html\n{html}\n--b--\n"
        )
    };
    t.write(
        "r/A.mbox/Messages/7.partial.emlx",
        emlx(&two("X-Apple-Content-Length: 9\n\n")),
    );
    t.write(
        "r/B.mbox/Messages/9.partial.emlx",
        emlx(&two("\n<p>here</p>")),
    );
    let (acct, out) = (t.path().join("r"), t.path().join("out-r"));
    cmli(&["extract", "apple-mail", s(&acct), "--out", s(&out)]);
    let mbox = read(out.join("extracted.mbox"));
    assert!(
        mbox.find("<p>here").unwrap() < mbox.find("X-Apple").unwrap(),
        "{mbox}"
    );
    // parts beside the message as `.emlxpart`, marked or not; without their message they are saved and named
    let m = "From: a@example.org\nContent-Type: multipart/mixed; boundary=b\n\n--b\nContent-Type: application/pdf\nContent-Transfer-Encoding: base64\nX-Apple-Content-Length: 5\n\n\n--b\nContent-Type: image/png\nContent-Transfer-Encoding: base64\n\n\n--b--\n";
    t.write("s/I.mbox/Messages/5.partial.emlx", emlx(m));
    t.write("s/I.mbox/Messages/5.1.emlxpart", "eA==\n");
    t.write("s/I.mbox/Messages/5.2.emlxpart", "eA==\n");
    let (acct, out) = (t.path().join("s"), t.path().join("out-s"));
    let r = cmli(&[
        "extract",
        "apple-mail",
        s(&acct),
        "--out",
        s(&out),
        "--json",
    ]);
    assert_eq!(r.status.code(), Some(0));
    let v: serde_json::Value = serde_json::from_slice(&r.stdout).unwrap();
    assert!(v.get("partial_notes").is_none(), "{v}");
    assert_eq!(
        names(&out.join("attachments")),
        ["I.mbox__5__1.emlxpart", "I.mbox__5__2.emlxpart"]
    );
    t.write("s/I.mbox/Messages/9.2.emlxpart", "eA==\n");
    t.write("s/I.mbox/Messages/odd.emlxpart", "eA==\n");
    let out = t.path().join("out-s2");
    let r = cmli(&["extract", "apple-mail", s(&acct), "--out", s(&out)]);
    let text = String::from_utf8_lossy(&r.stdout).into_owned();
    assert_eq!(r.status.code(), Some(1));
    assert!(
        text.contains("no readable message (1 copied): I.mbox/Messages/9.2.emlxpart"),
        "{text}"
    );
    assert!(text.contains("I.mbox/Messages/odd.emlxpart"), "{text}");
    assert!(out.join("attachments/I.mbox__9__2.emlxpart").exists());
    // an unmarked empty part with a file name is a missing attachment
    let m = "From: a@example.org\nContent-Type: multipart/mixed; boundary=b\n\n--b\n\nwords\n--b\nContent-Type: application/pdf; name=\"x.pdf\"\n\n\n--b--\n";
    t.write("u/I.mbox/Messages/5.partial.emlx", emlx(m));
    let (acct, out) = (t.path().join("u"), t.path().join("out-u"));
    let r = cmli(&["extract", "apple-mail", s(&acct), "--out", s(&out)]);
    let text = String::from_utf8_lossy(&r.stdout).into_owned();
    assert_eq!(r.status.code(), Some(1));
    assert!(
        text.contains("part 2 (application/pdf) is an attachment without content"),
        "{text}"
    );
    // nothing is ever written into the source
    let inside = acct.join("new/out");
    let r = cmli(&["extract", "apple-mail", s(&acct), "--out", s(&inside)]);
    assert!(!r.status.success() && !acct.join("new").exists());
    // an empty file is copied, but it is not the part
    let m = "From: a@example.org\nContent-Type: multipart/mixed; boundary=b\n\n--b\nContent-Type: application/pdf\nX-Apple-Content-Length: 9000\n\n\n--b--\n";
    t.write("e/Inbox.mbox/1/Messages/1.partial.emlx", emlx(m));
    t.write("e/Inbox.mbox/1/Attachments/1/1/report.pdf", "");
    t.write("e/Inbox.mbox/1/Attachments/1/1/other.pdf", "x".repeat(9000));
    let (acct, out) = (t.path().join("e"), t.path().join("out-e"));
    let r = cmli(&[
        "extract",
        "apple-mail",
        s(&acct),
        "--out",
        s(&out),
        "--json",
    ]);
    assert_eq!(r.status.code(), Some(1));
    let v: serde_json::Value = serde_json::from_slice(&r.stdout).unwrap();
    assert_eq!(
        v["attachments_unreadable"],
        serde_json::json!(["Inbox.mbox/1: part 1 (application/pdf) is an empty file on the disk"])
    );
    assert!(
        out.join("attachments/Inbox.mbox__1__1__report.pdf")
            .exists()
    );
    // an empty part that is not marked is a note
    let m = "From: a@example.org\nContent-Type: multipart/mixed; boundary=b\n\n--b\n\n\n--b\nContent-Type: text/calendar\nX-Apple-Content-Length: 9\n\n\n--b--\n";
    t.write("d/Inbox.mbox/1/Messages/1.partial.emlx", emlx(m));
    t.write("d/Inbox.mbox/1/Attachments/1/2/invite.ics", "x");
    let (acct, out) = (t.path().join("d"), t.path().join("out-d"));
    let r = cmli(&[
        "extract",
        "apple-mail",
        s(&acct),
        "--out",
        s(&out),
        "--json",
    ]);
    assert_eq!(r.status.code(), Some(0));
    let v: serde_json::Value = serde_json::from_slice(&r.stdout).unwrap();
    assert_eq!(
        v["partial_notes"],
        serde_json::json!(["Inbox.mbox/1: part 1 (text/plain) is empty"])
    );
    let (acct2, out) = (t.path().join("cut"), t.path().join("out4"));
    let r = cmli(&[
        "extract",
        "apple-mail",
        s(&acct2),
        "--out",
        s(&out),
        "--json",
    ]);
    assert_eq!(r.status.code(), Some(1));
    let v: serde_json::Value = serde_json::from_slice(&r.stdout).unwrap();
    assert_eq!(
        v["attachments_unreadable"],
        serde_json::json!(["Inbox.mbox/1: the message has no proper end, more may be missing"])
    );
    let out = t.path().join("out3");
    let r = cmli(&[
        "extract",
        "apple-mail",
        s(&acct),
        "--out",
        s(&out),
        "--domain",
        "other.example",
        "--json",
    ]);
    assert_eq!(r.status.code(), Some(0));
    assert!(!out.join("attachments").exists());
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

#[test]
fn outlook_mac_cache_gives_messages_bodies_and_attachments() {
    let t = TempDir::new("outlook-mac");
    let inside = msg(
        "A One <one@example.org>",
        "x@other.example",
        "inside",
        Some("mac1@x"),
        "hello from the cache",
    );
    let outside = msg(
        "two@other.example",
        "y@other.example",
        "outside",
        Some("mac2@x"),
        "bye",
    );
    t.write("profile/Files/S0/2/Attachments/1.eml", &inside);
    t.write("profile/Files/S0/2/Attachments/2.eml", &outside);
    t.write(
        "profile/Files/S0/2/Attachments/sub dir/3.eml",
        inside.replace("mac1@x", "mac3@x"),
    );
    t.write(
        "profile/Files/S0/2/Attachments/report.pdf",
        b"%PDF-fake-bytes",
    );
    t.write(
        "profile/Files/S0/2/Attachments/sub dir/report.pdf",
        b"%PDF-other",
    );
    t.write("profile/Files/S0/2/Attachments/note.txt", "a note");
    t.write(
        "profile/Files/S0/2/EFMData/body1.dat",
        "<p>ping one@example.org</p>",
    );
    t.write(
        "profile/Files/S0/1282/EFMData/body2.dat",
        "<p>nothing here</p>",
    );
    t.write(
        "profile/Files/S0/1282/EFMData/body3.dat",
        "<p>www.example.org</p>",
    );
    t.write("profile/HxStore.hxd", b"closed store bytes");

    let profile = t.path().join("profile");
    let out = t.path().join("out");
    let r = cmli(&[
        "extract",
        "outlook-mac",
        s(&profile),
        "--out",
        s(&out),
        "--domain",
        "example.org",
    ]);
    let stdout = String::from_utf8_lossy(&r.stdout).into_owned();
    assert_eq!(
        r.status.code(),
        Some(0),
        "{stdout} {}",
        String::from_utf8_lossy(&r.stderr)
    );
    assert!(stdout.contains("kept:       2"), "{stdout}");
    assert!(stdout.contains("filtered:   1"), "{stdout}");
    assert!(stdout.contains("bodies:     2"), "{stdout}");
    assert!(stdout.contains("attachments: 3"), "{stdout}");

    // messages went through the sink like any eml tree, byte for byte
    let files = names(&out.join("eml"));
    assert_eq!(files.len(), 2, "{files:?}");
    assert!(files.iter().any(|f| f.contains("Attachments__1.eml")));
    let stored = files
        .iter()
        .find(|f| f.contains("Attachments__1.eml"))
        .unwrap();
    assert_eq!(read(out.join("eml").join(stored)), inside);

    // bodies are byte for byte, named by store and stem; the unrelated one was filtered out
    let bodies = names(&out.join("bodies"));
    assert_eq!(bodies, ["S0-1282__body3.html", "S0-2__body1.html"]);
    assert_eq!(
        std::fs::read(out.join("bodies/S0-2__body1.html")).unwrap(),
        b"<p>ping one@example.org</p>"
    );

    // attachments: flattened names, no overwriting; the domain filter does not apply to them
    let atts = names(&out.join("attachments"));
    assert_eq!(atts.len(), 3, "{atts:?}");
    assert!(atts.contains(&"note.txt".to_owned()));
    assert!(atts.contains(&"report.pdf".to_owned()));
    assert!(
        atts.contains(&"sub_dir__report.pdf".to_owned())
            || atts.iter().any(|a| a.contains("report.pdf-2"))
    );
    assert_eq!(
        std::fs::read(out.join("attachments/note.txt")).unwrap(),
        b"a note"
    );

    // the manifest covers messages, bodies and attachments; attachments.jsonl lists each one
    let manifest = read(out.join("manifest.sha256"));
    assert_eq!(manifest.lines().count(), 7, "{manifest}");
    assert!(manifest.contains("bodies/S0-2__body1.html"));
    assert!(manifest.contains("attachments/note.txt"));
    for line in manifest.lines() {
        let (hash, file) = line.split_once("  ").unwrap();
        assert_eq!(
            hash,
            cmli::stage::sha256(&std::fs::read(out.join(file)).unwrap())
        );
    }
    let jsonl = read(out.join("attachments.jsonl"));
    let lines: Vec<&str> = jsonl.lines().collect();
    assert_eq!(lines.len(), 3);
    for line in &lines {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        assert!(v["source"].as_str().unwrap().contains("Attachments"));
        assert!(v["stored_as"].as_str().unwrap().starts_with("attachments/"));
        assert_eq!(v["sha256"].as_str().unwrap().len(), 64);
        assert!(v["size"].as_u64().unwrap() > 0);
    }

    // --json reports the same counts as data
    let out2 = t.path().join("out2");
    let r2 = cmli(&[
        "extract",
        "outlook-mac",
        s(&profile),
        "--out",
        s(&out2),
        "--json",
    ]);
    assert_eq!(
        r2.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&r2.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&r2.stdout).unwrap();
    assert_eq!(v["kept"], 3);
    assert_eq!(v["bodies"].as_array().unwrap().len(), 3);
    assert_eq!(v["attachments"].as_array().unwrap().len(), 3);
}

#[test]
fn outlook_mac_without_attachments_and_with_a_name_collision() {
    let t = TempDir::new("outlook-mac-noatt");
    let inside = msg("a@example.org", "b@example.org", "x", Some("n1@x"), "one");
    t.write("p/Files/S0/2/Attachments/1.eml", &inside);
    // two attachment paths that sanitize to the same stored name
    t.write("p/Files/S0/2/Attachments/a b.txt", "first");
    t.write("p/Files/S0/2/Attachments/a_b.txt", "second");
    t.write("p/Files/S0/2/EFMData/b.dat", "<p>body</p>");

    let profile = t.path().join("p");
    let out = t.path().join("out");
    let r = cmli(&[
        "extract",
        "outlook-mac",
        s(&profile),
        "--out",
        s(&out),
        "--no-attachments",
    ]);
    assert_eq!(
        r.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&r.stdout)
    );
    assert!(!out.join("attachments").exists());
    assert!(out.join("bodies/S0-2__b.html").exists());

    let out2 = t.path().join("out2");
    let r2 = cmli(&["extract", "outlook-mac", s(&profile), "--out", s(&out2)]);
    assert_eq!(
        r2.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&r2.stderr)
    );
    let atts = names(&out2.join("attachments"));
    assert_eq!(atts.len(), 2, "{atts:?}");
    assert!(atts.contains(&"a_b.txt".to_owned()));
    assert!(atts.iter().any(|a| a.contains("-2")));
    let mut contents: Vec<String> = atts
        .iter()
        .map(|a| read(out2.join("attachments").join(a)))
        .collect();
    contents.sort();
    assert_eq!(contents, ["first", "second"]);
}

#[test]
fn a_damaged_pst_is_refused_and_a_missing_one_is_named() {
    let t = TempDir::new("pst-bad");
    let bad = t.write(
        "broken.pst",
        b"this is not a pst file at all, just some bytes",
    );
    let out = t.path().join("out");
    let r = cmli(&["extract", "pst", s(&bad), "--out", s(&out)]);
    assert_eq!(r.status.code(), Some(1));
    assert!(
        !out.join("eml").exists() || names(&out.join("eml")).is_empty(),
        "nothing was extracted from a file that is not a PST"
    );
    let missing = cmli(&[
        "extract",
        "pst",
        s(&t.path().join("nope.pst")),
        "--out",
        s(&t.path().join("out2")),
    ]);
    assert_eq!(missing.status.code(), Some(2));
}

#[test]
fn the_crates_empty_pst_opens_without_any_message() {
    // The crate's own example file, found through the registry cache the build already
    // uses; it is never copied into this repository. Without it the test is skipped.
    let found = std::fs::read_dir(home_registry_src())
        .ok()
        .and_then(|entries| {
            entries
                .flatten()
                .map(|e| e.path().join("outlook-pst-1.2.0/examples/Empty.pst"))
                .find(|p| p.is_file())
        });
    let Some(pst) = found else {
        let _ = std::io::Write::write_all(
            &mut std::io::stderr(),
            b"skipped, NOT run: the crate's Empty.pst is not reachable here\n",
        );
        return;
    };
    let t = TempDir::new("pst-empty");
    let out = t.path().join("out");
    let r = cmli(&["extract", "pst", s(&pst), "--out", s(&out)]);
    let stdout = String::from_utf8_lossy(&r.stdout).into_owned();
    assert_eq!(
        r.status.code(),
        Some(0),
        "{stdout} {}",
        String::from_utf8_lossy(&r.stderr)
    );
    assert!(stdout.contains("kept:       0"), "{stdout}");
    assert!(!stdout.contains("bodies:"), "{stdout}");
    assert!(!stdout.contains("attachments:"), "{stdout}");
}

fn home_registry_src() -> std::path::PathBuf {
    std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .unwrap_or_default()
        .join(".cargo/registry/src")
}

#[test]
fn two_bodies_whose_names_become_equal_do_not_stop_the_run() {
    let t = TempDir::new("outlook-mac-body-collision");
    t.write("p/Files/S0/2/EFMData/a b.dat", "<p>first body</p>");
    t.write("p/Files/S0/2/EFMData/a_b.dat", "<p>second body</p>");
    let out = t.path().join("out");
    let r = cmli(&[
        "extract",
        "outlook-mac",
        s(&t.path().join("p")),
        "--out",
        s(&out),
        "--no-attachments",
    ]);
    let stdout = String::from_utf8_lossy(&r.stdout).into_owned();
    assert_eq!(
        r.status.code(),
        Some(0),
        "{stdout} {}",
        String::from_utf8_lossy(&r.stderr)
    );
    assert!(stdout.contains("bodies:     2"), "{stdout}");
    let bodies = names(&out.join("bodies"));
    assert_eq!(bodies.len(), 2, "{bodies:?}");
    assert!(bodies.contains(&"S0-2__a_b.html".to_owned()), "{bodies:?}");
    assert!(
        bodies.iter().any(|b| b.contains("-2.html")),
        "the second name goes before the suffix: {bodies:?}"
    );
    assert!(!bodies.iter().any(|b| b.ends_with("-2")), "{bodies:?}");
}

#[test]
fn a_duplicate_domain_is_searched_once_and_an_empty_one_is_refused() {
    let t = TempDir::new("carve-domains");
    let src = t.write("blob.bin", b"someone@example.org and more text here");
    let outj = t.path().join("hits.jsonl");
    let r = cmli(&[
        "carve",
        s(&src),
        "--domain",
        "Example.ORG",
        "--domain",
        "@example.org",
        "--domain",
        " example.org ",
        "--out",
        s(&outj),
    ]);
    assert_eq!(
        r.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&r.stderr)
    );
    let text = read(&outj);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 1, "one search, one hit: {lines:?}");

    for empty in ["", "@", "  "] {
        let out2 = t.path().join("empty.jsonl");
        let _ = std::fs::remove_file(&out2);
        let bad = cmli(&["carve", s(&src), "--domain", empty, "--out", s(&out2)]);
        assert_eq!(bad.status.code(), Some(2), "domain {empty:?}");
        assert!(!out2.exists(), "no output for a refused domain");
    }
}

#[test]
fn carve_finds_domains_as_ascii_and_utf16_and_refuses_an_existing_output() {
    let t = TempDir::new("carve");
    // an invented binary: filler, an ASCII hit, a UTF-16LE hit, filler again
    let mut data: Vec<u8> = vec![0x00, 0x01, 0x02];
    data.extend_from_slice(b"pad pad pad someone@example.org tail tail");
    let first = data.len() - b"someone@example.org tail tail".len();
    data.extend_from_slice(&[0xff, 0xfe]);
    let second = data.len();
    for unit in "other@EXAMPLE.org".encode_utf16() {
        data.extend_from_slice(&unit.to_le_bytes());
    }
    data.extend_from_slice(b"static static static");
    let src = t.write("blob.bin", &data);
    let outj = t.path().join("hits.jsonl");
    let r = cmli(&[
        "carve",
        s(&src),
        "--domain",
        "example.org",
        "--out",
        s(&outj),
    ]);
    let stdout = String::from_utf8_lossy(&r.stdout).into_owned();
    assert_eq!(
        r.status.code(),
        Some(0),
        "{stdout} {}",
        String::from_utf8_lossy(&r.stderr)
    );
    assert!(stdout.contains("hits:    2"), "{stdout}");
    let text = read(&outj);
    let hits: Vec<serde_json::Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(hits.len(), 2, "{text}");
    assert_eq!(hits[0]["encoding"], "ascii");
    // the hit is the domain itself, which starts after "someone@" in the address
    assert_eq!(hits[0]["offset"], (first + b"someone@".len()) as u64);
    assert_eq!(hits[0]["domain"], "example.org");
    assert_eq!(hits[1]["encoding"], "utf16");
    assert_eq!(hits[1]["offset"], (second + b"other@".len() * 2) as u64);
    // the window is clamped to the file and holds the printable fragments around the hit
    assert_eq!(hits[0]["window"][0], 0);
    let frags = hits[0]["fragments"]["ascii"].as_array().unwrap();
    assert!(
        frags
            .iter()
            .any(|f| f.as_str().unwrap().contains("someone@example.org")),
        "{frags:?}"
    );
    let frags16 = hits[1]["fragments"]["utf16"].as_array().unwrap();
    assert!(
        frags16
            .iter()
            .any(|f| f.as_str().unwrap().contains("other@EXAMPLE.org")),
        "{frags16:?}"
    );
    assert!(hits[0]["source"].as_str().unwrap().ends_with("blob.bin"));

    // an existing output is refused and left alone
    let again = cmli(&[
        "carve",
        s(&src),
        "--domain",
        "example.org",
        "--out",
        s(&outj),
    ]);
    assert_eq!(again.status.code(), Some(1));
    assert_eq!(read(&outj), text);

    // at least one domain is required, and an unknown domain finds nothing
    let no_domain = cmli(&["carve", s(&src), "--out", s(&t.path().join("x.jsonl"))]);
    assert_eq!(no_domain.status.code(), Some(2));
    let none = t.path().join("none.jsonl");
    let r2 = cmli(&[
        "carve",
        s(&src),
        "--domain",
        "absent.example",
        "--out",
        s(&none),
    ]);
    assert_eq!(r2.status.code(), Some(0));
    assert_eq!(read(&none), "");
}

#[test]
fn carve_finds_a_hit_on_a_block_border_once() {
    let t = TempDir::new("carve-border");
    // a hit that starts just before the 1 MiB block border and runs across it
    let mut data = vec![0u8; 1024 * 1024];
    let at = data.len() - 5;
    data[at..].copy_from_slice(b"@exam");
    data.extend_from_slice(b"ple.org and then some padding padding");
    data.extend_from_slice(&vec![0u8; 4096]);
    let src = t.write("big.bin", &data);
    let outj = t.path().join("hits.jsonl");
    let r = cmli(&[
        "carve",
        s(&src),
        "--domain",
        "example.org",
        "--out",
        s(&outj),
    ]);
    let stdout = String::from_utf8_lossy(&r.stdout).into_owned();
    assert_eq!(
        r.status.code(),
        Some(0),
        "{stdout} {}",
        String::from_utf8_lossy(&r.stderr)
    );
    assert!(stdout.contains("hits:    1"), "{stdout}");
    let text = read(&outj);
    let hits: Vec<serde_json::Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(hits.len(), 1, "{text}");
    assert_eq!(hits[0]["offset"], (at + 1) as u64);
    assert_eq!(hits[0]["window"][0], (at + 1).saturating_sub(4096) as u64);
}
