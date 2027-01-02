// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! The whole run with the real engine against a throwaway Stalwart server.

use crate::fake_imap::{Fake, State, folder, msg};
use crate::stalwart::{Account, Server, Tools, tools};
use crate::support::{TempDir, mail, message};
use std::collections::BTreeMap;
use std::process::Output;

/// A job from a source (a snippet of the `[source]` table) into the `new` account of the server.
fn write_job(dir: &TempDir, tools: &Tools, server: &Server, source: &str) -> std::path::PathBuf {
    let old = server.old();
    let new = server.new_account();
    let old_pw = dir.write("old.pw", &old.password);
    let new_pw = dir.write("new.pw", &new.password);
    dir.write(
        "job.toml",
        format!(
            "[source]\n{}\n\n[target]\nurl = \"{}\"\nuser = \"{}\"\npassword = \"file:{}\"\naccount = \"{}\"\n\n[archive]\npath = \"{}\"\n\n[engine]\nprogram = \"{}\"\n",
            source.replace("@OLD_PW@", &old_pw.display().to_string()).replace("@OLD_USER@", &old.user),
            server.http_url(),
            new.user,
            new_pw.display(),
            new.user,
            dir.path().join("archive.sqlite").display(),
            tools.vandelay.display()
        ),
    )
}

fn cmli(args: &[&str], job: &std::path::Path) -> Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_cmli"))
        .args(args)
        .arg("--job")
        .arg(job)
        .output()
        .unwrap()
}

fn show(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// Folder name to message count, folders without mail left out.
fn counts(account: &BTreeMap<String, Vec<cmli::imap::client::Msg>>) -> BTreeMap<String, usize> {
    account
        .iter()
        .filter(|(_, m)| !m.is_empty())
        .map(|(k, v)| (k.clone(), v.len()))
        .collect()
}

fn count_of(account: &BTreeMap<String, Vec<cmli::imap::client::Msg>>, folder: &str) -> usize {
    account.get(folder).map_or(0, Vec::len)
}

fn unseen(msgs: &[cmli::imap::client::Msg]) -> usize {
    msgs.iter().filter(|m| !m.seen()).count()
}

fn fill_source(server: &Server, who: &Account) {
    server.append(
        who,
        "INBOX",
        "\\Seen",
        "15-Jan-2020 10:00:00 +0000",
        &message("a@old.example", "one", "first"),
    );
    server.append(
        who,
        "INBOX",
        "",
        "16-Feb-2021 11:00:00 +0000",
        &message("b@old.example", "two", "second"),
    );
    server.append(
        who,
        "INBOX",
        "\\Seen \\Flagged",
        "17-Mar-2022 12:00:00 +0000",
        &message("c@old.example", "three", "third"),
    );
    server.append(
        who,
        "Receipts",
        "\\Seen",
        "18-Apr-2022 13:00:00 +0000",
        &message("d@old.example", "four", "fourth"),
    );
    server.append(
        who,
        "Receipts",
        "\\Seen",
        "19-May-2022 14:00:00 +0000",
        &message("e@old.example", "five", "fifth"),
    );
    server.append(
        who,
        "Junk Mail",
        "",
        "20-Jun-2022 15:00:00 +0000",
        &message("j@old.example", "junk", "buy"),
    );
}

#[test]
fn an_imap_source_arrives_whole_unfiltered_and_a_rerun_adds_nothing() {
    let Some(tools) = tools("an_imap_source_arrives_whole_unfiltered_and_a_rerun_adds_nothing")
    else {
        return;
    };
    let server = Server::start(&tools);
    let (old, new) = (server.old(), server.new_account());
    fill_source(&server, &old);

    // The target already files everything that is delivered into "Filed"; one delivered message proves it does.
    server.install_sieve(
        &new,
        "filing",
        "require [\"fileinto\", \"mailbox\"];\r\nfileinto :create \"Filed\";\r\n",
    );
    server.deliver(
        "outside@example.org",
        &new.user,
        &message("control@example.org", "control", "delivered"),
    );
    // One message of the source is already at the target, as after an interrupted copy: it must not be copied again.
    server.append(
        &new,
        "INBOX",
        "\\Seen \\Flagged",
        "17-Mar-2022 12:00:00 +0000",
        &message("c@old.example", "three", "third"),
    );
    let before = server.wait_for(&new, "Filed", 1);
    assert_eq!(
        count_of(&before, "Filed"),
        1,
        "the filing rule must be live: {before:?}\n{}",
        server.log_tail()
    );

    let dir = TempDir::new("real-imap");
    let job = write_job(
        &dir,
        &tools,
        &server,
        &format!(
            "kind = \"imap\"\nurl = \"{}\"\nuser = \"@OLD_USER@\"\npassword = \"file:@OLD_PW@\"\nallow_cleartext = true\nskip_roles = [\"junk\", \"trash\"]",
            server.imap_url()
        ),
    );
    let source_before = server.read(&old);

    // A dry run plans and says so; the target is untouched.
    let dry = cmli(&["run", "--dry-run"], &job);
    assert!(dry.status.success(), "{}", show(&dry));
    assert!(show(&dry).contains("dry run"), "{}", show(&dry));
    assert_eq!(
        server.read(&new),
        before,
        "a dry run must not write the target"
    );

    let first = cmli(&["run"], &job);
    assert!(
        first.status.success(),
        "{}\n{}",
        show(&first),
        server.log_tail()
    );
    let target = server.read(&new);
    let expected: BTreeMap<String, usize> = BTreeMap::from([
        ("INBOX".into(), 3),
        ("Receipts".into(), 2),
        ("Filed".into(), 1),
    ]);
    assert_eq!(counts(&target), expected, "{target:?}\n{}", show(&first));
    assert_eq!(
        unseen(&target["INBOX"]),
        1,
        "the unread message stays unread"
    );
    assert_eq!(
        target["INBOX"]
            .iter()
            .filter(|m| m.flags.iter().any(|f| f == "\\Flagged"))
            .count(),
        1
    );
    let dates: Vec<String> = target["INBOX"]
        .iter()
        .filter_map(|m| m.internal_date.clone())
        .collect();
    for year in ["2020", "2021", "2022"] {
        assert!(
            dates.iter().any(|d| d.contains(year)),
            "the original dates are kept: {dates:?}"
        );
    }
    assert_eq!(
        count_of(&target, "Filed"),
        1,
        "imported mail must not pass through the filing rule"
    );
    assert_eq!(
        count_of(&target, "Junk Mail"),
        0,
        "a skipped folder stays behind"
    );
    assert_eq!(
        server.read(&old),
        source_before,
        "the source must be exactly as it was"
    );

    // The same run again changes nothing.
    let again = cmli(&["run"], &job);
    assert!(again.status.success(), "{}", show(&again));
    assert_eq!(
        counts(&server.read(&new)),
        expected,
        "a rerun must not duplicate"
    );

    // New mail at the source arrives in the next run, and only that.
    server.append(
        &old,
        "INBOX",
        "",
        "01-Jul-2022 09:00:00 +0000",
        &message("f@old.example", "six", "sixth"),
    );
    let third = cmli(&["run"], &job);
    assert!(third.status.success(), "{}", show(&third));
    let target = server.read(&new);
    assert_eq!(count_of(&target, "INBOX"), 4, "{target:?}");
    assert_eq!(count_of(&target, "Receipts"), 2);
    assert_eq!(count_of(&target, "Filed"), 1);

    // Verification: three readings agree, and a receipt names exactly what was proven.
    let receipt_path = dir.path().join("archive.sqlite.receipt.json");
    let verified = cmli(&["verify", "--json"], &job);
    assert!(
        verified.status.success(),
        "{}\n{}",
        show(&verified),
        server.log_tail()
    );
    let report: serde_json::Value = serde_json::from_slice(&verified.stdout).unwrap();
    assert_eq!(
        (report["expected"].as_u64(), report["verified"].as_u64()),
        (Some(6), Some(6)),
        "{report}"
    );
    let receipt = cmli::receipt::Receipt::read(&receipt_path).unwrap();
    assert_eq!(receipt.total(), 6);
    let names: Vec<&str> = receipt.folders.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(
        names,
        ["INBOX", "Receipts"],
        "the skipped folder is not in the receipt"
    );

    // The target loses a message: verification must say so, exit with the mismatch status, and
    // remove the receipt so that nothing can be emptied on the strength of an old proof.
    server.delete_first(&new, "Receipts");
    let failed = cmli(&["verify"], &job);
    assert_eq!(failed.status.code(), Some(3), "{}", show(&failed));
    assert!(
        show(&failed).contains("not at the target"),
        "{}",
        show(&failed)
    );
    assert!(
        !receipt_path.exists(),
        "a failed verification must leave no receipt"
    );

    // A rerun brings the lost message back, and then the verification passes again.
    let again = cmli(&["run"], &job);
    assert!(again.status.success(), "{}", show(&again));
    let verified = cmli(&["verify"], &job);
    assert!(
        verified.status.success(),
        "{}\n{}",
        show(&verified),
        server.log_tail()
    );
    assert!(receipt_path.exists());

    // Emptying the source on the strength of that receipt: first the plan, then the phrase it printed.
    let source_before = server.read(&old);
    let shown = cmli(&["empty", "--mode", "trash"], &job);
    assert!(shown.status.success(), "{}", show(&shown));
    assert_eq!(
        server.read(&old),
        source_before,
        "showing the plan must change nothing"
    );
    let shown = String::from_utf8_lossy(&shown.stdout).into_owned();
    let phrase = shown
        .split("--confirm \"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_else(|| panic!("the plan names its phrase: {shown}"))
        .to_owned();
    let emptied = cmli(&["empty", "--mode", "trash", "--confirm", &phrase], &job);
    assert!(
        emptied.status.success(),
        "{}\n{}",
        show(&emptied),
        server.log_tail()
    );
    let source_after = server.read(&old);
    assert_eq!(count_of(&source_after, "INBOX"), 0, "{source_after:?}");
    assert_eq!(count_of(&source_after, "Receipts"), 0);
    assert_eq!(
        count_of(&source_after, "Junk Mail"),
        1,
        "what the job skipped is not touched"
    );
    assert_eq!(
        count_of(&source_after, "Deleted Items"),
        6,
        "the mail went to the Trash folder"
    );
    assert_eq!(
        count_of(&server.read(&new), "INBOX"),
        4,
        "the target keeps everything"
    );
}

#[test]
fn a_takeout_mbox_keeps_its_labels_and_dates() {
    let Some(tools) = tools("a_takeout_mbox_keeps_its_labels_and_dates") else {
        return;
    };
    let server = Server::start(&tools);
    let dir = TempDir::new("real-takeout");
    let mbox = "\
From 1@xxx Mon Jan 15 10:00:00 +0000 2020
Message-ID: <t1@old.example>
Date: Wed, 15 Jan 2020 10:00:00 +0000
X-Gmail-Labels: Inbox,Receipts
Subject: one

first

From 2@xxx Tue Feb 16 11:00:00 +0000 2021
Message-ID: <t2@old.example>
Date: Tue, 16 Feb 2021 11:00:00 +0000
X-Gmail-Labels: Inbox,Unread
Subject: two

second

From 3@xxx Thu Mar 17 12:00:00 +0000 2022
Message-ID: <t3@old.example>
Date: Thu, 17 Mar 2022 12:00:00 +0000
X-Gmail-Labels: Sent
Subject: three

third

From 4@xxx Mon Apr 18 13:00:00 +0000 2022
Message-ID: <t4@old.example>
Date: Mon, 18 Apr 2022 13:00:00 +0000
Subject: four

fourth
";
    // as real mail has them: CRLF. A bare LF has a test of its own below.
    dir.write(
        "takeout/Mail/All mail Including Spam and Trash.mbox",
        mbox.replace('\n', "\r\n"),
    );
    dir.write(
        "takeout/Calendar/me.ics",
        "BEGIN:VCALENDAR\nEND:VCALENDAR\n",
    );
    let job = write_job(
        &dir,
        &tools,
        &server,
        &format!(
            "kind = \"takeout\"\npath = \"{}\"",
            dir.path().join("takeout").display()
        ),
    );
    let run = cmli(&["run"], &job);
    assert!(
        run.status.success(),
        "{}\n{}",
        show(&run),
        server.log_tail()
    );
    let target = server.read(&server.new_account());
    // Four messages, five places: the first one carries two labels and is ONE message in two mailboxes.
    let expected: BTreeMap<String, usize> = BTreeMap::from([
        ("INBOX".into(), 2),
        ("Receipts".into(), 1),
        ("Sent Items".into(), 1),
        ("All mail Including Spam and Trash".into(), 1),
    ]);
    assert_eq!(counts(&target), expected, "{target:?}");
    let mut ids: Vec<&str> = target
        .values()
        .flatten()
        .filter_map(|m| m.message_id.as_deref())
        .collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), 4, "four distinct messages: {ids:?}");
    assert_eq!(
        unseen(&target["INBOX"]),
        1,
        "the Unread label becomes an unread message"
    );
    assert!(target["INBOX"].iter().any(|m| {
        m.internal_date
            .as_deref()
            .is_some_and(|d| d.contains("2020"))
    }));

    // A tree can be verified too (every message arrived), but it is never emptied, so it leaves no receipt.
    let verified = cmli(&["verify", "--json"], &job);
    assert!(verified.status.success(), "{}", show(&verified));
    let report: serde_json::Value = serde_json::from_slice(&verified.stdout).unwrap();
    assert_eq!(
        (
            report["expected"].as_u64(),
            report["not_at_target"].as_u64()
        ),
        (Some(4), Some(0)),
        "{report}"
    );
    assert!(report["receipt"].is_null());
    assert!(!dir.path().join("archive.sqlite.receipt.json").exists());
}

/// The same through the engine with bare LF line ends, as a file on disk can have them: 1.2.4 stores the
/// message as sent, 1.4.0 rewrites it, and `verify` names that as the reason it is not proven.
#[test]
fn a_takeout_mbox_with_bare_line_feeds_is_proven_or_says_why_not() {
    let Some(tools) = tools("a_takeout_mbox_with_bare_line_feeds_is_proven_or_says_why_not") else {
        return;
    };
    let server = Server::start(&tools);
    let dir = TempDir::new("real-takeout-lf");
    dir.write(
        "takeout/Mail/All mail Including Spam and Trash.mbox",
        "From 1@xxx Mon Jan 15 10:00:00 +0000 2020\nMessage-ID: <lf@old.example>\n\
         Date: Wed, 15 Jan 2020 10:00:00 +0000\nX-Gmail-Labels: Inbox\nSubject: one\n\nfirst\n",
    );
    let job = write_job(
        &dir,
        &tools,
        &server,
        &format!(
            "kind = \"takeout\"\npath = \"{}\"",
            dir.path().join("takeout").display()
        ),
    );
    let run = cmli(&["run"], &job);
    assert!(run.status.success(), "{}", show(&run));
    let verified = cmli(&["verify"], &job);
    let said = String::from_utf8_lossy(&verified.stdout);
    let refused = tools.rewrites_line_ends();
    assert_eq!(
        verified.status.code(),
        Some(if refused { 3 } else { 0 }),
        "{said}"
    );
    assert_eq!(
        said.contains("the server changes its line ends"),
        refused,
        "{said}"
    );
}

#[test]
fn a_real_server_gives_an_inventory_that_knows_the_sent_folder_and_the_plus_addresses() {
    let Some(tools) =
        tools("a_real_server_gives_an_inventory_that_knows_the_sent_folder_and_the_plus_addresses")
    else {
        return;
    };
    let server = Server::start(&tools);
    let old = server.old();
    let dir = TempDir::new("real-inventory");
    let received = |id: &str, from: &str, to: &str, extra: &[(&str, &str)]| {
        let mut h = vec![("Message-ID", id), ("From", from), ("To", to)];
        h.extend_from_slice(extra);
        mail(&h, "body")
    };
    server.append(
        &old,
        "INBOX",
        "\\Seen",
        "15-Jan-2020 10:00:00 +0000",
        &received(
            "<r1@old.example>",
            "Pal <pal@example.net>",
            "me@example.org",
            &[],
        ),
    );
    for (i, date) in [
        "01-May-2021 10:00:00 +0000",
        "01-Jun-2021 10:00:00 +0000",
        "01-Jul-2022 10:00:00 +0000",
    ]
    .iter()
    .enumerate()
    {
        server.append(
            &old,
            "INBOX",
            "",
            date,
            &received(
                &format!("<n{i}@old.example>"),
                "news@shop.example.com",
                "me+shop@example.org",
                &[
                    ("List-Id", "<shop.example.com>"),
                    ("List-Unsubscribe", "<mailto:u@shop.example.com>"),
                    ("Precedence", "bulk"),
                ],
            ),
        );
    }
    server.append(
        &old,
        "Sent Items",
        "\\Seen",
        "16-Jan-2020 10:00:00 +0000",
        &received(
            "<o1@old.example>",
            "me@example.org",
            "Pal <pal@example.net>",
            &[("In-Reply-To", "<r1@old.example>")],
        ),
    );
    let secret = dir.write("old.pw", &old.password);
    let job = dir.write(
        "job.toml",
        format!(
            "[source]\nkind = \"imap\"\nurl = \"{}\"\nuser = \"{}\"\npassword = \"file:{}\"\nallow_cleartext = true\n\n[inventory]\npath = \"{}\"\n",
            server.imap_url(),
            old.user,
            secret.display(),
            dir.path().join("inventory.sqlite").display()
        ),
    );
    let out = cmli(&["survey"], &job);
    assert!(out.status.success(), "{}", show(&out));
    assert!(show(&out).contains("inventory kept in"), "{}", show(&out));

    let out = cmli(&["report", "--json"], &job);
    assert!(out.status.success(), "{}", show(&out));
    let r: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(r["totals"]["messages"], 5);
    assert_eq!(
        r["totals"]["sent"], 1,
        "the folder named Sent Items is the sent folder"
    );
    let shop = &r["senders"][0];
    assert_eq!(shop["name"], "news@shop.example.com");
    assert_eq!(shop["messages"], 3);
    assert_eq!(shop["with_unsubscribe"], 3);
    assert_eq!(shop["first"], "2021-05-01");
    assert_eq!(shop["last"], "2022-07-01");
    let pal = r["senders"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "pal@example.net")
        .unwrap();
    assert_eq!(pal["he_wrote"], true);
    assert_eq!(
        pal["in_his_conversations"], 0,
        "no conversation ids on a plain server; the reply header links only sent mail"
    );
    assert_eq!(r["plus_addresses"][0]["address"], "me+shop@example.org");
    assert_eq!(r["plus_addresses"][0]["tag"], "shop");
    assert_eq!(r["plus_addresses"][0]["messages"], 3);
}

#[test]
fn a_sorted_run_lands_every_kept_message_in_the_folder_the_sorter_chose() {
    let Some(tools) = tools("a_sorted_run_lands_every_kept_message_in_the_folder_the_sorter_chose")
    else {
        return;
    };
    let server = Server::start(&tools);
    let (old, new) = (server.old(), server.new_account());
    let dir = TempDir::new("real-sorted");
    let from = |who: &str, id: &str| {
        mail(
            &[
                ("Message-ID", id),
                ("From", &format!("{who}@old.example")),
                ("To", "me@example.org"),
                ("Subject", "hello"),
            ],
            "body of the message",
        )
    };
    // the target already files everything that is delivered into "Filed"; imported mail must not meet that rule
    server.install_sieve(
        &new,
        "filing",
        "require [\"fileinto\", \"mailbox\"];\r\nfileinto :create \"Filed\";\r\n",
    );
    let messages = [
        (
            "INBOX",
            "\\Seen",
            "15-Jan-2020 10:00:00 +0000",
            "shop",
            "<m1@old.example>",
        ),
        (
            "INBOX",
            "",
            "16-Feb-2021 11:00:00 +0000",
            "outlet",
            "<m2@old.example>",
        ),
        (
            "INBOX",
            "\\Seen \\Flagged",
            "17-Mar-2022 12:00:00 +0000",
            "friend",
            "<m3@old.example>",
        ),
        (
            "INBOX",
            "\\Seen \\Answered",
            "18-Apr-2022 13:00:00 +0000",
            "cafe",
            "<m4@old.example>",
        ),
        (
            "INBOX",
            "\\Seen",
            "19-May-2022 14:00:00 +0000",
            "rd",
            "<m5@old.example>",
        ),
        (
            "INBOX",
            "\\Seen",
            "20-Jun-2022 15:00:00 +0000",
            "mine",
            "<m6@old.example>",
        ),
        (
            "INBOX",
            "\\Seen",
            "21-Jul-2022 16:00:00 +0000",
            "kept",
            "<m7@old.example>",
        ),
        (
            "INBOX",
            "\\Seen",
            "22-Aug-2022 17:00:00 +0000",
            "undecided",
            "<m8@old.example>",
        ),
        (
            "Receipts",
            "\\Seen",
            "23-Sep-2022 18:00:00 +0000",
            "bank",
            "<m9@old.example>",
        ),
        (
            "INBOX",
            "\\Seen \\Draft",
            "24-Oct-2022 09:00:00 +0000",
            "draft",
            "<m10@old.example>",
        ),
        (
            "INBOX",
            "\\Seen",
            "25-Nov-2022 10:00:00 +0000",
            "bin",
            "<m11@old.example>",
        ),
        (
            "INBOX",
            "",
            "26-Dec-2022 11:00:00 +0000",
            "spam",
            "<m12@old.example>",
        ),
    ];
    for (folder, flags, date, who, id) in messages {
        server.append(&old, folder, flags, date, &from(who, id));
    }
    let account = &new.user;
    let table = format!(
        r#"
version = 1
[[row]]
name = "the shop"
to = "{account_local}+shop@{domain}"
when = {{ from = "shop@old.example" }}
[[row]]
name = "a dot in the folder"
to = "{account_local}+acme.outlet@{domain}"
when = {{ from = "outlet@old.example" }}
[[row]]
name = "people"
to = "{account}"
when = {{ from = "friend@old.example" }}
[[row]]
name = "an accent"
to = "{account_local}+Cafeteria@{domain}"
when = {{ from = "cafe@old.example" }}
[[row]]
name = "an ampersand"
to = "{account_local}+work+clients.old+R&D@{domain}"
when = {{ from = "rd@old.example" }}
[[row]]
name = "his own"
role = "sent"
when = {{ from = "mine@old.example" }}
[[row]]
name = "kept for later"
role = "archive"
when = {{ from = "kept@old.example" }}
[[row]]
name = "a draft"
role = "drafts"
when = {{ from = "draft@old.example" }}
[[row]]
name = "thrown away at the source, kept here"
role = "trash"
when = {{ from = "bin@old.example" }}
[[row]]
name = "junk"
role = "junk"
when = {{ from = "spam@old.example" }}
[[row]]
name = "receipts stay"
leave = true
when = {{ folder = "Receipts" }}
"#,
        account_local = account.split('@').next().unwrap(),
        domain = account.split('@').nth(1).unwrap(),
    );
    let table_file = dir.write("table.toml", table);
    let old_pw = dir.write("old.pw", &old.password);
    let new_pw = dir.write("new.pw", &new.password);
    let job = dir.write(
        "job.toml",
        format!(
            "[source]\nkind = \"imap\"\nurl = \"{}\"\nuser = \"{}\"\npassword = \"file:{}\"\nallow_cleartext = true\nskip_roles = [\"junk\", \"trash\"]\n\n[inventory]\npath = \"{}\"\n\n[sorting]\ntable = \"{}\"\naddresses = [\"{}\"]\n\n[target]\nurl = \"{}\"\nuser = \"{}\"\npassword = \"file:{}\"\naccount = \"{}\"\n\n[archive]\npath = \"{}\"\n\n[engine]\nprogram = \"{}\"\n",
            server.imap_url(),
            old.user,
            old_pw.display(),
            dir.path().join("inventory.sqlite").display(),
            table_file.display(),
            account,
            server.http_url(),
            new.user,
            new_pw.display(),
            new.user,
            dir.path().join("archive.sqlite").display(),
            tools.vandelay.display()
        ),
    );
    let source_before = server.read(&old);
    let surveyed = cmli(&["survey"], &job);
    assert!(surveyed.status.success(), "{}", show(&surveyed));
    let sorted = cmli(&["sort"], &job);
    assert!(sorted.status.success(), "{}", show(&sorted));
    let sorted_text = show(&sorted);
    assert!(sorted_text.contains("12 messages"), "{sorted_text}");
    assert!(sorted_text.contains("10 to fetch"), "{sorted_text}");
    assert!(sorted_text.contains("1 left"), "{sorted_text}");
    assert!(sorted_text.contains("1 in review"), "{sorted_text}");

    let dry = cmli(&["run", "--dry-run"], &job);
    assert!(dry.status.success(), "{}", show(&dry));
    assert!(show(&dry).contains("brings 10 messages"), "{}", show(&dry));
    assert!(
        server.read(&new).values().all(Vec::is_empty),
        "a dry run writes nothing to the target"
    );

    let first = cmli(&["run"], &job);
    assert!(
        first.status.success(),
        "{}\n{}",
        show(&first),
        server.log_tail()
    );
    let target = server.read(&new);
    // every folder the table named exists once, with the name the target writes it (modified UTF-7), and
    // a plus part with a dot is one folder; special folders are the target's own
    let expected: BTreeMap<String, usize> = [
        "INBOX",
        "shop",
        "acme.outlet",
        "Cafeteria",
        "work/clients.old/R&-D",
        "Sent Items",
        "Archive",
        "Drafts",
        "Deleted Items",
        "Junk Mail",
    ]
    .iter()
    .map(|f| ((*f).to_owned(), 1))
    .collect();
    assert_eq!(counts(&target), expected, "{target:?}\n{}", show(&first));
    assert!(
        target.contains_key("work") && target.contains_key("work/clients.old"),
        "the parents of a folder path are created: {target:?}"
    );
    // dates to the second, and read or unread as at the source
    let one = |folder: &str| &target[folder][0];
    assert!(
        one("shop")
            .internal_date
            .as_deref()
            .unwrap()
            .starts_with("15-Jan-2020 10:00:00")
    );
    assert!(
        one("INBOX")
            .internal_date
            .as_deref()
            .unwrap()
            .starts_with("17-Mar-2022 12:00:00")
    );
    assert!(
        !one("acme.outlet").seen(),
        "the unread message stays unread"
    );
    assert!(one("shop").seen());
    assert!(one("INBOX").flags.iter().any(|f| f == "\\Flagged"));
    assert!(one("Cafeteria").flags.iter().any(|f| f == "\\Answered"));
    assert!(one("Drafts").flags.iter().any(|f| f == "\\Draft"));
    // delivery rules do not touch imported mail, and nothing waiting in review or left alone arrived
    assert_eq!(count_of(&target, "Filed"), 0, "{target:?}");
    assert_eq!(count_of(&target, "Receipts"), 0);
    assert_eq!(
        server.read(&old),
        source_before,
        "the source is exactly as it was"
    );

    // the same run again changes nothing, at the source or at the target
    let again = cmli(&["run"], &job);
    assert!(
        again.status.success(),
        "{}\n{}",
        show(&again),
        server.log_tail()
    );
    assert!(show(&again).contains("0 in this run"), "{}", show(&again));
    assert_eq!(
        counts(&server.read(&new)),
        expected,
        "a rerun must not duplicate"
    );
    assert_eq!(server.read(&old), source_before);

    // verification accounts for every message of the inventory: kept ones proven, the others counted
    let verified = cmli(&["verify", "--json"], &job);
    assert!(
        verified.status.success(),
        "{}\n{}",
        show(&verified),
        server.log_tail()
    );
    let report: serde_json::Value = serde_json::from_slice(&verified.stdout).unwrap();
    assert_eq!(
        (report["expected"].as_u64(), report["verified"].as_u64()),
        (Some(10), Some(8)),
        "{report}"
    );
    assert_eq!(report["excepted"], 2, "{report}");
    assert_eq!(report["left"], 1, "{report}");
    assert_eq!(report["review"], 1, "{report}");
    assert_eq!(report["misplaced"], 0, "{report}");
    assert!(dir.path().join("archive.sqlite.receipt.json").exists());

    // the target loses a message: the proof leaves it out, and a rerun does not bring it back
    server.delete_first(&new, "shop");
    let without = cmli(&["verify"], &job);
    assert!(without.status.success(), "{}", show(&without));
    assert!(
        show(&without).contains("1: not at the target"),
        "{}",
        show(&without)
    );
    let again = cmli(&["run"], &job);
    assert!(again.status.success(), "{}", show(&again));
    let verified = cmli(&["verify"], &job);
    assert!(
        verified.status.success(),
        "{}\n{}",
        show(&verified),
        server.log_tail()
    );
    assert!(
        show(&verified).contains("1: waiting in review"),
        "{}",
        show(&verified)
    );

    // a message of the source that was marked read since is still one message at the target
    server.append(
        &old,
        "INBOX",
        "\\Seen",
        "27-Jan-2023 12:00:00 +0000",
        &from("shop", "<m13@old.example>"),
    );
    // the run sees it itself: it surveys and sorts right before it acts
    let third = cmli(&["run"], &job);
    assert!(
        third.status.success(),
        "{}\n{}",
        show(&third),
        server.log_tail()
    );
    assert!(show(&third).contains("1 in this run"), "{}", show(&third));
    let target = server.read(&new);
    // the new one; the deleted one stays deleted
    assert_eq!(count_of(&target, "shop"), 1, "{target:?}");
    assert_eq!(count_of(&target, "INBOX"), 1);

    // emptying the source on the strength of the receipt takes exactly the kept messages: what the table left
    // alone and what waits in review stay where they are
    let verified = cmli(&["verify"], &job);
    assert!(
        verified.status.success(),
        "{}\n{}",
        show(&verified),
        server.log_tail()
    );
    let shown = cmli(&["empty", "--mode", "trash"], &job);
    assert!(shown.status.success(), "{}", show(&shown));
    let shown = String::from_utf8_lossy(&shown.stdout).into_owned();
    let phrase = shown
        .split("--confirm \"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_else(|| panic!("the plan names its phrase: {shown}"))
        .to_owned();
    let emptied = cmli(&["empty", "--mode", "trash", "--confirm", &phrase], &job);
    assert!(
        emptied.status.success(),
        "{}\n{}",
        show(&emptied),
        server.log_tail()
    );
    let source = server.read(&old);
    assert_eq!(
        count_of(&source, "INBOX"),
        4,
        "the message in review stays, the two whose copy is in the trash or spam folder, and the one whose \
         copy was deleted at the target: {source:?}"
    );
    assert_eq!(
        count_of(&source, "Receipts"),
        1,
        "what the table left alone stays"
    );
    assert_eq!(count_of(&source, "Deleted Items"), 8);
    assert_eq!(
        count_of(&server.read(&new), "shop"),
        1,
        "the target keeps everything"
    );
}

/// A job over the account `new` itself.
fn account_job(dir: &TempDir, server: &Server, table: &str, extra: &str) -> std::path::PathBuf {
    let new = server.new_account();
    let password = dir.write("new.pw", &new.password);
    let table = dir.write("table.toml", table);
    dir.write(
        "account.toml",
        format!(
            "[source]\nkind = \"jmap\"\nurl = \"{}\"\nuser = \"{}\"\npassword = \"file:{}\"\naccount = \"{}\"\n\n[inventory]\npath = \"{}\"\n\n[sorting]\ntable = \"{}\"\naddresses = [\"{}\"]\n{extra}",
            server.http_url(),
            new.user,
            password.display(),
            new.user,
            dir.path().join("inventory.sqlite").display(),
            table.display(),
            new.user,
        ),
    )
}

/// The ten messages of an account that was copied to the server some time ago: `(folder, flags, sender)`.
const OLD_MAIL: &[(&str, &str, &str)] = &[
    ("INBOX", "\\Seen", "news@shop.example.com"),
    ("INBOX", "", "billing@shop.example.com"),
    ("INBOX", "\\Seen \\Flagged", "friend@example.org"),
    ("Old", "\\Seen", "news@shop.example.net"),
    ("Old", "", "bank@bank.example.org"),
    ("Old", "\\Seen", "friend@example.org"),
    ("Old/2019", "\\Seen \\Answered", "news@shop.example.com"),
    ("Old/2019", "\\Seen", "bank@bank.example.org"),
    ("Old/2019", "\\Seen", "me@example.org"),
    ("Keep", "\\Seen", "news@shop.example.com"),
];

fn fill_account(server: &Server) {
    let new = server.new_account();
    for (i, (folder, flags, sender)) in OLD_MAIL.iter().enumerate() {
        let id = format!("<a{i}@example.org>");
        let subject = if sender.starts_with("billing") {
            "=?utf-8?q?Your_invoice?="
        } else {
            "hello"
        };
        server.append(
            &new,
            folder,
            flags,
            "15-Jan-2020 10:00:00 +0000",
            &mail(
                &[
                    ("Message-ID", &id),
                    ("From", sender),
                    ("To", "me@example.org"),
                    ("Subject", subject),
                ],
                "a body that is never asked for",
            ),
        );
    }
}

fn account_table(server: &Server) -> String {
    let user = server.new_account().user;
    let (local, domain) = user.split_once('@').unwrap();
    format!(
        "version = 1\ncomplete = true\nunmatched = \"{local}+rest@{domain}\"\n\
         [[row]]\nname = \"bills\"\nto = \"{local}+money+bills@{domain}\"\nwhen = {{ subject = \"*invoice*\" }}\n\
         [[row]]\nname = \"sent\"\nrole = \"sent\"\nwhen = {{ from = \"me@example.org\" }}\n\
         [[row]]\nname = \"people\"\nto = \"{user}\"\nwhen = {{ from = \"friend@example.org\" }}\n\
         [[row]]\nname = \"the rest of the old\"\nto = \"{local}+shops+{{service}}@{domain}\"\nwhen = {{ folder = [\"Old\", \"Old/*\", \"Inbox\"] }}\n"
    )
}

fn rows(path: &std::path::Path, sql: &str) -> Vec<String> {
    let db = rusqlite::Connection::open(path).unwrap();
    let mut st = db.prepare(sql).unwrap();
    st.query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

#[test]
fn a_message_over_the_targets_limit_stays_at_the_source_and_the_rest_arrives() {
    let Some(tools) =
        tools("a_message_over_the_targets_limit_stays_at_the_source_and_the_rest_arrives")
    else {
        return;
    };
    // the sorted way joins once the direct run reports such a message without failing
    over_the_limit(&tools, false);
}

/// The engine is left to it in an unsorted run; a sorted run does not even fetch the message.
fn over_the_limit(tools: &Tools, sorted: bool) {
    let server = Server::with_upload_limit(tools, Some(25 * 1024 * 1024));
    let (old, new) = (server.old(), server.new_account());
    let date = "15-Jan-2020 10:00:00 +0000";
    server.append(
        &old,
        "INBOX",
        "",
        date,
        &message("s@old.example", "s", "small"),
    );
    let line = format!("{}\r\n", "x".repeat(1022));
    let big = message("big@old.example", "big", &line.repeat(26 * 1024));
    server.append(&old, "INBOX", "", date, &big);
    let dir = TempDir::new("real-too-large");
    let job = write_job(
        &dir,
        tools,
        &server,
        &format!(
            "kind = \"imap\"\nurl = \"{}\"\nuser = \"@OLD_USER@\"\npassword = \"file:@OLD_PW@\"\nallow_cleartext = true",
            server.imap_url()
        ),
    );
    let mut steps: Vec<&str> = vec!["survey", "run", "run", "verify"];
    if sorted {
        let table = dir.write(
            "table.toml",
            format!(
                "version = 1\n[[row]]\nname = \"all\"\nto = \"{}\"\nwhen = {{ folder = \"INBOX\" }}\n",
                new.user
            ),
        );
        let text = std::fs::read_to_string(&job).unwrap();
        dir.write(
            "job.toml",
            format!(
                "{text}\n[inventory]\npath = \"{}\"\n\n[sorting]\ntable = \"{}\"\naddresses = [\"{}\"]\n",
                dir.path().join("inventory.sqlite").display(),
                table.display(),
                new.user
            ),
        );
        steps.insert(1, "sort");
    }
    for step in steps {
        let out = cmli(&[step], &job);
        let text = show(&out);
        assert!(out.status.success(), "sorted={sorted} {step}: {text}");
        if step == "run" {
            assert!(
                text.contains("stays at the source: INBOX uid 2 ("),
                "sorted={sorted}: {text}"
            );
            assert_eq!(text.contains("exceeds maxSizeUpload"), !sorted, "{text}");
        }
        if step == "verify" {
            assert!(
                text.contains("1: larger than the job or the target allows"),
                "sorted={sorted}: {text}"
            );
        }
    }
    let target = server.read(&new);
    assert_eq!(count_of(&target, "INBOX"), 1, "sorted={sorted}: {target:?}");
}

#[test]
fn gmail_is_surveyed_copied_verified_and_then_emptied_into_its_trash() {
    let Some(tools) = tools("gmail_is_surveyed_copied_verified_and_then_emptied_into_its_trash")
    else {
        return;
    };
    let server = Server::start(&tools);
    let new = server.new_account();
    let letter = |n: u64| {
        msg(
            n,
            &[],
            message(&format!("m{n}@x"), &format!("letter {n}"), "text"),
        )
    };
    let gmail = Fake::start(State {
        gmail: true,
        user: "user".into(),
        password: "pw".into(),
        folders: vec![
            folder("INBOX", &[], vec![letter(1)]),
            folder(
                "[Gmail]/All Mail",
                &["\\All"],
                (1..=3).map(letter).collect(),
            ),
            folder("[Gmail]/Trash", &["\\Trash"], vec![]),
        ],
        ..State::default()
    });
    let dir = TempDir::new("real-gmail");
    let source = dir.write("source.pw", "pw");
    let job = write_job(
        &dir,
        &tools,
        &server,
        &format!(
            "kind = \"imap\"\nurl = \"{}\"\nuser = \"user\"\npassword = \"file:{}\"\nallow_cleartext = true\nskip_roles = [\"junk\", \"trash\"]",
            gmail.url(),
            source.display()
        ),
    );
    for step in ["survey", "run", "verify"] {
        let out = cmli(&[step], &job);
        assert!(out.status.success(), "{step}: {}", show(&out));
    }
    let plan = show(&cmli(&["empty", "--mode", "trash"], &job));
    let phrase = plan
        .lines()
        .find_map(|l| l.split_once("--confirm ").map(|(_, p)| p.trim()))
        .unwrap_or_else(|| panic!("no phrase in: {plan}"))
        .trim_matches(['"', '\''])
        .to_owned();
    let out = cmli(&["empty", "--mode", "trash", "--confirm", &phrase], &job);
    assert!(out.status.success(), "{}", show(&out));
    let held = |name: &str| gmail.folder(name).messages.len();
    assert_eq!(
        (
            held("INBOX"),
            held("[Gmail]/All Mail"),
            held("[Gmail]/Trash")
        ),
        (0, 0, 3),
        "{}",
        show(&out)
    );
    let target = counts(&server.read(&new));
    assert_eq!(target.values().sum::<usize>(), 3, "{target:?}");
}

#[test]
fn a_jmap_account_is_surveyed_without_touching_it_and_sorted_as_it_is() {
    let Some(tools) = tools("a_jmap_account_is_surveyed_without_touching_it_and_sorted_as_it_is")
    else {
        return;
    };
    let server = Server::start(&tools);
    let new = server.new_account();
    fill_account(&server);
    let before = server.read(&new);
    let dir = TempDir::new("real-account");
    let job = account_job(&dir, &server, &account_table(&server), "");
    let surveyed = cmli(&["survey"], &job);
    assert!(
        surveyed.status.success(),
        "{}\n{}",
        show(&surveyed),
        server.log_tail()
    );
    assert_eq!(
        server.read(&new),
        before,
        "a survey changes nothing, no flag either"
    );
    let inventory = dir.path().join("inventory.sqlite");
    assert_eq!(rows(&inventory, "SELECT id FROM jmap").len(), 10);
    assert_eq!(
        rows(
            &inventory,
            "SELECT DISTINCT CAST(year AS TEXT) FROM messages"
        ),
        ["2020"]
    );
    assert_eq!(
        rows(
            &inventory,
            "SELECT subject FROM messages WHERE subject != 'hello'"
        ),
        ["Your invoice"]
    );
    assert_eq!(
        rows(
            &inventory,
            "SELECT label FROM labels WHERE label LIKE 'Old/%'"
        )
        .len(),
        3
    );
    let sorted = cmli(&["sort"], &job);
    assert!(sorted.status.success(), "{}", show(&sorted));
    assert!(show(&sorted).contains("10 messages"), "{}", show(&sorted));
    assert!(show(&sorted).contains("10 to fetch"), "{}", show(&sorted));

    // a second survey keeps the messages it knows, takes the new one and drops the one that is gone
    server.delete_first(&new, "Keep");
    server.append(
        &new,
        "Old",
        "",
        "16-Jan-2020 10:00:00 +0000",
        &message("n@example.org", "new", "body"),
    );
    let again = cmli(&["survey"], &job);
    assert!(again.status.success(), "{}", show(&again));
    assert_eq!(rows(&inventory, "SELECT id FROM jmap").len(), 10);
    assert_eq!(
        rows(
            &inventory,
            "SELECT subject FROM messages WHERE subject = 'new'"
        ),
        ["new"]
    );
    // an account is not copied or verified
    for command in ["run", "verify"] {
        let refused = cmli(&[command], &job);
        assert_eq!(refused.status.code(), Some(2), "{}", show(&refused));
    }
}

/// Folder to the messages in it (id, flags, arrival), folders without mail left out.
type Kept = (Option<String>, Vec<String>, Option<String>);

fn contents(server: &Server) -> BTreeMap<String, Vec<Kept>> {
    server
        .read(&server.new_account())
        .into_iter()
        .filter(|(_, m)| !m.is_empty())
        .map(|(folder, msgs)| {
            let mut all: Vec<_> = msgs
                .into_iter()
                .map(|m| (m.message_id, m.flags, m.internal_date))
                .collect();
            all.sort();
            (folder, all)
        })
        .collect()
}

fn sizes<T>(c: &BTreeMap<String, Vec<T>>) -> Vec<(&str, usize)> {
    c.iter().map(|(k, v)| (k.as_str(), v.len())).collect()
}

fn place_table(server: &Server) -> String {
    let user = server.new_account().user;
    let (local, domain) = user.split_once('@').unwrap();
    let rest = account_table(server).replace(
        "[[row]]\nname = \"bills\"",
        "[services]\nshop = [\"shop.example.com\", \"shop.example.net\"]\nbank = [\"bank.example.org\"]\n\
         [[row]]\nname = \"bills\"",
    );
    rest.replace(
        "[[row]]\nname = \"the rest of the old\"",
        &format!(
            "[[row]]\nname = \"old bank\"\nrole = \"archive\"\nwhen = {{ from = \"bank@*\", folder = \"Old/2019\" }}\n\
             [[row]]\nname = \"unused\"\nto = \"{local}+unused@{domain}\"\nwhen = {{ from = \"nobody@example.org\" }}\n\
             [[row]]\nname = \"the rest of the old\""
        ),
    )
}

/// A surveyed and sorted account of ten messages, with `[place] from = ["INBOX", "Old"]`.
fn sorted_account(server: &Server, dir: &TempDir) -> std::path::PathBuf {
    fill_account(server);
    let job = account_job(
        dir,
        server,
        &place_table(server),
        "\n[place]\nfrom = [\"INBOX\", \"Old\"]\n",
    );
    for command in ["survey", "sort"] {
        let done = cmli(&[command], &job);
        assert!(
            done.status.success(),
            "{}\n{}",
            show(&done),
            server.log_tail()
        );
    }
    job
}

fn phrase(shown: &Output) -> String {
    let text = show(shown);
    text.split("--confirm \"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_else(|| panic!("the plan names its phrase: {text}"))
        .to_owned()
}

const PLACED: &[(&str, usize)] = &[
    ("Archive", 1),
    ("INBOX", 2),
    ("Keep", 1),
    ("Sent Items", 1),
    ("money/bills", 1),
    ("shops/bank", 1),
    ("shops/shop", 3),
];

#[test]
fn place_moves_what_the_table_says_only_when_confirmed_and_can_undo_it() {
    let Some(tools) = tools("place_moves_what_the_table_says_only_when_confirmed_and_can_undo_it")
    else {
        return;
    };
    let server = Server::start(&tools);
    let dir = TempDir::new("real-place");
    let job = sorted_account(&server, &dir);
    let before = contents(&server);
    let folders_before: Vec<String> = server.read(&server.new_account()).into_keys().collect();
    let journal = dir.path().join("inventory.sqlite.place.journal");

    // the plan changes nothing: no message, no folder, no journal
    let shown = cmli(&["place"], &job);
    assert!(
        shown.status.success(),
        "{}\n{}",
        show(&shown),
        server.log_tail()
    );
    let text = show(&shown);
    assert!(text.contains("8 to move; 1 in place already"), "{text}");
    assert!(text.contains("1 outside [place] from"), "{text}");
    assert!(text.contains("shops/shop (to be created)"), "{text}");
    let wrong = cmli(&["place", "--confirm", "place 8 messages"], &job);
    assert_eq!(wrong.status.code(), Some(1), "{}", show(&wrong));
    assert_eq!(contents(&server), before);
    let folders: Vec<String> = server.read(&server.new_account()).into_keys().collect();
    assert_eq!(folders, folders_before);
    assert!(!journal.exists());

    let placed = cmli(&["place", "--confirm", &phrase(&shown)], &job);
    assert!(
        placed.status.success(),
        "{}\n{}",
        show(&placed),
        server.log_tail()
    );
    assert!(
        show(&placed).contains("moved 8 messages"),
        "{}",
        show(&placed)
    );
    let after = contents(&server);
    assert_eq!(sizes(&after), PLACED, "{after:?}\n{}", show(&placed));
    // nothing lost, no flag or date changed
    let all = |c: &BTreeMap<String, Vec<Kept>>| {
        let mut all: Vec<Kept> = c.values().flatten().cloned().collect();
        all.sort();
        all
    };
    assert_eq!(all(&after), all(&before));
    assert!(!server.read(&server.new_account()).contains_key("unused"));

    // the same again finds everything in place
    let again = cmli(&["place", "--confirm", &phrase(&shown)], &job);
    assert!(again.status.success(), "{}", show(&again));
    assert!(
        show(&again).contains("moved 0 messages;"),
        "{}",
        show(&again)
    );
    // and a survey of the sorted account has nothing to move either
    for command in ["survey", "sort"] {
        assert!(cmli(&[command], &job).status.success());
    }

    let undo = ["place", "--undo", journal.to_str().unwrap()];
    let shown = cmli(&undo, &job);
    assert!(shown.status.success(), "{}", show(&shown));
    assert!(show(&shown).contains("8 to move back"), "{}", show(&shown));
    assert_eq!(
        contents(&server),
        after,
        "showing the way back changes nothing"
    );
    let phrase = phrase(&shown);
    let back = cmli(&[undo[0], undo[1], undo[2], "--confirm", &phrase], &job);
    assert!(
        back.status.success(),
        "{}\n{}",
        show(&back),
        server.log_tail()
    );
    assert_eq!(contents(&server), before);
}

#[test]
fn place_finishes_after_an_interruption_and_leaves_alone_what_changed_meanwhile() {
    let Some(tools) =
        tools("place_finishes_after_an_interruption_and_leaves_alone_what_changed_meanwhile")
    else {
        return;
    };
    let server = Server::start(&tools);
    let dir = TempDir::new("real-place-stop");
    let job = sorted_account(&server, &dir);
    let new = server.new_account();
    let loaded = cmli::job::Job::load(&job).unwrap();
    let run = |confirm: Option<&str>, options: cmli::place::Options| {
        let mut out = Vec::new();
        let done = cmli::place::run(&loaded, confirm, options, &mut out);
        (done, String::from_utf8(out).unwrap())
    };
    let (_, shown) = run(None, Default::default());
    // somebody files one message away after the plan was shown
    server.move_first(&new, "Old", "Keep");
    let before = contents(&server);
    let phrase = shown
        .split("--confirm \"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    let mut stop = |_| Err(cmli::error::Error::Io("interrupted".into()));
    let (stopped, _) = run(
        Some(phrase),
        cmli::place::Options {
            batch: Some(3),
            after_batch: Some(&mut stop),
            step: None,
        },
    );
    assert!(stopped.is_err());
    let half = contents(&server);
    assert_ne!(half, before);

    let (done, text) = run(Some(phrase), Default::default());
    let done = done.unwrap().unwrap_or_else(|| panic!("{text}"));
    assert_eq!((done.changed, done.gone), (0, 0), "{text}");
    assert!(done.moved > 0 && done.moved <= 5, "{done:?}");
    let after = contents(&server);
    assert_eq!(after.values().map(Vec::len).sum::<usize>(), 10, "{after:?}");
    assert_eq!(
        after["Keep"].len(),
        2,
        "the message filed away stays there: {after:?}"
    );

    // the journal of the first run covers both; a line that cannot be read is shown by number
    let journal = dir.path().join("inventory.sqlite.place.journal");
    let mut text = std::fs::read(&journal).unwrap();
    text.extend_from_slice(b"{\"id\":\"cut");
    std::fs::write(&journal, text).unwrap();
    let mut out = Vec::new();
    cmli::place::undo(&loaded, &journal, None, Default::default(), &mut out).unwrap();
    let shown = String::from_utf8(out).unwrap();
    let phrase = shown
        .split("--confirm \"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    assert!(
        shown.contains("1 lines of the journal could not be read"),
        "{shown}"
    );
    let mut out = Vec::new();
    cmli::place::undo(
        &loaded,
        &journal,
        Some(phrase),
        Default::default(),
        &mut out,
    )
    .unwrap();
    let done = String::from_utf8(out).unwrap();
    let summary = done.split("moved ").last().unwrap();
    assert!(
        summary.contains("1 lines of the journal could not be read"),
        "{done}"
    );
    assert_eq!(contents(&server), before);

    // a change made with an old state is not carried out
    let client = cmli::account::connect(&loaded.source).unwrap();
    let ids = client.email_ids().unwrap();
    let (state, list) = client.emails_by_id(&ids[..1], &["mailboxIds"]).unwrap();
    let here: std::collections::BTreeSet<String> = list[0]["mailboxIds"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    server.move_first(&new, "Keep", "INBOX");
    let stale = client.set_mailboxes(&[(&ids[0], &here)], &state).unwrap();
    assert_eq!(stale, None);

    // a folder of the account that differs only by case from a wanted one stops the plan
    let user = new.user.clone();
    let table = std::fs::read_to_string(dir.path().join("table.toml")).unwrap();
    let (local, domain) = user.split_once('@').unwrap();
    let changed = table.replace(
        &format!("to = \"{user}\""),
        &format!("to = \"{local}+keep@{domain}\""),
    );
    assert_ne!(changed, table);
    dir.write("table.toml", changed);
    for command in ["survey", "sort"] {
        assert!(cmli(&[command], &job).status.success());
    }
    let refused = cmli(&["place"], &job);
    assert_eq!(refused.status.code(), Some(1), "{}", show(&refused));
    assert!(
        show(&refused).contains("only by case"),
        "{}",
        show(&refused)
    );
}

#[test]
fn an_email_that_leaves_between_two_pages_does_not_hide_another_one() {
    let Some(tools) = tools("an_email_that_leaves_between_two_pages_does_not_hide_another_one")
    else {
        return;
    };
    let server = Server::start(&tools);
    let new = server.new_account();
    fill_account(&server);
    let dir = TempDir::new("real-paging");
    let job = cmli::job::Job::load(&account_job(&dir, &server, "version = 1\n", "")).unwrap();
    let client = cmli::account::connect(&job.source).unwrap();
    let all = client.email_ids().unwrap();
    assert_eq!(all.len(), 10);

    // `which` picks, from the first page of three, the email that is destroyed before the second is asked for
    let mut present = all;
    for which in [0, 2] {
        let mut pages: Vec<usize> = Vec::new();
        let mut destroyed = None;
        let listed = client
            .email_ids_paged(3, &mut |page| {
                pages.push(page.len());
                if destroyed.is_none() {
                    server.destroy(&new, &client.account_id, &page[which]);
                    destroyed = Some(page[which].clone());
                }
                Ok(())
            })
            .unwrap();
        let destroyed = destroyed.unwrap();
        assert!(
            pages.len() >= 3 && pages.iter().all(|n| *n <= 3),
            "the list really came in pages: {pages:?}"
        );
        present.retain(|id| *id != destroyed);
        let missed: Vec<&String> = present.iter().filter(|id| !listed.contains(id)).collect();
        assert!(
            missed.is_empty(),
            "page[{which}] destroyed, missed {missed:?}"
        );
        // an id already given out stays in the list unless it was the anchor
        assert_eq!(listed.contains(&destroyed), which != 2, "{listed:?}");
    }
}

/// What `stalwart::a_test_that_does_not_run_says_so` runs without the programs.
#[test]
fn skip_probe() {
    let _ = crate::stalwart::tools("skip_probe");
}
