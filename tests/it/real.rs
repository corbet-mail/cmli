// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! The whole run with the real engine against a throwaway Stalwart server.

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
    dir.write("takeout/Mail/All mail Including Spam and Trash.mbox", mbox);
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
