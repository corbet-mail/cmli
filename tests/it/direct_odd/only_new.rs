// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! A later run brings only what no earlier run has brought, whatever became of it at the target since.

use super::*;
use cmli::jmap::{Client, Copied, CopyRequest};
use cmli::secret::SecretRef;
use std::collections::BTreeSet;

const DATE_2030: &str = "2030";

fn ids(c: &Case) -> BTreeSet<String> {
    c.there().into_values().flatten().collect()
}

/// The owner at the target, by IMAP.
fn owner(c: &Case, commands: &[&str]) {
    let new = c.server.new_account();
    imap_commands(c.server.imap, &(new.user, new.password), commands);
}

fn six(t: &Tools) -> Case {
    Case::new(
        t,
        state(vec![
            folder("INBOX", &[], some(6, "m")),
            folder("Kept", &[], vec![]),
        ]),
        "",
    )
}

#[test]
fn deleted_and_moved_at_the_target_stay_so_and_new_mail_arrives() {
    let Some(t) = given("deleted_and_moved_at_the_target_stay_so_and_new_mail_arrives") else {
        return;
    };
    let c = six(&t);
    c.must("first", "run", 0, 6, 0, None);
    owner(
        &c,
        &[
            "SELECT \"rest\"",
            "MOVE 1 \"shop\"",
            "MOVE 1 \"Deleted Items\"",
            "STORE 1 +FLAGS (\\Deleted)",
            "EXPUNGE",
        ],
    );
    let left = ids(&c);
    let folders = c.there();
    assert_eq!(left.len(), 5, "{folders:?}");
    c.says("run", &["1: deleted at the target"]);
    assert_eq!(
        c.there(),
        folders,
        "nothing came back and nothing was moved"
    );

    // the trash is emptied, which is what becomes of mail in it
    owner(
        &c,
        &[
            "SELECT \"Deleted Items\"",
            "STORE 1:* +FLAGS (\\Deleted)",
            "EXPUNGE",
        ],
    );
    c.must("the trash is emptied", "run", 0, 4, 0, None);
    c.says("run", &["2: deleted at the target"]);

    let late = msg(7, &[], plain("m7", "a@example.org", "text"));
    c.fake.state.lock().unwrap().folders[0].messages.push(late);
    let before = ids(&c);
    c.must("one is new", "run", 0, 5, 0, None);
    assert_eq!(
        ids(&c).difference(&before).collect::<Vec<_>>(),
        ["m7"],
        "only the new one"
    );
    c.must("and no more", "run", 0, 5, 0, None);
    c.must("verify", "verify", 0, 5, 0, Some(5));
    c.says("verify", &["2: not at the target"]);
}

/// Cut off in the middle, and the owner deletes one of what had arrived before the run goes on: once with the
/// import answered and never read back, which is brought again since nobody has seen that it arrived, once with
/// a proven first portion, which stays deleted.
#[test]
fn a_run_cut_off_goes_on_and_only_what_was_read_back_stays_deleted() {
    let Some(t) = given("a_run_cut_off_goes_on_and_only_what_was_read_back_stays_deleted") else {
        return;
    };
    for read_back in [false, true] {
        let c = Case::new(&t, state(vec![folder("INBOX", &[], some(250, "m"))]), "");
        let imports = Arc::new(AtomicUsize::new(0));
        c.on(move |_, body| {
            if has(body, "\"Email/import\"") {
                let before = imports.fetch_add(1, Ordering::SeqCst);
                if read_back && before == 1 {
                    return Do::Reply(500, json!({}));
                }
            } else if !read_back
                && imports.load(Ordering::SeqCst) == 1
                && has(body, "\"Email/get\"")
                && has(body, "\"receivedAt\"")
            {
                return Do::Reply(500, json!({}));
            }
            Do::Pass
        });
        c.must("cut after the first portion", "run", 1, 100, 0, None);
        c.off();
        owner(
            &c,
            &["SELECT \"rest\"", "STORE 1 +FLAGS (\\Deleted)", "EXPUNGE"],
        );
        let left = ids(&c);
        let there = if read_back { 249 } else { 250 };
        c.must("goes on", "run", 0, there, 0, None);
        assert_eq!(ids(&c).intersection(&left).count(), 99, "{:?}", c.rows());
        let (_, said) = c.cmli("run");
        assert_eq!(said.contains("deleted at the target"), read_back, "{said}");
        c.must("verify", "verify", 0, there, 0, Some(there));
    }
}

#[test]
fn what_was_deleted_stays_away_under_new_numbers_and_in_other_folders_of_the_source() {
    let Some(t) = given("what_was_deleted_stays_away_under_new_numbers_and_in_other_folders")
    else {
        return;
    };
    let c = six(&t);
    c.must("first", "run", 0, 6, 0, None);
    let all = ids(&c);
    let delete_one = || {
        let before = ids(&c);
        owner(
            &c,
            &["SELECT \"rest\"", "STORE 1 +FLAGS (\\Deleted)", "EXPUNGE"],
        );
        before.difference(&ids(&c)).next().unwrap().clone()
    };
    // files a message of the source's inbox elsewhere there
    let file_away = |id: &str| {
        let mut s = c.fake.state.lock().unwrap();
        let word = format!("<{id}@");
        let at = s.folders[0]
            .messages
            .iter()
            .position(|m| has(&m.raw, &word))
            .unwrap();
        let mut m = s.folders[0].messages.remove(at);
        m.uid += 500;
        s.folders[1].messages.push(m);
    };

    let first = delete_one();
    {
        let mut s = c.fake.state.lock().unwrap();
        s.folders[0].uidvalidity = 2000;
        for m in &mut s.folders[0].messages {
            m.uid += 100;
        }
    }
    c.must("renumbered", "run", 0, 5, 0, None);
    // noticed by an earlier run, filed away afterwards
    file_away(&first);
    c.must("filed away", "run", 0, 5, 0, None);
    // deleted and filed away between the same two runs
    let second = delete_one();
    file_away(&second);
    c.must("both at once", "run", 0, 4, 0, None);
    c.says("run", &["2: deleted at the target"]);
    let mut expected = all;
    expected.remove(&first);
    expected.remove(&second);
    assert_eq!(ids(&c), expected);
    c.must("verify", "verify", 0, 4, 0, Some(4));
}

/// Deleted at the target and later at the source too: that was the owner both times, and the rest of the mail
/// still gets its receipt.
#[test]
fn deleted_on_both_sides_still_gives_a_receipt() {
    let Some(t) = given("deleted_on_both_sides_still_gives_a_receipt") else {
        return;
    };
    let c = six(&t);
    c.must("first", "run", 0, 6, 0, None);
    let before = ids(&c);
    owner(
        &c,
        &["SELECT \"rest\"", "STORE 1 +FLAGS (\\Deleted)", "EXPUNGE"],
    );
    let gone = format!("<{}@", before.difference(&ids(&c)).next().unwrap());
    c.must("noticed", "run", 0, 5, 0, None);
    c.fake.state.lock().unwrap().folders[0]
        .messages
        .retain(|m| !has(&m.raw, &gone));
    c.must("gone at the source too", "run", 0, 5, 0, None);
    c.must("verify", "verify", 0, 5, 0, Some(5));
}

/// A listing of the target leaves one email out: it is taken for deleted, and for there again once listed.
#[test]
fn one_left_out_of_a_listing_is_proven_again_when_listed() {
    let Some(t) = given("one_left_out_of_a_listing_is_proven_again_when_listed") else {
        return;
    };
    let c = six(&t);
    c.must("first", "run", 0, 6, 0, None);
    let once = Arc::new(AtomicBool::new(false));
    c.on(move |_, body| {
        if has(body, "\"Email/get\"") && has(body, "\"size\"") && !once.swap(true, Ordering::SeqCst)
        {
            return Do::Edit(Box::new(|v| {
                let answer = &mut v["methodResponses"][0][1];
                let left_out = answer["list"].as_array_mut().unwrap().remove(0);
                answer["notFound"] = json!([left_out["id"]]);
            }));
        }
        Do::Pass
    });
    c.says("run", &["1: deleted at the target"]);
    c.off();
    let (code, said) = c.cmli("run");
    assert_eq!(code, 0, "{said}");
    assert!(!said.contains("deleted at the target"), "{said}");
    c.must("verify", "verify", 0, 6, 0, Some(6));
}

/// A copy that was never seen as it was sent proves nothing about an arrival: when it goes, whoever took it,
/// the message is brought again and not written off as deleted.
#[test]
fn a_copy_never_seen_right_is_not_called_deleted() {
    let Some(t) = given("a_copy_never_seen_right_is_not_called_deleted") else {
        return;
    };
    let c = Case::new(&t, state(vec![folder("INBOX", &[], some(1, "m"))]), "");
    // the server reads back other bytes than it was sent
    c.on(|_, body| {
        if !has(body, "digest:sha-256") {
            return Do::Pass;
        }
        Do::Edit(Box::new(|v| {
            v["methodResponses"][0][1]["list"][0]["digest:sha-256"] =
                json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        }))
    });
    c.must("read back otherwise", "run", 3, 1, 0, None);
    c.off();
    owner(
        &c,
        &["SELECT \"rest\"", "STORE 1 +FLAGS (\\Deleted)", "EXPUNGE"],
    );
    c.must("brought again", "run", 0, 1, 0, None);
    c.must("verify", "verify", 0, 1, 0, Some(1));
}

/// A copy of ours with a wrong date is named while it is there, and no second copy is put beside one in the
/// trash. Once it is gone the message is brought again: it never arrived as it was sent.
#[test]
fn a_wrong_copy_that_was_thrown_away_is_brought_again() {
    let Some(t) = given("a_wrong_copy_that_was_thrown_away_is_brought_again") else {
        return;
    };
    for act in ["deletes", "trashes"] {
        let c = one_wrongly_dated(&t);
        let there = c.server.read(&c.server.new_account());
        let (name, at) = there
            .iter()
            .find_map(|(name, m)| {
                let wrong = |m: &cmli::imap::client::Msg| {
                    m.internal_date
                        .as_deref()
                        .unwrap_or_default()
                        .contains(DATE_2030)
                };
                Some((name, m.iter().position(wrong)? + 1))
            })
            .unwrap();
        let select = format!("SELECT \"{name}\"");
        if act == "deletes" {
            let flag = format!("STORE {at} +FLAGS (\\Deleted)");
            owner(&c, &[&select, &flag, "EXPUNGE"]);
        } else {
            let to_trash = format!("MOVE {at} \"Deleted Items\"");
            owner(&c, &[&select, &to_trash]);
            // still there with its wrong date: named, and no second copy beside it
            c.must(act, "run", 3, 3, 0, None);
            owner(
                &c,
                &[
                    "SELECT \"Deleted Items\"",
                    "STORE 1:* +FLAGS (\\Deleted)",
                    "EXPUNGE",
                ],
            );
        }
        c.must(act, "run", 0, 3, 0, None);
        c.must(act, "verify", 0, 3, 0, Some(3));
    }
}

/// Filed at the source into a folder whose mail the table sends to another account: the copy is not brought
/// again, and is checked where it lies. `place` is what moves it.
#[test]
fn one_the_table_now_sends_to_another_account_is_checked_where_it_lies() {
    let Some(t) = given("one_the_table_now_sends_to_another_account_is_checked_where_it_lies")
    else {
        return;
    };
    let table = "version = 1\nunmatched = \"new@example.test\"\n[[row]]\nname = \"shop\"\nto = \"shops@example.test\"\nwhen = { folder = [\"Kept\"] }\n";
    let accounts = "[[sorting.account]]\naccount = \"new@example.test\"\naddresses = [\"new@example.test\"]\n[[sorting.account]]\naccount = \"shops@example.test\"\naddresses = [\"shops@example.test\"]\n";
    let c = Case::with(
        &t,
        state(vec![
            folder("INBOX", &[], some(3, "m")),
            folder("Kept", &[], vec![]),
        ]),
        "",
        table,
        accounts,
    );
    c.must("first", "run", 0, 3, 0, None);
    {
        let mut s = c.fake.state.lock().unwrap();
        let mut m = s.folders[0].messages.remove(0);
        m.uid += 500;
        s.folders[1].messages.push(m);
    }
    c.must("filed at the source", "run", 0, 3, 0, None);
    c.says("run", &["place"]);
    // a flag set at the source since is passed to the copy, in the account where that is
    c.fake.state.lock().unwrap().folders[1].messages[0]
        .flags
        .push("\\Flagged".into());
    c.must("flagged", "run", 0, 3, 0, None);
    let flagged = c.server.read(&c.server.new_account());
    let flagged = flagged
        .values()
        .flatten()
        .filter(|m| m.flags.iter().any(|f| f == "\\Flagged"));
    assert_eq!(flagged.count(), 1);
    c.must("verify", "verify", 0, 3, 0, Some(3));
    let (_, said) = c.cmli("verify --json");
    let json = &said[said.find('{').unwrap()..=said.rfind('}').unwrap()];
    let report: Value = serde_json::from_str(json).unwrap();
    assert_eq!(report["placement_differs"], 1, "{said}");

    // carried to that account, as `place` does: found there without a run in between
    carry_over(&c, "Kept", "shops@example.test");
    c.must("verify after the move", "verify", 0, 3, 0, Some(3));
}

/// An older form is never read: what it says of the mail may be wrong. `run` keeps it beside a new one and
/// takes what lies at the target for what was imported, so nothing is there twice.
#[test]
fn an_inventory_of_an_older_form_is_refused_and_made_anew_beside_the_old_one() {
    let Some(t) =
        given("an_inventory_of_an_older_form_is_refused_and_made_anew_beside_the_old_one")
    else {
        return;
    };
    let c = six(&t);
    c.must("first", "run", 0, 6, 0, None);
    c.must("verify", "verify", 0, 6, 0, Some(6));
    older_form(&c);
    for command in ["verify", "empty --mode trash"] {
        let (code, said) = c.cmli(command);
        assert!(
            code == 1 && said.contains("older form"),
            "{command}: {code} {said}"
        );
    }
    let kept = c.dir.path().join("inventory.sqlite.form1");
    assert!(!kept.exists());
    c.says("run", &["6 found at the target"]);
    assert_eq!(c.count(), (6, 0), "nothing was imported again");
    assert!(kept.exists());
    c.must("verify the new one", "verify", 0, 6, 0, Some(6));
}

/// What `empty` took by an older form cannot be had from the target.
#[test]
fn an_older_inventory_by_which_empty_took_mail_is_refused_outright() {
    let Some(t) = given("an_older_inventory_by_which_empty_took_mail_is_refused_outright") else {
        return;
    };
    let c = six(&t);
    c.must("first", "run", 0, 6, 0, None);
    c.must("verify", "verify", 0, 6, 0, Some(6));
    let (_, plan) = c.cmli("empty --mode delete");
    let phrase = plan.split("--confirm \"").nth(1).unwrap();
    let phrase = phrase.split('"').next().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_cmli"))
        .args(["empty", "--mode", "delete", "--confirm", phrase, "--job"])
        .arg(&c.job)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    older_form(&c);
    for command in ["run", "verify", "empty --mode trash"] {
        let (code, said) = c.cmli(command);
        assert!(
            code == 1 && said.contains("not made anew"),
            "{command}: {code} {said}"
        );
    }
    assert!(!c.dir.path().join("inventory.sqlite.form1").exists());
}

/// As a tool before this one left it.
fn older_form(c: &Case) {
    let db = rusqlite::Connection::open(c.dir.path().join("inventory.sqlite")).unwrap();
    db.execute_batch("PRAGMA user_version = 1").unwrap();
}

/// `place` moved the copy into an account that no message the source lists needs any more.
#[test]
fn a_copy_moved_to_an_account_no_listed_message_needs_is_still_found() {
    let Some(t) = given("a_copy_moved_to_an_account_no_listed_message_needs_is_still_found") else {
        return;
    };
    let table = "version = 1\nunmatched = \"new@example.test\"\n[[row]]\nname = \"shop\"\nto = \"shops@example.test\"\nwhen = { folder = [\"Kept\"] }\n";
    let accounts = "[[sorting.account]]\naccount = \"new@example.test\"\naddresses = [\"new@example.test\"]\n[[sorting.account]]\naccount = \"shops@example.test\"\naddresses = [\"shops@example.test\"]\n";
    let folders = vec![
        folder("INBOX", &[], some(3, "m")),
        folder("Kept", &[], vec![]),
    ];
    let c = Case::with(&t, state(folders), "", table, accounts);
    c.must("first", "run", 0, 3, 0, None);
    carry_over(&c, "INBOX", "shops@example.test");
    c.fake.state.lock().unwrap().folders[0].messages.remove(0);
    c.must("verify", "verify", 0, 3, 0, Some(2));
}

/// Copies the first arrival of a source folder into another account and removes it where it was.
fn carry_over(c: &Case, folder: &str, to: &str) {
    let db = rusqlite::Connection::open(c.dir.path().join("inventory.sqlite")).unwrap();
    let id: String = db
        .query_row(
            "SELECT email FROM arrived WHERE folder = ?1 ORDER BY uid",
            [folder],
            |r| r.get(0),
        )
        .unwrap();
    let new = c.server.new_account();
    let secret = SecretRef::File(c.dir.write("carry.pw", &new.password))
        .resolve()
        .unwrap();
    let url = c.server.http_url();
    let from = Client::connect(&url, &new.user, &secret, &new.user).unwrap();
    let other = from.for_account(to).unwrap();
    let mailbox = other
        .mailboxes()
        .unwrap()
        .into_iter()
        .find(|m| m.role.as_deref() == Some("inbox"))
        .unwrap()
        .id;
    let received = from.emails_by_id(std::slice::from_ref(&id), &["id", "receivedAt"]);
    let received = received.unwrap().1[0]["receivedAt"]
        .as_str()
        .unwrap()
        .to_owned();
    let request = CopyRequest {
        id: &id,
        mailboxes: &BTreeSet::from([mailbox]),
        keywords: &BTreeSet::new(),
        received: &received,
    };
    let copied = other.copy(&from, &[request]).unwrap();
    assert!(matches!(copied[..], [Copied::New(_)]), "{copied:?}");
    let state = from.email_state().unwrap();
    from.destroy(&[id], &state).unwrap().unwrap();
}

/// Two messages that are the same byte for byte with the same date, both seen at the source: when one leaves,
/// the other is not taken for the one that moved, and gets a copy of its own. Once with the first copy still at
/// the target, once with it deleted there.
#[test]
fn an_identical_message_seen_beside_the_other_is_not_taken_for_it() {
    let Some(t) = given("an_identical_message_seen_beside_the_other_is_not_taken_for_it") else {
        return;
    };
    for deleted in [false, true] {
        let twin = some(1, "m").remove(0);
        let mut other = twin.clone();
        other.uid = 2;
        let c = Case::new(&t, state(vec![folder("INBOX", &[], vec![twin, other])]), "");
        c.must("one of the two", "run --limit 1", 0, 1, 0, None);
        c.fake.state.lock().unwrap().folders[0].messages.remove(0);
        if deleted {
            owner(
                &c,
                &["SELECT \"rest\"", "STORE 1 +FLAGS (\\Deleted)", "EXPUNGE"],
            );
        }
        let (there, twice) = if deleted { (1, 0) } else { (2, 1) };
        c.must("the other one", "run", 0, there, twice, None);
        if deleted {
            // the first one went on both sides between two runs: nothing says that the owner meant it
            c.must("verify", "verify", 3, there, twice, None);
        } else {
            c.must("verify", "verify", 0, there, twice, Some(1));
        }
    }
}

/// `empty` took everything, and the owner puts one back at the source: it is brought again, since each time a
/// message leaves, the target has to hold a copy for it.
#[test]
fn what_empty_took_and_the_owner_put_back_is_brought_again() {
    let Some(t) = given("what_empty_took_and_the_owner_put_back_is_brought_again") else {
        return;
    };
    let c = six(&t);
    c.must("first", "run", 0, 6, 0, None);
    c.must("verify", "verify", 0, 6, 0, Some(6));
    let back = c.fake.state.lock().unwrap().folders[0].messages[0].clone();
    let empty = || {
        let run = |confirm: Option<&str>| {
            let mut command = Command::new(env!("CARGO_BIN_EXE_cmli"));
            command
                .args(["empty", "--mode", "delete", "--job"])
                .arg(&c.job);
            if let Some(phrase) = confirm {
                command.args(["--confirm", phrase]);
            }
            let o = command.output().unwrap();
            let said = String::from_utf8_lossy(&o.stdout).into_owned();
            assert!(
                o.status.success(),
                "{said}{}",
                String::from_utf8_lossy(&o.stderr)
            );
            said
        };
        let shown = run(None);
        let phrase = shown.split("--confirm \"").nth(1).unwrap();
        run(Some(phrase.split('"').next().unwrap()));
    };
    empty();
    {
        let mut s = c.fake.state.lock().unwrap();
        assert!(s.folders[0].messages.is_empty(), "all left");
        let mut again = back;
        again.uid = 50;
        s.folders[0].messages.push(again);
    }
    c.must("put back", "run", 0, 7, 1, Some(6));
    c.must("put back", "verify", 0, 7, 1, Some(1));
    empty();
    let (code, said) = c.cmli("verify");
    assert_eq!(code, 0, "{said}");
}

/// Deleted at the target and at the source between the same two runs: no run saw that the source still had it,
/// so `verify` goes on saying that it is nowhere.
#[test]
fn gone_from_both_between_two_runs_is_not_called_the_owners_deletion() {
    let Some(t) = given("gone_from_both_between_two_runs_is_not_called_the_owners_deletion") else {
        return;
    };
    let c = six(&t);
    c.must("first", "run", 0, 6, 0, None);
    let before = ids(&c);
    owner(
        &c,
        &["SELECT \"rest\"", "STORE 1 +FLAGS (\\Deleted)", "EXPUNGE"],
    );
    let gone = format!("<{}@", before.difference(&ids(&c)).next().unwrap());
    c.fake.state.lock().unwrap().folders[0]
        .messages
        .retain(|m| !has(&m.raw, &gone));
    c.must("next run", "run", 0, 5, 0, None);
    let (code, said) = c.cmli("verify");
    assert_eq!(code, 3, "{said}");
    assert!(
        said.contains("1 messages brought earlier are no longer at the target"),
        "{said}"
    );
}

/// The job no longer names an account that was brought into: nothing can be looked up there, so nothing there
/// is called deleted, and nothing of it is brought again elsewhere.
#[test]
fn an_account_the_job_names_no_more_is_not_taken_for_deleted() {
    let Some(t) = given("an_account_the_job_names_no_more_is_not_taken_for_deleted") else {
        return;
    };
    let table = "version = 1\nunmatched = \"new+rest@example.test\"\n[[row]]\nname = \"shop\"\nto = \"shops+shop@example.test\"\nwhen = { from = \"*@shop.example.com\" }\n";
    let new =
        "[[sorting.account]]\naccount = \"new@example.test\"\naddresses = [\"new@example.test\"]\n";
    let shops = "[[sorting.account]]\naccount = \"shops@example.test\"\naddresses = [\"shops@example.test\"]\n";
    let c = Case::with(
        &t,
        state(vec![folder("INBOX", &[], some(6, "m"))]),
        "",
        table,
        &format!("{new}{shops}"),
    );
    c.must("two accounts", "run", 0, 6, 0, None);
    let job = std::fs::read_to_string(&c.job).unwrap();
    std::fs::write(&c.job, job.replace(shops, "")).unwrap();
    std::fs::write(
        c.dir.path().join("table.toml"),
        "version = 1\nunmatched = \"new+rest@example.test\"\n",
    )
    .unwrap();
    let (code, said) = c.cmli("run");
    assert_eq!(code, 0, "{said}");
    assert!(!said.contains("deleted at the target"), "{said}");
    assert_eq!(c.count(), (6, 0), "{said}");
    assert_eq!(c.rows(), ["done 6"]);
}

/// The target was asked to take a message and nobody saw it arrive as sent, and now the source does not have it
/// either. Nothing says that it is anywhere: it is not forgotten, and no receipt is given. A later try that the
/// target refuses settles nothing.
#[test]
fn an_arrival_never_proven_whose_source_is_gone_stops_the_receipt() {
    let Some(t) = given("an_arrival_never_proven_whose_source_is_gone_stops_the_receipt") else {
        return;
    };
    let lacking = [
        "never asked for, then refused",
        "never asked for, then not made",
    ];
    for what in ["never read back", "read back otherwise"]
        .into_iter()
        .chain(lacking)
    {
        let c = six(&t);
        let seen = Arc::new(AtomicBool::new(false));
        c.on(move |_, body| {
            if lacking.contains(&what) {
                if has(body, "\"Email/import\"") {
                    return Do::Reply(400, json!({}));
                }
            } else if what == "never read back" {
                if seen.load(Ordering::SeqCst) {
                    return Do::Reply(400, json!({}));
                }
                seen.fetch_or(has(body, "\"Email/import\""), Ordering::SeqCst);
            } else if has(body, "digest:sha-256") && !seen.swap(true, Ordering::SeqCst) {
                return Do::Edit(Box::new(|v| {
                    for e in v["methodResponses"][0][1]["list"].as_array_mut().unwrap() {
                        e["digest:sha-256"] = json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
                    }
                }));
            }
            Do::Pass
        });
        let (_, said) = c.cmli("run");
        c.off();
        let gone = if lacking.contains(&what) {
            c.on(move |head, body| {
                if what == lacking[0] && head.contains("/upload/") {
                    return Do::Reply(413, json!({"type": "about:blank", "status": 413}));
                }
                if what == lacking[1] && has(body, "\"Email/import\"") {
                    let mut q: Value = serde_json::from_slice(body).unwrap();
                    for (_, e) in q["methodCalls"][0][1]["emails"].as_object_mut().unwrap() {
                        e["mailboxIds"] = json!({"nowhere": true});
                    }
                    return Do::Send(q);
                }
                Do::Pass
            });
            c.cmli("run");
            c.off();
            "<m1@".to_owned()
        } else {
            // one of them goes at the target
            let before = ids(&c);
            owner(
                &c,
                &["SELECT \"rest\"", "STORE 1 +FLAGS (\\Deleted)", "EXPUNGE"],
            );
            format!("<{}@", before.difference(&ids(&c)).next().expect(&said))
        };
        // and at the source
        c.fake.state.lock().unwrap().folders[0]
            .messages
            .retain(|m| !has(&m.raw, &gone));
        for again in ["verify", "run, then verify"] {
            if again != "verify" {
                c.must(what, "run", 0, 5, 0, None);
            }
            let (code, said) = c.cmli("verify");
            assert_eq!(code, 3, "{what}, {again}: {said}");
            assert!(said.contains("never proven"), "{what}, {again}: {said}");
            assert_eq!(c.receipt(), None, "{what}, {again}");
        }
    }
}

/// A message that moved at the source before a later try took it is the same one: its open row goes with it, and
/// does not hold up the receipt once the message has arrived.
#[test]
fn an_unproven_arrival_goes_with_its_message_to_a_new_place() {
    let Some(t) = given("an_unproven_arrival_goes_with_its_message_to_a_new_place") else {
        return;
    };
    let c = six(&t);
    c.on(|_, body| {
        if has(body, "\"Email/import\"") {
            Do::Reply(400, json!({}))
        } else {
            Do::Pass
        }
    });
    c.cmli("run");
    c.off();
    c.fake.state.lock().unwrap().folders[0].messages[0].uid = 40;
    c.must("one moved at the source", "run", 0, 6, 0, None);
    c.must("one moved at the source", "verify", 0, 6, 0, Some(6));
}

/// The list of what is new can name another message of the same date and size and leave ours out. Whether the
/// one looked for was found is decided by its bytes, and before anything is imported again the whole account is
/// looked at. Nor is another message taken for ours with rewritten line ends before then.
#[test]
fn a_lost_answer_is_not_settled_by_the_number_of_candidates() {
    let Some(t) = given("a_lost_answer_is_not_settled_by_the_number_of_candidates") else {
        return;
    };
    let as_long = |raw: &[u8]| {
        let mut other = raw.to_vec();
        let at = other.windows(2).position(|w| w == b"m1").unwrap();
        other[at] = b'z';
        other
    };
    let mut cases = vec![("another of the same size", some(1, "m"))];
    // a server that rewrites line ends holds no message with bare ones as it was sent
    if !t.rewrites_line_ends() {
        let bare = msg(1, &["\\Seen"], plain("m1", "a@example.org", "one\ntwo"));
        cases.push(("the same with other line ends", vec![bare]));
    }
    for (what, source) in cases {
        let raw = source[0].raw.clone();
        let other = if what == "another of the same size" {
            as_long(&raw)
        } else {
            let text = String::from_utf8(raw).unwrap();
            text.replace("one\ntwo", "one\r\ntwo").into_bytes()
        };
        let c = Case::new(&t, state(vec![folder("INBOX", &[], source)]), "");
        let lost = Arc::new(AtomicBool::new(false));
        c.on(move |_, body| {
            if lost.load(Ordering::SeqCst) {
                return Do::Reply(400, json!({}));
            }
            if has(body, "\"Email/import\"") {
                lost.store(true, Ordering::SeqCst);
                return Do::Lose;
            }
            Do::Pass
        });
        c.must(what, "run", 1, 1, 0, None);
        c.server.append(
            &c.server.new_account(),
            "INBOX",
            "",
            "18-Mar-2024 12:00:00 +0000",
            &other,
        );
        // the list of what is new names the other one and not ours, which was made before it
        c.on(|_, body| {
            if !has(body, "Email/changes") {
                return Do::Pass;
            }
            Do::Edit(Box::new(|v| {
                let made = v["methodResponses"][0][1]["created"]
                    .as_array_mut()
                    .unwrap();
                made.drain(..made.len().saturating_sub(1));
            }))
        });
        // the two with other line ends share their Message-ID, by which the count goes
        let twice = usize::from(what != "another of the same size");
        c.must(what, "run", 0, 2, twice, None);
    }
}
