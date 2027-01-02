// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! The emptying command, against the fake IMAP source only: it never runs against anything real in a test.

use crate::fake_imap::{Fake, Odd, State, folder, msg};
use crate::held::Held;
use crate::support::{TempDir, message};
use cmli::empty::{self, Mode};
use cmli::error::Error;
use cmli::imap::Options;
use cmli::imap::client::Connection;
use cmli::job::Job;
use cmli::receipt::{self, Receipt};
use std::io::{BufRead as _, Write as _};
use std::time::Duration;

fn quick() -> Options {
    Options {
        allow_cleartext: true,
        retry_base: Duration::from_millis(1),
        ..Options::default()
    }
}

/// A source with INBOX (uids 1 to 4, one of them not in the receipt) and a Trash folder.
fn source() -> State {
    let m = |id: &str| message(id, id, "body");
    State {
        user: "user".into(),
        password: "pw".into(),
        folders: vec![
            folder(
                "INBOX",
                &[],
                vec![
                    msg(1, &["\\Seen"], m("a@x")),
                    msg(2, &[], m("b@x")),
                    msg(3, &[], m("c@x")),
                    msg(4, &["\\Seen"], m("d@x")),
                ],
            ),
            folder("Receipts", &[], vec![msg(1, &[], m("e@x"))]),
            folder("Trash", &["\\Trash"], vec![]),
        ],
        ..State::default()
    }
}

fn size(state: &State, folder: &str, uid: u64) -> u64 {
    state
        .folders
        .iter()
        .find(|f| f.name == folder)
        .unwrap()
        .messages
        .iter()
        .find(|m| m.uid == uid)
        .unwrap()
        .raw
        .len() as u64
}

struct Case {
    dir: TempDir,
    fake: Fake,
    job: Job,
    held: Held,
}

/// A job, a receipt that proves INBOX 1-3 and Receipts 1 (INBOX 4 arrived after verification), a running fake.
fn case(mutate_state: impl FnOnce(&mut State), mutate_receipt: impl FnOnce(&mut Receipt)) -> Case {
    let dir = TempDir::new("empty");
    let mut state = source();
    let sizes = (
        size(&state, "INBOX", 1),
        size(&state, "INBOX", 2),
        size(&state, "INBOX", 3),
        size(&state, "Receipts", 1),
    );
    mutate_state(&mut state);
    let fake = Fake::start(state);
    let secret = dir.write("source.pw", "pw");
    let target = dir.write("target.pw", "tp");
    let held = Held::start();
    let text = format!(
        "[source]\nkind = \"imap\"\nurl = \"{}\"\nuser = \"user\"\npassword = \"file:{}\"\nallow_cleartext = true\nskip_roles = [\"trash\"]\n\n[target]\nurl = \"{}\"\nuser = \"admin\"\npassword = \"file:{}\"\naccount = \"person\"\n\n[archive]\npath = \"{}\"\n",
        fake.url(),
        secret.display(),
        held.url,
        target.display(),
        dir.path().join("archive.sqlite").display()
    );
    let job = Job::parse(&text, "test").unwrap();
    let mut r = Receipt {
        version: receipt::VERSION,
        created: receipt::now(),
        source: receipt::Place {
            url: fake.url(),
            who: "user".into(),
            act_as: None,
        },
        target: receipt::Place {
            url: held.url.clone(),
            who: "person".into(),
            act_as: None,
        },
        folders: vec![
            receipt::Folder {
                name: "INBOX".into(),
                uidvalidity: 1000,
                messages: vec![(1, sizes.0), (2, sizes.1), (3, sizes.2)],
                gm_msgids: Default::default(),
                arrived: Default::default(),
            },
            receipt::Folder {
                name: "Receipts".into(),
                uidvalidity: 1000,
                messages: vec![(1, sizes.3)],
                gm_msgids: Default::default(),
                arrived: Default::default(),
            },
        ],
        target_limit: None,
        too_large: 0,
        listed: 0,
        stays: Default::default(),
        fingerprint: Some(job.fingerprint().unwrap()),
    };
    let originals = source();
    for f in &mut r.folders {
        let there = originals.folders.iter().find(|o| o.name == f.name).unwrap();
        held.prove(f, &there.messages);
    }
    mutate_receipt(&mut r);
    r.write(&job.receipt_path().unwrap()).unwrap();
    Case {
        dir,
        fake,
        job,
        held,
    }
}

fn plan_phrase(c: &Case, mode: Mode) -> String {
    empty::plan(&c.job, mode, None, quick(), receipt::now())
        .unwrap()
        .phrase
}

fn write_verbs(c: &Case) -> Vec<String> {
    c.fake
        .verbs()
        .into_iter()
        .filter(|v| {
            [
                "UID STORE",
                "UID EXPUNGE",
                "UID COPY",
                "EXPUNGE",
                "STORE",
                "COPY",
                "APPEND",
                "SELECT",
            ]
            .contains(&v.as_str())
        })
        .collect()
}

fn uids(c: &Case, folder: &str) -> Vec<u64> {
    c.fake
        .folder(folder)
        .messages
        .iter()
        .map(|m| m.uid)
        .collect()
}

/// The receipt as `verify` would have written it for the job as the test changed it.
fn resign(c: &Case) {
    let path = c.job.receipt_path().unwrap();
    let mut r = Receipt::read(&path).unwrap();
    r.fingerprint = Some(c.job.fingerprint().unwrap());
    r.write(&path).unwrap();
}

#[test]
fn without_the_phrase_the_plan_is_shown_and_nothing_changes() {
    let c = case(|_| {}, |_| {});
    let mut out = Vec::new();
    let done = empty::run(&c.job, Mode::Delete, None, None, quick(), &mut out).unwrap();
    assert!(done.is_none());
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("total to remove: 4") && text.contains("--confirm"),
        "{text}"
    );
    assert!(
        text.contains("delete at once 4 messages from user"),
        "{text}"
    );
    assert_eq!(
        write_verbs(&c),
        Vec::<String>::new(),
        "a plan must send no command that changes or selects for writing"
    );
    assert_eq!(uids(&c, "INBOX"), [1, 2, 3, 4]);
}

#[test]
fn a_wrong_phrase_is_refused_and_changes_nothing() {
    let c = case(|_| {}, |_| {});
    let err = empty::run(
        &c.job,
        Mode::Delete,
        None,
        Some("yes"),
        quick(),
        &mut Vec::new(),
    )
    .unwrap_err();
    assert!(matches!(err, Error::Refused(_)), "{err}");
    assert_eq!(write_verbs(&c), Vec::<String>::new());
    // The phrase of the other way does not carry this one out.
    let other = plan_phrase(&c, Mode::Trash);
    assert!(
        empty::run(
            &c.job,
            Mode::Delete,
            None,
            Some(&other),
            quick(),
            &mut Vec::new()
        )
        .is_err()
    );
    assert_eq!(uids(&c, "INBOX"), [1, 2, 3, 4]);
}

#[test]
fn deleting_removes_exactly_the_proven_uids_and_never_sends_a_plain_expunge() {
    let c = case(|_| {}, |_| {});
    let phrase = plan_phrase(&c, Mode::Delete);
    let done = empty::run(
        &c.job,
        Mode::Delete,
        None,
        Some(&phrase),
        quick(),
        &mut Vec::new(),
    )
    .unwrap();
    assert_eq!(done.unwrap().removed, 4);
    assert_eq!(
        uids(&c, "INBOX"),
        [4],
        "the message that arrived after verification stays"
    );
    assert_eq!(uids(&c, "Receipts"), Vec::<u64>::new());
    assert_eq!(
        c.fake.folder("Trash").messages.len(),
        1,
        "the first message goes there and stays, all others go for good"
    );
    let verbs = c.fake.verbs();
    assert!(
        !verbs
            .iter()
            .any(|v| v == "EXPUNGE" || v == "STORE" || v == "COPY"),
        "only UID forms are used: {verbs:?}"
    );
    assert!(verbs.iter().any(|v| v == "UID EXPUNGE") && verbs.iter().any(|v| v == "UID STORE"));

    // A second call finds nothing left to do.
    let mut out = Vec::new();
    let again = empty::run(&c.job, Mode::Delete, None, None, quick(), &mut out).unwrap();
    assert_eq!(again.unwrap().removed, 0);
    assert!(
        String::from_utf8(out)
            .unwrap()
            .contains("nothing to remove")
    );
}

#[test]
fn moving_to_trash_copies_first_and_then_removes() {
    let c = case(|_| {}, |_| {});
    let phrase = plan_phrase(&c, Mode::Trash);
    assert!(
        phrase.starts_with("move to the Trash folder 4 messages"),
        "{phrase}"
    );
    let done = empty::run(
        &c.job,
        Mode::Trash,
        None,
        Some(&phrase),
        quick(),
        &mut Vec::new(),
    )
    .unwrap();
    assert_eq!(done.unwrap().removed, 4);
    assert_eq!(uids(&c, "INBOX"), [4]);
    assert_eq!(
        c.fake.folder("Trash").messages.len(),
        4,
        "every removed message is in the Trash folder"
    );
    let verbs = c.fake.verbs();
    let first_copy = verbs.iter().position(|v| v == "UID COPY").unwrap();
    let first_store = verbs.iter().position(|v| v == "UID STORE").unwrap();
    assert!(
        first_copy < first_store,
        "the copy comes before anything is flagged: {verbs:?}"
    );
}

#[test]
fn moving_to_trash_needs_a_job_that_skips_the_trash_role() {
    let mut c = case(|_| {}, |_| {});
    c.job.source.skip_roles.clear();
    resign(&c);
    let err = empty::plan(&c.job, Mode::Trash, None, quick(), receipt::now()).unwrap_err();
    assert!(
        matches!(err, Error::Refused(_)) && err.to_string().contains("skips the trash role"),
        "{err}"
    );
    assert!(empty::plan(&c.job, Mode::Delete, None, quick(), receipt::now()).is_ok());
}

#[test]
fn a_refused_copy_leaves_the_source_whole() {
    let c = case(|s| s.refuse_copy = true, |_| {});
    let phrase = plan_phrase(&c, Mode::Trash);
    let err = empty::run(
        &c.job,
        Mode::Trash,
        None,
        Some(&phrase),
        quick(),
        &mut Vec::new(),
    )
    .unwrap_err();
    assert!(matches!(err, Error::Source(_)), "{err}");
    assert_eq!(uids(&c, "INBOX"), [1, 2, 3, 4]);
    assert!(
        !c.fake
            .verbs()
            .iter()
            .any(|v| v == "UID STORE" || v == "UID EXPUNGE")
    );
}

#[test]
fn a_message_that_changed_or_is_gone_is_left_alone_or_skipped() {
    let c = case(
        |s| {
            // UID 2 was replaced by a message of another size; UID 3 is gone.
            let inbox = s.folders.iter_mut().find(|f| f.name == "INBOX").unwrap();
            inbox
                .messages
                .iter_mut()
                .find(|m| m.uid == 2)
                .unwrap()
                .raw
                .extend_from_slice(b"more");
            inbox.messages.retain(|m| m.uid != 3);
        },
        |_| {},
    );
    let mut out = Vec::new();
    let phrase = plan_phrase(&c, Mode::Delete);
    empty::run(&c.job, Mode::Delete, None, Some(&phrase), quick(), &mut out).unwrap();
    assert_eq!(uids(&c, "INBOX"), [2, 4], "the changed message stays");
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("1 already gone") && text.contains("1 changed since verification"),
        "{text}"
    );
}

#[test]
fn a_renumbered_folder_stops_everything_before_any_change() {
    let c = case(
        |s| {
            s.folders
                .iter_mut()
                .find(|f| f.name == "Receipts")
                .unwrap()
                .uidvalidity = 2000
        },
        |_| {},
    );
    let err = empty::plan(&c.job, Mode::Delete, None, quick(), receipt::now()).unwrap_err();
    assert!(
        matches!(err, Error::Refused(_)) && err.to_string().contains("renumbered"),
        "{err}"
    );
    assert_eq!(write_verbs(&c), Vec::<String>::new());
}

#[test]
fn a_stale_foreign_or_missing_receipt_is_refused() {
    let stale = case(|_| {}, |r| r.created = receipt::now() - 48 * 3600);
    let err = empty::plan(&stale.job, Mode::Delete, None, quick(), receipt::now()).unwrap_err();
    assert!(
        matches!(err, Error::Refused(_)) && err.to_string().contains("hours old"),
        "{err}"
    );

    let foreign = case(|_| {}, |r| r.target.who = "somebody else".into());
    let err = empty::plan(&foreign.job, Mode::Delete, None, quick(), receipt::now()).unwrap_err();
    assert!(err.to_string().contains("another job"), "{err}");

    // Each of the four names alone ties the receipt to its job.
    let others: [fn(&mut Receipt); 3] = [
        |r| r.source.url = "imap://elsewhere.example.org".into(),
        |r| r.source.who = "somebody else".into(),
        |r| r.target.url = "https://elsewhere.example.org".into(),
    ];
    for other in others {
        let c = case(|_| {}, other);
        let err = empty::plan(&c.job, Mode::Delete, None, quick(), receipt::now()).unwrap_err();
        assert!(err.to_string().contains("another job"), "{err}");
    }

    let none = case(|_| {}, |_| {});
    std::fs::remove_file(none.job.receipt_path().unwrap()).unwrap();
    let err = empty::plan(&none.job, Mode::Delete, None, quick(), receipt::now()).unwrap_err();
    assert!(err.to_string().contains("verify"), "{err}");
}

#[test]
fn a_server_that_cannot_remove_exact_uids_is_refused() {
    let plain = case(|s| s.no_uidplus = true, |_| {});
    let err = empty::plan(&plain.job, Mode::Delete, None, quick(), receipt::now()).unwrap_err();
    assert!(err.to_string().contains("UIDPLUS"), "{err}");
}

#[test]
fn a_limit_takes_only_the_first_proven_messages_and_the_phrase_names_it() {
    let c = case(|_| {}, |_| {});
    let p = empty::plan(&c.job, Mode::Delete, Some(2), quick(), receipt::now()).unwrap();
    assert_eq!(p.total, 2);
    assert!(p.phrase.contains("only the next 2"), "{}", p.phrase);
    // The phrase of the unlimited plan does not carry out the limited one, nor the other way round.
    let whole = plan_phrase(&c, Mode::Delete);
    let refused = empty::run(
        &c.job,
        Mode::Delete,
        Some(2),
        Some(&whole),
        quick(),
        &mut Vec::new(),
    );
    assert!(refused.is_err());
    for expected in [2, 2, 0] {
        let mut out = Vec::new();
        let p = empty::plan(&c.job, Mode::Delete, Some(2), quick(), receipt::now()).unwrap();
        let done = empty::run(
            &c.job,
            Mode::Delete,
            Some(2),
            Some(&p.phrase),
            quick(),
            &mut out,
        )
        .unwrap();
        assert_eq!(done.unwrap().removed, expected, "equal portions go on");
    }
    assert_eq!(uids(&c, "INBOX"), [4]);
    assert_eq!(uids(&c, "Receipts"), Vec::<u64>::new());
}

#[test]
fn a_message_above_the_declared_limit_is_left_at_the_source() {
    let mut c = case(|_| {}, |r| r.too_large = 3);
    let max = c.fake.folder("INBOX").messages[0].raw.len() as u64 - 1;
    c.job.limits.max_message_size = Some(max);
    resign(&c);
    let mut out = Vec::new();
    empty::run(&c.job, Mode::Delete, None, None, quick(), &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("too large for the job or the target (left alone)")
            && text.contains("never touched: 3")
            && text.contains("total to remove: 0"),
        "{text}"
    );
    assert_eq!(write_verbs(&c), Vec::<String>::new());
}

#[test]
fn a_server_with_move_needs_no_copy_to_reach_the_trash() {
    let c = case(|s| s.offer_move = true, |_| {});
    let phrase = plan_phrase(&c, Mode::Trash);
    empty::run(
        &c.job,
        Mode::Trash,
        None,
        Some(&phrase),
        quick(),
        &mut Vec::new(),
    )
    .unwrap();
    assert_eq!(uids(&c, "INBOX"), [4]);
    assert_eq!(c.fake.folder("Trash").messages.len(), 4);
    assert_eq!(
        write_verbs(&c).iter().filter(|v| *v == "UID COPY").count(),
        0
    );
}

#[test]
fn the_command_needs_an_explicit_way_and_only_shows_the_plan_without_the_phrase() {
    let c = case(|_| {}, |_| {});
    let job_file = c.dir.write(
        "job.toml",
        format!(
            "[source]\nkind = \"imap\"\nurl = \"{}\"\nuser = \"user\"\npassword = \"file:{}\"\nallow_cleartext = true\nskip_roles = [\"trash\"]\n\n[target]\nurl = \"{}\"\nuser = \"admin\"\npassword = \"file:{}\"\naccount = \"person\"\n\n[archive]\npath = \"{}\"\n",
            c.fake.url(),
            c.dir.path().join("source.pw").display(),
            c.held.url,
            c.dir.path().join("target.pw").display(),
            c.dir.path().join("archive.sqlite").display()
        ),
    );
    let run = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_cmli"))
            .arg("empty")
            .arg("--job")
            .arg(&job_file)
            .args(args)
            .output()
            .unwrap()
    };
    let without_mode = run(&[]);
    assert_eq!(
        without_mode.status.code(),
        Some(2),
        "a missing way is a usage error"
    );
    assert!(
        c.fake.verbs().is_empty(),
        "nothing may happen without a way"
    );

    let shown = run(&["--mode", "delete"]);
    assert!(
        shown.status.success(),
        "{}",
        String::from_utf8_lossy(&shown.stderr)
    );
    assert!(String::from_utf8_lossy(&shown.stdout).contains("--confirm"));
    assert_eq!(uids(&c, "INBOX"), [1, 2, 3, 4]);

    let phrase = plan_phrase(&c, Mode::Delete);
    let carried = run(&["--mode", "delete", "--confirm", &phrase]);
    assert!(
        carried.status.success(),
        "{}",
        String::from_utf8_lossy(&carried.stderr)
    );
    assert!(String::from_utf8_lossy(&carried.stdout).contains("removed 4 messages"));
    assert_eq!(uids(&c, "INBOX"), [4]);
}

#[test]
fn without_labels_too_the_copy_is_asked_for_and_what_left_is_on_record() {
    for offer_move in [true, false] {
        let c = case(|s| s.offer_move = offer_move, |_| {});
        let id = c.held.state().emails[0].0.clone();
        c.held.state().destroy(&id);
        let mode = Mode::Trash;
        let p = empty::plan(&c.job, mode, None, quick(), receipt::now()).unwrap();
        let carry = |c: &Case| {
            empty::run(
                &c.job,
                mode,
                None,
                Some(&p.phrase),
                quick(),
                &mut Vec::new(),
            )
        };
        assert!(matches!(carry(&c).unwrap_err(), Error::Mismatch(_)));
        // the folder was opened, and nothing was done in it
        assert_eq!(write_verbs(&c), ["SELECT"]);
        assert_eq!(uids(&c, "INBOX"), [1, 2, 3, 4]);
        assert!(cmli::journal::records(&c.job).unwrap().is_empty());
    }
    let c = case(|_| {}, |_| {});
    let p = empty::plan(&c.job, Mode::Delete, None, quick(), receipt::now()).unwrap();
    empty::run(
        &c.job,
        Mode::Delete,
        None,
        Some(&p.phrase),
        quick(),
        &mut Vec::new(),
    )
    .unwrap();
    let records = cmli::journal::records(&c.job).unwrap();
    let mut places: Vec<(&str, u64)> = records.iter().map(|r| (r.folder.as_str(), r.uid)).collect();
    places.sort_unstable();
    assert_eq!(
        places,
        [("INBOX", 1), ("INBOX", 2), ("INBOX", 3), ("Receipts", 1)]
    );
    assert!(
        records
            .iter()
            .all(|r| r.gm.is_none() && r.sha256.len() == 64)
    );
}

#[test]
fn without_labels_the_move_is_announced_first_and_a_damaged_journal_stops_the_plan() {
    let c = case(|s| s.refuse_copy = true, |_| {});
    let p = empty::plan(&c.job, Mode::Trash, None, quick(), receipt::now()).unwrap();
    let carried = empty::run(
        &c.job,
        Mode::Trash,
        None,
        Some(&p.phrase),
        quick(),
        &mut Vec::new(),
    );
    assert!(carried.is_err());
    // on record although the server then refused: what was about to be done
    assert_eq!(cmli::journal::records(&c.job).unwrap().len(), 1);

    let mut path = c.job.receipt_path().unwrap().into_os_string();
    path.push(".journal");
    std::fs::write(path, "nonsense\n").unwrap();
    let err = empty::plan(&c.job, Mode::Delete, None, quick(), receipt::now()).unwrap_err();
    assert!(err.to_string().contains("damaged"), "{err}");
}

#[test]
fn a_copy_in_the_trash_or_spam_folder_or_below_keeps_the_message_at_the_source() {
    for mailbox in ["trash", "junk", "below"] {
        let c = case(|s| s.offer_move = true, |_| {});
        // moved after the receipt was written: only the question right before the move can see it
        let id = c.held.state().emails[0].0.clone();
        c.held.state().move_to(&id, mailbox);
        let phrase = plan_phrase(&c, Mode::Trash);
        let err = empty::run(
            &c.job,
            Mode::Trash,
            None,
            Some(&phrase),
            quick(),
            &mut Vec::new(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("only in the trash or spam folder"), "{err}");
        assert_eq!(uids(&c, "INBOX"), [1, 2, 3, 4], "{mailbox}");
    }
}

#[test]
fn the_first_portion_is_one_mail_whose_copy_is_asked_for_again_after_it_left() {
    // one mailbox under two names: the copy goes when the source message goes
    let c = case(|s| s.offer_move = true, |_| {});
    c.held.state().destroy_on_ask = Some((2, "INBOX-1".into()));
    let phrase = plan_phrase(&c, Mode::Delete);
    let err = empty::run(
        &c.job,
        Mode::Delete,
        None,
        Some(&phrase),
        quick(),
        &mut Vec::new(),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("one mailbox"), "{err}");
    assert_eq!(uids(&c, "INBOX"), [2, 3, 4]);
    assert_eq!(uids(&c, "Receipts"), [1]);
    assert_eq!(
        c.fake.folder("Trash").messages.len(),
        1,
        "it can be had back"
    );
}

/// The target makes an empty folder and the source shows it: nothing has moved yet when that is noticed.
#[test]
fn one_mailbox_under_two_names_is_asked_for_before_anything_leaves() {
    for mode in [Mode::Trash, Mode::Delete] {
        let c = case(|s| s.offer_move = true, |_| {});
        let source = c.fake.state.clone();
        c.held.state().on_make = Some(Box::new(move |name| {
            let shown = folder(&format!("Shared/person/{name}"), &[], vec![]);
            source.lock().unwrap().folders.push(shown);
        }));
        let phrase = plan_phrase(&c, mode);
        let carry = || {
            empty::run(&c.job, mode, None, Some(&phrase), quick(), &mut Vec::new())
                .unwrap_err()
                .to_string()
        };
        assert!(carry().contains("one mailbox under two names"));
        assert_eq!(write_verbs(&c), Vec::<String>::new());
        assert_eq!(c.held.state().made, Vec::<String>::new(), "it goes again");
        assert!(cmli::journal::records(&c.job).unwrap().is_empty());

        // and a target that cannot be asked is no yes
        c.held.state().no_new_folder = true;
        assert!(carry().contains("cannot be asked"));
        assert_eq!(uids(&c, "INBOX"), [1, 2, 3, 4]);
    }
}

/// The session that removes may reach another mailbox than the one that made the plan (a provider that moves its
/// customers): the same uids then name other messages.
#[test]
fn other_messages_under_the_same_uids_are_not_removed() {
    for mode in [Mode::Trash, Mode::Delete] {
        let c = case(|s| s.offer_move = true, |_| {});
        let source = c.fake.state.clone();
        c.held.state().on_make = Some(Box::new(move |_| {
            for m in &mut source.lock().unwrap().folders[0].messages {
                m.raw.extend_from_slice(b"another one\r\n");
            }
        }));
        let phrase = plan_phrase(&c, mode);
        let mut out = Vec::new();
        let err = empty::run(&c.job, mode, None, Some(&phrase), quick(), &mut out)
            .unwrap_err()
            .to_string();
        assert!(err.contains("not the messages"), "{err}");
        assert_eq!(write_verbs(&c), ["SELECT"], "opened, nothing else");
        assert!(cmli::journal::records(&c.job).unwrap().is_empty());
    }
}

/// Two messages on one copy: removing both would leave one copy for the two.
#[test]
fn a_receipt_that_names_one_copy_twice_is_refused_when_it_is_read() {
    let c = case(
        |_| {},
        |r| {
            let first = r.folders[0].arrived[&1].clone();
            r.folders[0].arrived.insert(2, first);
        },
    );
    let err = empty::plan(&c.job, Mode::Trash, None, quick(), receipt::now())
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("one copy at the target for two messages"),
        "{err}"
    );
}

/// Another mailbox, or a server that changed, can hold other mail of the same size under the same folder and uid.
/// Only the bytes, asked for right before they would leave, show it.
#[test]
fn a_message_leaves_only_when_the_source_still_gives_the_proven_bytes() {
    type Spoil = fn(&mut State);
    let spoils: [(&str, Spoil); 4] = [
        ("other bytes", |s| {
            let raw = &mut s.folders[0].messages[1].raw;
            let at = raw.len() - 3;
            raw[at] ^= 1;
        }),
        ("cut", |s| {
            let m = &mut s.folders[0].messages[1];
            m.size_listed = Some(m.raw.len() as u64);
            m.raw.truncate(m.raw.len() - 3);
        }),
        ("no body", |s| {
            s.odd.insert(2, Odd::Nil);
        }),
        ("not answered", |s| {
            s.odd.insert(2, Odd::Omit);
        }),
    ];
    for (what, spoil) in spoils {
        for mode in [Mode::Trash, Mode::Delete] {
            let c = case(|s| s.offer_move = true, |_| {});
            let phrase = plan_phrase(&c, mode);
            spoil(&mut c.fake.state.lock().unwrap());
            let err = empty::run(&c.job, mode, None, Some(&phrase), quick(), &mut Vec::new())
                .unwrap_err();
            assert!(matches!(err, Error::Mismatch(_)), "{what}: {err}");
            assert!(err.to_string().contains("INBOX uid 2."), "{what}: {err}");
            assert_eq!(uids(&c, "INBOX"), [2, 4], "{what}");
            assert_eq!(uids(&c, "Receipts"), Vec::<u64>::new(), "{what}");
            let taken = cmli::journal::records(&c.job).unwrap();
            assert!(
                !taken.iter().any(|r| r.folder == "INBOX" && r.uid == 2),
                "{what}"
            );
        }
    }
}

/// The one message that leaves first, and is looked for afterwards, is the first that does leave.
#[test]
fn a_first_message_that_stays_does_not_let_the_rest_leave_at_once() {
    let c = case(|s| s.offer_move = true, |_| {});
    let phrase = plan_phrase(&c, Mode::Trash);
    c.fake.state.lock().unwrap().odd.insert(1, Odd::Nil);
    // Receipts holds a uid 1 too; it stays with it
    let err = empty::run(
        &c.job,
        Mode::Trash,
        None,
        Some(&phrase),
        quick(),
        &mut Vec::new(),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("INBOX uid 1; Receipts uid 1."), "{err}");
    assert_eq!(
        c.fake.state.lock().unwrap().changes,
        ["MOVE INBOX 2", "MOVE INBOX 3"]
    );
}

/// A phrase stands for the very messages the plan showed, not for a number of them.
#[test]
fn the_phrase_of_one_portion_does_not_confirm_another_of_the_same_size() {
    let c = case(|s| s.offer_move = true, |_| {});
    let shown = empty::plan(&c.job, Mode::Trash, Some(1), quick(), receipt::now())
        .unwrap()
        .phrase;
    // the owner removes the one that was shown: the next takes its place, as many as before
    c.fake.state.lock().unwrap().folders[0].messages.remove(0);
    let err = empty::run(
        &c.job,
        Mode::Trash,
        Some(1),
        Some(&shown),
        quick(),
        &mut Vec::new(),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("does not match"), "{err}");
    assert_eq!(uids(&c, "INBOX"), [2, 3, 4]);
}

/// Whatever the answer was, the folder that is left is named; a pause the target asks for stays a pause.
#[test]
fn a_folder_that_cannot_be_removed_again_is_named_and_nothing_leaves() {
    for (keeps, shown, says, status) in [
        (200, false, "not removed for this login", 1),
        (503, false, "asked for a pause", 75),
        (200, true, "one mailbox under two names", 1),
    ] {
        let c = case(|_| {}, |_| {});
        let phrase = plan_phrase(&c, Mode::Trash);
        c.held.state().keeps_folder = Some(keeps);
        if shown {
            let source = c.fake.state.clone();
            c.held.state().on_make = Some(Box::new(move |name| {
                let folder = folder(name, &[], vec![]);
                source.lock().unwrap().folders.push(folder);
            }));
        }
        let mut out = Vec::new();
        let err =
            empty::run(&c.job, Mode::Trash, None, Some(&phrase), quick(), &mut out).unwrap_err();
        let text = err.to_string();
        assert_eq!(err.status(), status, "{text}");
        assert!(text.contains(says), "{text}");
        assert!(text.contains(&c.held.state().made[0]), "{text}");
        assert_eq!(write_verbs(&c), Vec::<String>::new());
    }
}

/// A pause is what a rerun cures: exit status 75 must not be lost behind another failure to remove the folder.
#[test]
fn a_pause_is_kept_when_something_else_failed_first() {
    // the first account refuses the removal, the second asks for a pause
    let c = case(
        |_| {},
        |r| r.folders[1].arrived.get_mut(&1).unwrap().account = "team".into(),
    );
    let phrase = plan_phrase(&c, Mode::Trash);
    c.held.state().keeps_folder = Some(200);
    c.held.state().pauses_removal_in = Some("id-team".into());
    let err = empty::run(
        &c.job,
        Mode::Trash,
        None,
        Some(&phrase),
        quick(),
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(err.status(), 75, "{err}");
    assert!(err.to_string().contains("still at the target"), "{err}");
    assert_eq!(write_verbs(&c), Vec::<String>::new());
}

/// The source cannot be listed, and then the removal of the folder is answered by a pause.
#[test]
fn a_pause_is_kept_when_the_source_failed_first() {
    let c = case(|_| {}, |_| {});
    let phrase = plan_phrase(&c, Mode::Trash);
    c.held.state().keeps_folder = Some(429);
    let source = c.fake.state.clone();
    c.held.state().on_make = Some(Box::new(move |_| {
        source.lock().unwrap().bye_at = Some("LIST".into());
    }));
    let err = empty::run(
        &c.job,
        Mode::Trash,
        None,
        Some(&phrase),
        quick(),
        &mut Vec::new(),
    )
    .unwrap_err();
    let text = err.to_string();
    assert_eq!(err.status(), 75, "{text}");
    assert!(
        text.contains("not welcome"),
        "the first failure too: {text}"
    );
    assert!(text.contains(&c.held.state().made[0]), "{text}");
    assert_eq!(write_verbs(&c), Vec::<String>::new());
}

/// A message of no bytes is told by its size, which is 0: it is the message of the plan all the same.
#[test]
fn a_message_of_no_bytes_is_the_one_of_the_plan() {
    let c = case(
        |s| s.folders[0].messages[1].raw.clear(),
        |r| {
            r.folders[0].messages[1].1 = 0;
            r.folders[0].arrived.get_mut(&2).unwrap().sha256 =
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into();
        },
    );
    for (id, raw) in &mut c.held.state().emails {
        if id == "INBOX-2" {
            raw.clear();
        }
    }
    let phrase = plan_phrase(&c, Mode::Delete);
    let done = empty::run(
        &c.job,
        Mode::Delete,
        None,
        Some(&phrase),
        quick(),
        &mut Vec::new(),
    )
    .unwrap();
    assert_eq!(done.unwrap().removed, 4);
    assert_eq!(uids(&c, "INBOX"), [4]);
}

/// A size that is no number, or that is not there at all, describes no message: taken for 0 it would match one
/// of no bytes.
#[test]
fn a_size_that_is_no_number_describes_no_message() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("imap://127.0.0.1:{}", listener.local_addr().unwrap().port());
    std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut out = stream.try_clone().unwrap();
        write!(out, "* OK ready\r\n").unwrap();
        for line in std::io::BufReader::new(stream)
            .lines()
            .map_while(Result::ok)
        {
            let (tag, rest) = line.split_once(' ').unwrap();
            let data = if rest.starts_with("UID FETCH") {
                "* 1 FETCH (UID 1 RFC822.SIZE NIL)\r\n\
                 * 2 FETCH (UID 2 RFC822.SIZE many)\r\n\
                 * 3 FETCH (UID 3 RFC822.SIZE)\r\n\
                 * 4 FETCH (UID 4 RFC822.SIZE 0)\r\n\
                 * 5 FETCH (UID 5 RFC822.SIZE 123 RFC822.SIZE NIL)\r\n"
            } else {
                ""
            };
            if write!(out, "{data}{tag} OK done\r\n").is_err() {
                return;
            }
        }
    });
    let mut conn = Connection::connect(&url, quick()).unwrap();
    let told: Vec<u64> = conn
        .uid_identities("1:5")
        .unwrap()
        .iter()
        .map(|m| m.uid)
        .collect();
    assert_eq!(told, [4]);
}

/// A server may end the session with the words of the sign-in, at once or a moment later.
#[test]
fn a_session_the_server_ends_shows_no_password() {
    for verb in ["AUTHENTICATE", "CAPABILITY"] {
        let c = case(|s| s.bye_at = Some(verb.into()), |_| {});
        let err = empty::plan(&c.job, Mode::Trash, None, quick(), receipt::now())
            .unwrap_err()
            .to_string();
        assert!(err.contains("not welcome"), "{verb}: {err}");
        assert!(err.contains("<redacted>"), "{verb}: {err}");
    }
}

#[test]
fn deleting_works_without_a_trash_folder() {
    let c = case(|s| s.folders.retain(|f| f.name != "Trash"), |_| {});
    let phrase = plan_phrase(&c, Mode::Delete);
    let done = empty::run(
        &c.job,
        Mode::Delete,
        None,
        Some(&phrase),
        quick(),
        &mut Vec::new(),
    )
    .unwrap();
    assert_eq!(done.unwrap().removed, 4);
    assert_eq!(uids(&c, "INBOX"), [4]);
    assert_eq!(c.held.state().made, Vec::<String>::new());
}

#[test]
fn other_filters_a_receipt_from_the_future_or_an_older_one_are_refused() {
    let mut c = case(|_| {}, |_| {});
    c.job.source.exclude.push("Receipts".into());
    let err = empty::plan(&c.job, Mode::Delete, None, quick(), receipt::now()).unwrap_err();
    assert!(err.to_string().contains("changed since verify"), "{err}");

    let c = case(|_| {}, |r| r.created = receipt::now() + 3600);
    let err = empty::plan(&c.job, Mode::Delete, None, quick(), receipt::now()).unwrap_err();
    assert!(err.to_string().contains("future"), "{err}");

    let c = case(|_| {}, |r| r.fingerprint = None);
    let err = empty::plan(&c.job, Mode::Delete, None, quick(), receipt::now()).unwrap_err();
    assert!(err.to_string().contains("older version"), "{err}");
}

#[test]
fn a_folder_without_uidvalidity_is_refused() {
    let c = case(
        |s| s.folders.iter_mut().for_each(|f| f.uidvalidity = 0),
        |r| r.folders.iter_mut().for_each(|f| f.uidvalidity = 0),
    );
    let err = empty::plan(&c.job, Mode::Delete, None, quick(), receipt::now()).unwrap_err();
    assert!(err.to_string().contains("UIDVALIDITY"), "{err}");
}
