// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! Emptying a Gmail-flavoured fake source: labels, All Mail, Trash and message ids as Google documents them,
//! and servers that behave otherwise.

use crate::fake_imap::{Fake, FakeFolder, FakeMsg, Hostile, State, folder, msg};
use crate::support::{TempDir, message};
use cmli::empty::{self, Mode};
use cmli::error::Error;
use cmli::imap::Options;
use cmli::job::Job;
use cmli::receipt::{self, Receipt};
use std::time::Duration;

const ALL: &str = "[Gmail]/All Mail";
const TRASH: &str = "[Gmail]/Papierkorb";

fn quick() -> Options {
    Options {
        allow_cleartext: true,
        retry_base: Duration::from_millis(1),
        ..Options::default()
    }
}

fn mail(uid: u64) -> FakeMsg {
    let id = format!("{uid}@x");
    msg(uid, &[], message(&id, &id, "body"))
}

/// Messages 1 to 4 in All Mail, 1 under two labels, and one message of the owner's own in the Trash folder,
/// which has a localized name.
fn source() -> State {
    let mut owners = mail(90);
    owners.uid = 1;
    State {
        gmail: true,
        user: "user".into(),
        password: "pw".into(),
        folders: vec![
            folder("INBOX", &[], vec![mail(1)]),
            folder("Receipts", &[], vec![mail(1), mail(2)]),
            folder(ALL, &["\\All"], (1..=4).map(mail).collect()),
            folder(TRASH, &["\\Trash"], vec![owners]),
        ],
        ..State::default()
    }
}

struct Case {
    _dir: TempDir,
    fake: Fake,
    job: Job,
}

/// A receipt that proves All Mail 1 to 3 (4 arrived after verification).
fn case(mutate_state: impl FnOnce(&mut State), mutate_receipt: impl FnOnce(&mut Receipt)) -> Case {
    let dir = TempDir::new("gmail");
    let mut state = source();
    let proven: Vec<FakeMsg> = state.folders[2].messages[..3].to_vec();
    mutate_state(&mut state);
    let fake = Fake::start(state);
    let secret = dir.write("source.pw", "pw");
    let text = format!(
        "[source]\nkind = \"imap\"\nurl = \"{}\"\nuser = \"user\"\npassword = \"file:{}\"\nallow_cleartext = true\nskip_roles = [\"junk\", \"trash\"]\n\n[target]\nurl = \"https://mail.example.net\"\nuser = \"admin\"\npassword = \"file:{}\"\naccount = \"person\"\n\n[archive]\npath = \"{}\"\n",
        fake.url(),
        secret.display(),
        secret.display(),
        dir.path().join("archive.sqlite").display()
    );
    let job = Job::parse(&text, "test").unwrap();
    let mut r = Receipt {
        version: receipt::VERSION,
        created: receipt::now(),
        source: receipt::Place {
            url: fake.url(),
            who: "user".into(),
        },
        target: receipt::Place {
            url: "https://mail.example.net".into(),
            who: "person".into(),
        },
        folders: vec![receipt::Folder {
            name: ALL.into(),
            uidvalidity: 1000,
            messages: proven.iter().map(|m| (m.uid, m.raw.len() as u64)).collect(),
            gm_msgids: proven.iter().map(|m| (m.uid, m.gm_msgid)).collect(),
        }],
        target_limit: None,
        too_large: 0,
    };
    mutate_receipt(&mut r);
    r.write(&job.receipt_path().unwrap()).unwrap();
    Case {
        _dir: dir,
        fake,
        job,
    }
}

/// Plans, then carries the plan out.
fn carry_out(c: &Case, mode: Mode, limit: Option<usize>) -> Result<u64, Error> {
    let p = empty::plan(&c.job, mode, limit, quick(), receipt::now())?;
    let done = empty::run(
        &c.job,
        mode,
        limit,
        Some(&p.phrase),
        quick(),
        &mut Vec::new(),
    )?;
    Ok(done.map_or(0, |d| d.removed))
}

/// The Gmail ids in a folder, which stay when a message moves.
fn ids(c: &Case, name: &str) -> Vec<u64> {
    let f: FakeFolder = c.fake.folder(name);
    let mut out: Vec<u64> = f.messages.iter().map(|m| m.gm_msgid - 9_000_000).collect();
    out.sort_unstable();
    out
}

fn changes(c: &Case) -> Vec<String> {
    c.fake.state.lock().unwrap().changes.clone()
}

#[test]
fn moving_takes_the_proven_messages_from_all_mail_into_the_trash_role_folder() {
    let c = case(|_| {}, |_| {});
    assert_eq!(carry_out(&c, Mode::Trash, None).unwrap(), 3);
    assert_eq!(ids(&c, ALL), [4]);
    assert_eq!(ids(&c, TRASH), [1, 2, 3, 90]);
    assert_eq!(ids(&c, "Receipts"), Vec::<u64>::new(), "labels go with it");
    let changed = changes(&c);
    assert_eq!(
        changed,
        [format!("MOVE {ALL} 1"), format!("MOVE {ALL} 2:3")],
        "one message first, then the rest, and nothing but MOVE"
    );
    assert_eq!(carry_out(&c, Mode::Trash, None).unwrap(), 0);
    assert_eq!(changes(&c).len(), 2, "nothing is touched twice");
}

#[test]
fn deleting_removes_from_trash_only_what_was_moved_by_us() {
    for auto_expunge in [false, true] {
        let c = case(|s| s.auto_expunge = auto_expunge, |_| {});
        assert_eq!(carry_out(&c, Mode::Delete, None).unwrap(), 3);
        assert_eq!(ids(&c, ALL), [4]);
        assert_eq!(ids(&c, TRASH), [90], "the owner's own trash stays");
        assert!(
            changes(&c)
                .iter()
                .all(|l| !l.starts_with("STORE [Gmail]/All")
                    && !l.starts_with("EXPUNGE [Gmail]/All")),
            "All Mail is only ever moved out of"
        );
    }
}

#[test]
fn a_delete_after_a_trash_run_finds_the_same_messages_again_by_their_ids() {
    let c = case(|_| {}, |_| {});
    carry_out(&c, Mode::Trash, None).unwrap();
    // A later verify no longer lists what has left All Mail.
    let path = c.job.receipt_path().unwrap();
    let mut r = Receipt::read(&path).unwrap();
    r.folders.clear();
    r.write(&path).unwrap();
    assert_eq!(carry_out(&c, Mode::Delete, None).unwrap(), 3);
    assert_eq!(ids(&c, TRASH), [90]);
    assert_eq!(ids(&c, ALL), [4]);
}

#[test]
fn a_limit_stops_after_the_first_messages() {
    let c = case(|_| {}, |_| {});
    let p = empty::plan(&c.job, Mode::Delete, Some(2), quick(), receipt::now()).unwrap();
    assert!(p.phrase.contains("only the first 2 proven"), "{}", p.phrase);
    assert_eq!(carry_out(&c, Mode::Delete, Some(2)).unwrap(), 2);
    assert_eq!(carry_out(&c, Mode::Delete, Some(2)).unwrap(), 0);
    assert_eq!(ids(&c, ALL), [3, 4]);
    assert_eq!(ids(&c, TRASH), [90]);
}

#[test]
fn a_run_cut_off_is_finished_by_the_next_one() {
    // Cut after the second move was done but before it was answered; and before the first expunge.
    let after_move = case(|s| s.cut_after_move = Some(2), |_| {});
    let before_expunge = case(|s| s.cut_before_expunge = true, |_| {});
    for c in [after_move, before_expunge] {
        assert!(carry_out(&c, Mode::Delete, None).is_err());
        carry_out(&c, Mode::Delete, None).unwrap();
        assert_eq!(ids(&c, ALL), [4]);
        assert_eq!(ids(&c, TRASH), [90]);
        let moved: Vec<String> = changes(&c)
            .into_iter()
            .filter(|l| l.starts_with("MOVE"))
            .collect();
        let mut unique = moved.clone();
        unique.dedup();
        assert_eq!(moved, unique, "no message was moved twice");
        assert_eq!(carry_out(&c, Mode::Delete, None).unwrap(), 0);
    }
}

#[test]
fn a_message_is_identified_by_uid_id_and_size_together() {
    let c = case(
        |s| {
            let all = &mut s.folders[2].messages;
            all[0].gm_msgid = 9_000_077; // another message under the same uid
            all[1].raw.extend_from_slice(b"more");
        },
        |_| {},
    );
    let mut out = Vec::new();
    empty::run(&c.job, Mode::Delete, None, None, quick(), &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("1 changed since verification") && text.contains("1 with another Gmail id"),
        "{text}"
    );
    assert_eq!(carry_out(&c, Mode::Delete, None).unwrap(), 1);
    assert_eq!(ids(&c, ALL), [2, 4, 77]);
}

#[test]
fn what_the_owner_trashed_himself_is_never_removed() {
    let c = case(
        |s| {
            let m = s.folders[2].messages.remove(1);
            s.folders[3].messages.push(FakeMsg { uid: 2, ..m });
        },
        |_| {},
    );
    assert_eq!(carry_out(&c, Mode::Delete, None).unwrap(), 2);
    assert_eq!(ids(&c, TRASH), [2, 90]);
}

#[test]
fn everything_that_cannot_be_relied_on_is_refused_before_any_change() {
    let refused = |c: Case, words: &str| {
        let err = empty::plan(&c.job, Mode::Delete, None, quick(), receipt::now()).unwrap_err();
        assert!(
            matches!(err, Error::Refused(_)) && err.to_string().contains(words),
            "{words}: {err}"
        );
        assert_eq!(changes(&c), Vec::<String>::new());
    };
    refused(case(|_| {}, |r| r.folders[0].gm_msgids.clear()), "older");
    refused(case(|s| s.no_move = true, |_| {}), "MOVE");
    refused(case(|s| s.no_uidplus = true, |_| {}), "UIDPLUS");
    refused(case(|s| s.folders[2].attrs.clear(), |_| {}), "All Mail");
    // A folder that is only named like a trash is not the Trash folder.
    refused(
        case(
            |s| {
                s.folders[3].attrs.clear();
                s.folders[3].name = "Trash".into();
            },
            |_| {},
        ),
        "no Trash folder",
    );
    refused(case(|s| s.folders[2].uidvalidity = 2, |_| {}), "renumbered");
    let mut c = case(|_| {}, |_| {});
    c.job.source.skip_roles.clear();
    refused(c, "skips the trash role");
}

#[test]
fn a_server_that_behaves_otherwise_stops_the_run_at_the_first_message() {
    for hostile in [
        Hostile::MoveKeepsInAll,
        Hostile::MoveLoses,
        Hostile::MoveTakesMore,
        Hostile::ExpungeArchives,
        Hostile::ExpungeEmptiesTrash,
        Hostile::ExpungeIgnored,
    ] {
        let c = case(|s| s.hostile = Some(hostile), |_| {});
        let err = carry_out(&c, Mode::Delete, None).unwrap_err();
        assert!(
            err.to_string().contains("did not behave as expected"),
            "{hostile:?}: {err}"
        );
        let changed = changes(&c);
        assert_eq!(
            changed.iter().filter(|l| l.starts_with("MOVE")).count(),
            1,
            "{hostile:?} went on: {changed:?}"
        );
        assert!(
            c.fake.folder(ALL).messages.len() >= 2,
            "{hostile:?}: at most the first message and what the server itself took"
        );
    }
}

#[test]
fn a_message_the_owner_restored_and_trashed_again_is_his() {
    let c = case(|_| {}, |_| {});
    carry_out(&c, Mode::Trash, None).unwrap();
    // Out of Trash and into it again: the same message, another uid there.
    c.fake.state.lock().unwrap().folders[3].messages[1].uid = 9999;
    assert_eq!(carry_out(&c, Mode::Delete, None).unwrap(), 2);
    assert_eq!(ids(&c, TRASH), [1, 90]);
}
