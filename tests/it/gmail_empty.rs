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
fn carry_out(c: &Case, limit: Option<usize>) -> Result<u64, Error> {
    let p = empty::plan(&c.job, Mode::Trash, limit, quick(), receipt::now())?;
    let done = empty::run(
        &c.job,
        Mode::Trash,
        limit,
        Some(&p.phrase),
        quick(),
        &mut Vec::new(),
    )?;
    Ok(done.map_or(0, |d| d.removed))
}

fn shown(c: &Case) -> String {
    let mut out = Vec::new();
    empty::run(&c.job, Mode::Trash, None, None, quick(), &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

/// The Gmail ids in a folder, which stay when a message moves.
fn ids(c: &Case, name: &str) -> Vec<u64> {
    let f: FakeFolder = c.fake.folder(name);
    let mut out: Vec<u64> = f
        .messages
        .iter()
        .map(|m| m.gm_msgid.saturating_sub(9_000_000))
        .collect();
    out.sort_unstable();
    out
}

fn changes(c: &Case) -> Vec<String> {
    c.fake.state.lock().unwrap().changes.clone()
}

/// The owner takes a message out of the Trash: it is in All Mail again, under a new uid.
fn take_back(c: &Case, id: u64) {
    let mut st = c.fake.state.lock().unwrap();
    let at = st.folders[3]
        .messages
        .iter()
        .position(|m| m.gm_msgid == 9_000_000 + id)
        .unwrap();
    let mut m = st.folders[3].messages.remove(at);
    m.uid = 4000 + id;
    st.folders[2].messages.push(m);
}

/// A later `verify` lists a message that was taken back, under its new uid.
fn verified_again(c: &Case, id: u64) {
    let path = c.job.receipt_path().unwrap();
    let mut r = Receipt::read(&path).unwrap();
    let size = r.folders[0].messages[1].1;
    r.folders[0].messages = vec![(4000 + id, size)];
    r.folders[0].gm_msgids = [(4000 + id, 9_000_000 + id)].into_iter().collect();
    r.write(&path).unwrap();
}

fn journal(c: &Case) -> std::path::PathBuf {
    let mut path = c.job.receipt_path().unwrap().into_os_string();
    path.push(".journal");
    path.into()
}

#[test]
fn moving_takes_the_proven_messages_from_all_mail_into_the_trash_role_folder() {
    let c = case(|_| {}, |_| {});
    assert_eq!(carry_out(&c, None).unwrap(), 3);
    assert_eq!(ids(&c, ALL), [4]);
    assert_eq!(ids(&c, TRASH), [1, 2, 3, 90]);
    assert_eq!(ids(&c, "Receipts"), Vec::<u64>::new(), "labels go with it");
    assert_eq!(
        changes(&c),
        [format!("MOVE {ALL} 1"), format!("MOVE {ALL} 2:3")],
        "one message first, then the rest, and nothing but MOVE"
    );
    assert!(shown(&c).contains("3 already gone"));
    assert_eq!(carry_out(&c, None).unwrap(), 0);
    assert_eq!(changes(&c).len(), 2, "nothing is touched twice");
}

#[test]
fn delete_is_refused_and_nothing_is_removed_for_good() {
    let c = case(|_| {}, |_| {});
    let err = empty::plan(&c.job, Mode::Delete, None, quick(), receipt::now()).unwrap_err();
    assert!(
        err.to_string().contains(empty::GMAIL_NEVER_DELETES),
        "{err}"
    );
    assert_eq!(changes(&c), Vec::<String>::new());
}

#[test]
fn a_message_the_owner_took_back_out_of_the_trash_is_left_alone() {
    let c = case(|_| {}, |_| {});
    carry_out(&c, None).unwrap();
    take_back(&c, 2);
    assert!(shown(&c).contains("1 taken back out of the Trash"));
    assert_eq!(carry_out(&c, None).unwrap(), 0);
    verified_again(&c, 2);
    assert_eq!(carry_out(&c, None).unwrap(), 0);
    assert_eq!(ids(&c, ALL), [2, 4]);
}

#[test]
fn a_move_that_was_never_done_is_not_taken_for_taken_back() {
    let c = case(|s| s.cut_before_move = Some(2), |_| {});
    assert!(carry_out(&c, None).is_err());
    assert_eq!(ids(&c, ALL), [2, 3, 4]);
    assert_eq!(carry_out(&c, None).unwrap(), 2);
    assert_eq!(ids(&c, ALL), [4]);
}

#[test]
fn a_move_done_but_not_answered_is_remembered_by_the_next_run() {
    // Also when an earlier stop left half a line at the end of the journal.
    for torn in [false, true] {
        let c = case(|s| s.cut_after_move = Some(1), |_| {});
        if torn {
            std::fs::write(journal(&c), "{\"url\":\"imap").unwrap();
        }
        assert!(carry_out(&c, None).is_err());
        assert_eq!(carry_out(&c, None).unwrap(), 2, "nothing is moved twice");
        take_back(&c, 1);
        verified_again(&c, 1);
        assert_eq!(carry_out(&c, None).unwrap(), 0, "torn={torn}");
        assert_eq!(ids(&c, ALL), [1, 4]);
    }
}

#[test]
fn another_accounts_journal_entries_say_nothing_about_this_one() {
    let c = case(|_| {}, |_| {});
    let line = format!(
        "{{\"url\":\"{}\",\"user\":\"other\",\"gm\":9000001,\"state\":\"moved\"}}\n",
        c.fake.url()
    );
    std::fs::write(journal(&c), line).unwrap();
    assert_eq!(carry_out(&c, None).unwrap(), 3);
}

/// Only a message seen in Trash and not in All Mail counts as moved after a run that was cut off.
#[test]
fn an_announced_move_counts_only_when_it_is_seen_done() {
    // Never moved, and at the next run in both folders.
    let both = case(|s| s.cut_before_move = Some(1), |_| {});
    // Never moved, and at the next run in neither.
    let neither = case(|s| s.cut_before_move = Some(1), |_| {});
    for (c, in_trash) in [(both, true), (neither, false)] {
        assert!(carry_out(&c, None).is_err());
        let held = {
            let mut st = c.fake.state.lock().unwrap();
            let m = st.folders[2].messages[0].clone();
            if in_trash {
                st.folders[3].messages.push(FakeMsg {
                    uid: 2000,
                    ..m.clone()
                });
            } else {
                st.folders[2].messages.remove(0);
            }
            m
        };
        carry_out(&c, None).unwrap();
        {
            let mut st = c.fake.state.lock().unwrap();
            if in_trash {
                st.folders[3].messages.retain(|m| m.uid != 2000);
            } else {
                st.folders[2].messages.insert(0, held);
            }
        }
        assert_eq!(carry_out(&c, None).unwrap(), 1, "in_trash={in_trash}");
        assert_eq!(ids(&c, ALL), [4]);
    }
}

#[test]
fn a_limit_stops_after_the_first_messages() {
    let c = case(|_| {}, |_| {});
    let p = empty::plan(&c.job, Mode::Trash, Some(2), quick(), receipt::now()).unwrap();
    assert!(p.phrase.contains("only the first 2 proven"), "{}", p.phrase);
    assert_eq!(carry_out(&c, Some(2)).unwrap(), 2);
    assert_eq!(carry_out(&c, Some(2)).unwrap(), 0);
    assert_eq!(ids(&c, ALL), [3, 4]);
}

#[test]
fn a_message_is_identified_by_uid_id_and_size_and_the_declared_limit_counts() {
    let c = case(
        |s| {
            let all = &mut s.folders[2].messages;
            all[0].gm_msgid = 9_000_077; // another message under the same uid
            all[1].raw.extend_from_slice(b"more");
        },
        |_| {},
    );
    let text = shown(&c);
    assert!(
        text.contains("1 changed since verification") && text.contains("1 with another Gmail id"),
        "{text}"
    );
    assert_eq!(carry_out(&c, None).unwrap(), 1);
    assert_eq!(ids(&c, ALL), [2, 4, 77]);
    let mut c = case(|_| {}, |_| {});
    c.job.limits.max_message_size = Some(10);
    let text = shown(&c);
    assert!(
        text.contains("3 too large for the job or the target"),
        "{text}"
    );
}

#[test]
fn what_is_in_the_trash_or_outside_all_mail_is_not_moved() {
    // Message 2 is in both folders, and the receipt names a message of a label folder as well.
    let c = case(
        |s| {
            let m = s.folders[2].messages[1].clone();
            s.folders[3].messages.push(FakeMsg { uid: 2, ..m });
        },
        |r| {
            let mut other = r.folders[0].clone();
            other.name = "Receipts".into();
            r.folders.push(other);
        },
    );
    let text = shown(&c);
    assert!(text.contains("3 outside All Mail"), "{text}");
    assert_eq!(carry_out(&c, None).unwrap(), 2);
    assert_eq!(ids(&c, ALL), [2, 4]);
    assert!(
        changes(&c)
            .iter()
            .all(|l| l.starts_with(&format!("MOVE {ALL} ")))
    );
}

#[test]
fn everything_that_cannot_be_relied_on_is_refused_before_any_change() {
    let refused = |c: Case, words: &str| {
        let err = empty::plan(&c.job, Mode::Trash, None, quick(), receipt::now()).unwrap_err();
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
    refused(
        case(|s| s.folders[2].attrs.push("\\Noselect".into()), |_| {}),
        "All Mail",
    );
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
    // Of two All Mail entries every one must still be right, not only the last.
    refused(
        case(
            |_| {},
            |r| {
                let mut old = r.folders[0].clone();
                old.uidvalidity = 999;
                r.folders.insert(0, old);
                r.folders[1].messages.clear();
            },
        ),
        "renumbered",
    );
    refused(
        case(|s| s.folders[2].messages[3].gm_msgid = 0, |_| {}),
        "no message id",
    );
    let mut c = case(|_| {}, |_| {});
    c.job.source.skip_roles.clear();
    refused(c, "skips the trash role");
}

#[test]
fn a_server_that_behaves_otherwise_stops_the_run_at_the_first_message() {
    for hostile in [
        Hostile::MoveKeepsInAll,
        Hostile::MoveKeepsAndTakesAnother,
        Hostile::MoveLoses,
        Hostile::MoveTakesMore,
        Hostile::MoveDropsAnother,
        Hostile::MoveCopiesBack,
        Hostile::MoveAlters,
        Hostile::MoveSwaps,
        Hostile::TrashLosesOther,
        Hostile::TrashTradesOther,
        Hostile::RenumbersTrash,
    ] {
        let c = case(|s| s.hostile = Some(hostile), |_| {});
        let err = carry_out(&c, None).unwrap_err();
        assert!(
            err.to_string().contains("did not behave as expected"),
            "{hostile:?}: {err}"
        );
        assert_eq!(
            changes(&c),
            [format!("MOVE {ALL} 1")],
            "{hostile:?} went on"
        );
    }
}

#[test]
fn a_folder_that_changed_after_the_plan_is_not_moved_out_of() {
    for hostile in [Hostile::ChangesBeforeMove, Hostile::RenumbersAll] {
        let c = case(|s| s.hostile = Some(hostile), |_| {});
        let err = carry_out(&c, None).unwrap_err();
        assert!(
            err.to_string().contains("did not behave as expected"),
            "{err}"
        );
        assert_eq!(changes(&c), Vec::<String>::new(), "{hostile:?}");
    }
    let c = case(|s| s.no_uidnext = true, |_| {});
    let err = carry_out(&c, None).unwrap_err();
    assert!(err.to_string().contains("no next UID"), "{err}");
    assert_eq!(changes(&c), Vec::<String>::new());
}

#[test]
fn mail_that_arrives_during_a_run_is_no_surprise() {
    let during = case(|s| s.mail_on_move = true, |_| {});
    let after = case(|s| s.mail_on_listing = true, |_| {});
    for c in [during, after] {
        assert_eq!(carry_out(&c, None).unwrap(), 3);
        assert_eq!(
            c.fake.folder(ALL).messages.len(),
            2,
            "message 4 and the new one"
        );
    }
}

#[test]
fn gmail_without_its_message_ids_is_touched_in_neither_mode() {
    for offer_move in [true, false] {
        let c = case(
            |s| {
                s.gmail = false;
                s.offer_move = offer_move;
            },
            |_| {},
        );
        for mode in [Mode::Trash, Mode::Delete] {
            let err = empty::plan(&c.job, mode, None, quick(), receipt::now()).unwrap_err();
            assert!(
                matches!(err, Error::Refused(_)) && err.to_string().contains("X-GM-EXT-1"),
                "{err}"
            );
        }
        assert_eq!(changes(&c), Vec::<String>::new());
    }
}

/// The run is cut off after the move, and the owner takes the message back before any later run looks.
#[test]
fn a_message_taken_back_before_the_move_was_ever_seen_is_left_alone() {
    let c = case(|s| s.cut_after_move = Some(1), |_| {});
    assert!(carry_out(&c, None).is_err());
    take_back(&c, 1);
    verified_again(&c, 1);
    assert_eq!(carry_out(&c, None).unwrap(), 0);
    assert_eq!(ids(&c, ALL), [1, 2, 3, 4]);
}

/// A uid of another numbering says nothing about whether an announced message has been away.
#[test]
fn an_announced_message_in_a_renumbered_folder_is_not_taken_for_taken_back() {
    let c = case(|s| s.cut_before_move = Some(1), |_| {});
    assert!(carry_out(&c, None).is_err());
    {
        let mut st = c.fake.state.lock().unwrap();
        st.folders[2].uidvalidity = 2000;
        st.folders[2].messages[0].uid = 4001;
    }
    verified_again(&c, 1);
    let path = c.job.receipt_path().unwrap();
    let mut r = Receipt::read(&path).unwrap();
    r.folders[0].uidvalidity = 2000;
    r.write(&path).unwrap();
    assert_eq!(carry_out(&c, None).unwrap(), 1);
}
