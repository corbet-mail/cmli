// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! What the receipt of a direct import may say, because `empty` deletes by it. The source is a throwaway
//! Gmail on a loopback port, the target a real mail server, and the commands are the program's own.

use crate::fake_imap::{Fake, FakeMsg, State, msg};
use crate::inventory::gmail_account;
use crate::stalwart::{self, Server, Tools};
use crate::support::{TempDir, mail};
use cmli::receipt::Receipt;
use std::path::PathBuf;
use std::process::Command;

const ALL: &str = "[Gmail]/All Mail";

/// Seven messages of the account are brought, three stay (spam and trash) or wait (the colleague).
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

struct Case {
    server: Server,
    fake: Fake,
    dir: TempDir,
    job: PathBuf,
}

impl Case {
    fn new(tools: &Tools, state: State, more: &str) -> Case {
        Case::with_table(tools, state, TABLE, more)
    }

    fn with_table(tools: &Tools, state: State, table: &str, more: &str) -> Case {
        let server = Server::start(tools);
        // Google's ids are one per message; the fake's spam and trash reuse those of All Mail.
        let mut state = state;
        for f in &mut state.folders {
            if f.name == "[Gmail]/Trash" || f.name == "[Gmail]/Spam" {
                for m in &mut f.messages {
                    m.gm_msgid += 1000;
                }
            }
        }
        let fake = Fake::start(state);
        let dir = TempDir::new("receipt");
        let source = dir.write("source.pw", "pw\n");
        let new = server.new_account();
        let target = dir.write("target.pw", &new.password);
        let table = dir.write("table.toml", table);
        let job = dir.write(
            "job.toml",
            format!(
                "[source]\nkind = \"imap\"\nurl = \"{}\"\nuser = \"user\"\npassword = \"file:{}\"\nallow_cleartext = true\nskip_roles = [\"trash\"]\n\n[target]\nurl = \"{}\"\nuser = \"{}\"\npassword = \"file:{}\"\naccount = \"{}\"\n\n[inventory]\npath = \"{}\"\n\n[sorting]\ntable = \"{}\"\naddresses = [\"me@example.org\"]\n{more}",
                fake.url(),
                source.display(),
                server.http_url(),
                new.user,
                target.display(),
                new.user,
                dir.path().join("inventory.sqlite").display(),
                table.display(),
            ),
        );
        Case {
            server,
            fake,
            dir,
            job,
        }
    }

    /// The exit status and everything said.
    fn cmli(&self, command: &str) -> (i32, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_cmli"))
            .args([command, "--job"])
            .arg(&self.job)
            .output()
            .unwrap();
        (
            out.status.code().unwrap_or(-1),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
    }

    fn done(&self, command: &str) -> String {
        let (status, said) = self.cmli(command);
        assert_eq!(status, 0, "{command}: {said}\n{}", self.server.log_tail());
        said
    }

    /// `verify` does not prove everything: it says why and leaves no receipt.
    fn refused(&self, why: &str) {
        let (status, said) = self.cmli("verify");
        assert_eq!(status, 3, "{said}");
        assert!(said.contains(why), "{said}");
        assert!(self.receipt().is_none(), "an older receipt stays: {said}");
    }

    /// `verify` gives a receipt that names why some stay.
    fn excepts(&self, why: &str) {
        let said = self.done("verify");
        assert!(said.contains(why), "{said}");
    }

    fn receipt(&self) -> Option<Receipt> {
        let text = std::fs::read(self.dir.path().join("inventory.sqlite.receipt.json")).ok()?;
        Some(serde_json::from_slice(&text).unwrap())
    }

    /// Folder, `UIDVALIDITY`, uid and size of every message the receipt lists.
    fn listed(&self) -> Vec<(String, u64, u64, u64)> {
        let receipt = self.receipt().expect("a receipt");
        receipt
            .folders
            .iter()
            .flat_map(|f| {
                f.messages
                    .iter()
                    .map(|(uid, size)| (f.name.clone(), f.uidvalidity, *uid, *size))
            })
            .collect()
    }

    fn at_target(&self) -> usize {
        self.server
            .read(&self.server.new_account())
            .values()
            .map(Vec::len)
            .sum()
    }

    fn lose(&self, folder: &str) {
        self.server.delete_first(&self.server.new_account(), folder);
    }

    fn source(&self, change: impl FnOnce(&mut State)) {
        change(&mut self.fake.state.lock().unwrap());
    }
}

fn all_mail(state: &mut State) -> &mut Vec<FakeMsg> {
    &mut state
        .folders
        .iter_mut()
        .find(|f| f.name == ALL)
        .unwrap()
        .messages
}

#[test]
fn a_message_is_listed_only_when_the_target_holds_it_now_copy_for_copy() {
    let Some(tools) = stalwart::server_tools("receipt_now") else {
        return;
    };
    let mut state = gmail_account();
    // the bank's message twice, byte for byte
    let mut twin = all_mail(&mut state)[4].clone();
    (twin.uid, twin.gm_msgid) = (40, 9_000_040);
    all_mail(&mut state).push(twin);
    let case = Case::new(&tools, state, "");
    case.done("run");
    assert_eq!(case.at_target(), 8);
    case.done("verify");
    let whole = case.listed();
    assert_eq!(whole.len(), 8, "{whole:?}");

    // one of the two copies goes: the other cannot stand for both, whatever was recorded at the import
    case.lose("bank");
    case.excepts("1: not at the target");
    assert_eq!(
        case.listed().len(),
        7,
        "the receipt leaves out the one without a copy"
    );

    // deleted stays deleted, and the message it was stays at the source
    let said = case.done("run");
    assert!(said.contains("1: deleted at the target"), "{said}");
    assert_eq!(case.at_target(), 7);
    case.excepts("1: not at the target");
    assert_eq!(case.listed().len(), 7);

    // also under new numbers at the source
    case.source(|state| {
        let all = state.folders.iter_mut().find(|f| f.name == ALL).unwrap();
        all.uidvalidity = 2000;
        for m in &mut all.messages {
            m.uid += 100;
        }
    });
    let said = case.done("run");
    assert!(said.contains("1: deleted at the target"), "{said}");
    assert_eq!(case.at_target(), 7);
    case.excepts("1: not at the target");
    assert_eq!((whole.len(), case.listed().len()), (8, 7));
}

#[test]
fn each_folder_is_listed_once_under_the_numbering_its_messages_were_read_with() {
    let Some(tools) = stalwart::server_tools("receipt_numbering") else {
        return;
    };
    let case = Case::new(&tools, gmail_account(), "");
    case.done("run");
    case.done("verify");
    assert!(
        case.listed().iter().all(|m| m.0 == ALL && m.1 == 1000),
        "{:?}",
        case.listed()
    );

    // the source numbers everything anew: what was proven under the old numbers says nothing about the new
    case.source(|state| {
        let all = state.folders.iter_mut().find(|f| f.name == ALL).unwrap();
        all.uidvalidity = 2000;
        for m in &mut all.messages {
            m.uid += 100;
        }
    });
    case.excepts("7: not at the target");
    assert!(case.listed().is_empty());
    case.done("run");
    assert_eq!(case.at_target(), 7, "known by content, not brought again");
    case.done("verify");
    let listed = case.listed();
    assert_eq!(listed.len(), 7);
    assert!(
        listed
            .iter()
            .all(|m| m.0 == ALL && m.1 == 2000 && m.2 > 100),
        "{listed:?}"
    );
    assert_eq!(case.receipt().unwrap().folders.len(), 1);
}

#[test]
fn a_body_longer_than_the_listed_size_is_not_proven() {
    let Some(tools) = stalwart::server_tools("receipt_size") else {
        return;
    };
    let mut state = gmail_account();
    let delivered = all_mail(&mut state)[1].raw.len() as u64;
    all_mail(&mut state)[1].size_listed = Some(delivered - 7);
    let case = Case::new(&tools, state, "");
    case.done("run");
    // more arrived than was listed: nothing says that it is this message, so it stays at the source
    case.excepts("another size than it lists");
    assert!(
        case.listed().iter().all(|m| m.2 != 2),
        "{:?}",
        case.listed()
    );
}

#[test]
fn a_gmail_receipt_names_every_message_by_its_google_id_as_well() {
    let Some(tools) = stalwart::server_tools("receipt_gmail") else {
        return;
    };
    let case = Case::new(&tools, gmail_account(), "");
    case.done("run");
    case.done("verify");
    let receipt = case.receipt().unwrap();
    let folder = &receipt.folders[0];
    assert_eq!(folder.messages.len(), 7);
    assert_eq!(folder.gm_msgids.len(), 7);
    for (uid, _) in &folder.messages {
        assert_eq!(folder.gm_msgids.get(uid), Some(&(9_000_000 + uid)));
    }
}

/// As `empty` does it: the bank's message (the only one of its folder) leaves All Mail for the trash, which the table leaves alone.
fn bank_to_trash(state: &mut State) {
    let bank = all_mail(state).remove(4);
    state
        .folders
        .iter_mut()
        .find(|f| f.name == "[Gmail]/Trash")
        .unwrap()
        .messages
        .push(bank);
}

#[test]
fn an_identical_new_message_does_not_inherit_the_proof_of_one_that_left() {
    let Some(tools) = stalwart::server_tools("receipt_twin") else {
        return;
    };
    let case = Case::new(&tools, gmail_account(), "");
    case.done("run");
    case.done("verify");

    // the bank's message leaves the source and another delivery of the same text arrives
    case.source(|state| {
        let mut twin = all_mail(state)[4].clone();
        (twin.uid, twin.gm_msgid) = (40, 9_000_040);
        all_mail(state).remove(4);
        all_mail(state).push(twin);
    });
    case.done("run");
    assert_eq!(case.at_target(), 8, "two messages, two copies");
    case.done("verify");
    case.lose("bank");
    case.refused("are no longer at the target");
}

#[test]
fn verify_still_asks_for_a_message_the_source_no_longer_holds() {
    let Some(tools) = stalwart::server_tools("receipt_earlier") else {
        return;
    };
    let case = Case::new(&tools, gmail_account(), "");
    case.done("run");
    case.done("verify");
    case.source(bank_to_trash);
    case.done("verify");

    case.lose("bank");
    case.refused("1 messages brought earlier are no longer at the target");
    // a run cannot bring it again, and must not forget that it was brought
    case.done("run");
    assert_eq!(case.at_target(), 6);
    case.refused("1 messages brought earlier are no longer at the target");
    case.done("run");
    case.refused("1 messages brought earlier are no longer at the target");
}

#[test]
fn verify_asks_for_what_an_older_numbering_of_the_source_brought() {
    let Some(tools) = stalwart::server_tools("receipt_older") else {
        return;
    };
    let case = Case::new(&tools, gmail_account(), "");
    case.done("run");
    case.done("verify");
    case.source(|state| {
        bank_to_trash(state);
        let all = state.folders.iter_mut().find(|f| f.name == ALL).unwrap();
        all.uidvalidity = 2000;
    });
    case.done("run");
    case.done("verify");
    assert_eq!(case.listed().len(), 6);

    case.lose("bank");
    case.refused("1 messages brought earlier are no longer at the target");
}

#[test]
fn what_is_too_large_for_the_target_is_counted_and_not_listed() {
    let Some(tools) = stalwart::server_tools("receipt_large") else {
        return;
    };
    let mut state = gmail_account();
    let big = mail(
        &[("Message-ID", "<big@x>"), ("From", "friend@example.net")],
        &"a line of the body\r\n".repeat(4000),
    );
    let mut large = msg(41, &["\\Seen"], big).labels(&["\\Inbox"]);
    large.internal_date = "15-Jan-2020 09:00:00 +0000".into();
    all_mail(&mut state).push(large);
    let case = Case::new(&tools, state, "\n[limits]\nmax_message_size = 20000\n");
    let (status, said) = case.cmli("run");
    assert_eq!(status, 3, "{said}");
    assert_eq!(case.at_target(), 7);
    case.done("verify");
    let receipt = case.receipt().unwrap();
    assert_eq!((receipt.too_large, receipt.target_limit), (1, Some(20000)));
    assert!(case.listed().iter().all(|m| m.2 != 41));
}

#[test]
fn a_service_that_has_a_folder_at_the_target_keeps_it() {
    let Some(tools) = stalwart::server_tools("receipt_found_folder") else {
        return;
    };
    // every service has too little mail for a folder of its own
    let table = "version = 1\nunmatched = \"leave\"\n[[row]]\nname = \"all\"\n\
                 to = \"me+from+{service}@example.org\"\nwhen = { sent = false }\n";
    let rare = "rare = { below = 100, name = \"various\" }\n";
    let case = Case::with_table(&tools, gmail_account(), table, rare);
    case.server.append(
        &case.server.new_account(),
        "from/example",
        "",
        "16-Jan-2020 10:00:00 +0000",
        &mail(&[("Message-ID", "<there@x>")], "was there"),
    );
    let said = case.done("run");
    // one message was there; seven of example's domains join it, and the unknown sender's is rare as before
    let folders = case.server.read(&case.server.new_account());
    assert_eq!(folders["from/example"].len(), 8, "{said}");
    assert_eq!(folders["from/various"].len(), 1, "{said}");
    case.done("verify");
}

/// The real `empty`: the plan, then the same with the phrase it asks for.
fn empty(case: &Case) -> (i32, String) {
    empty_with(case, &[])
}

fn empty_with(case: &Case, more: &[&str]) -> (i32, String) {
    let run = |confirm: Option<&str>| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_cmli"));
        command
            .args(["empty", "--mode", "trash", "--job"])
            .arg(&case.job)
            .args(more);
        if let Some(phrase) = confirm {
            command.args(["--confirm", phrase]);
        }
        let out = command.output().unwrap();
        (
            out.status.code().unwrap_or(-1),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
    };
    let (status, plan) = run(None);
    let Some(phrase) = plan
        .split("--confirm \"")
        .nth(1)
        .and_then(|p| p.split('"').next())
    else {
        return (status, plan);
    };
    run(Some(phrase))
}

fn held(case: &Case, folder: &str) -> usize {
    case.fake.folder(folder).messages.len()
}

#[test]
fn empty_takes_the_receipt_and_verify_still_asks_for_what_it_took() {
    let Some(tools) = stalwart::server_tools("receipt_emptied") else {
        return;
    };
    let case = Case::new(&tools, gmail_account(), "");
    case.done("run");
    case.done("verify");
    let (all, trash) = (held(&case, ALL), held(&case, "[Gmail]/Trash"));
    let (status, said) = empty(&case);
    assert_eq!(status, 0, "{said}");
    assert_eq!(
        (held(&case, ALL), held(&case, "[Gmail]/Trash")),
        (all - 7, trash + 7),
        "{said}"
    );

    // what lies in the source's trash now was brought by this job and is still asked for
    case.done("verify");

    // without its journal nothing says what left the source: no receipt
    let journal = case
        .dir
        .path()
        .join("inventory.sqlite.receipt.json.journal");
    let kept = std::fs::read(&journal).unwrap();
    std::fs::remove_file(&journal).unwrap();
    let (status, said) = case.cmli("verify");
    assert_ne!(status, 0, "{said}");
    assert!(said.contains("its journal is missing"), "{said}");
    assert!(case.receipt().is_none(), "{said}");
    std::fs::write(&journal, kept).unwrap();
    case.done("verify");

    case.lose("bank");
    case.refused("brought earlier are no longer at the target");

    // an inventory that is lost knows nothing of it, the journal does
    std::fs::remove_file(case.dir.path().join("inventory.sqlite")).unwrap();
    case.refused("brought earlier are no longer at the target");
}

#[test]
fn empty_takes_nothing_without_a_receipt_of_a_check_that_passed() {
    let Some(tools) = stalwart::server_tools("receipt_withheld") else {
        return;
    };
    let case = Case::new(&tools, gmail_account(), "");
    case.done("run");
    case.done("verify");
    let all = held(&case, ALL);
    let path = case.dir.path().join("inventory.sqlite.receipt.json");
    let good: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();

    // receipts as they were written before: without Google's ids, and of another version
    let mut without_ids = good.clone();
    for folder in without_ids["folders"].as_array_mut().unwrap() {
        folder.as_object_mut().unwrap().remove("gm_msgids");
    }
    let mut older = good.clone();
    older["version"] = 0.into();
    for receipt in [without_ids, older] {
        std::fs::write(&path, receipt.to_string()).unwrap();
        let (status, said) = empty(&case);
        assert_ne!(status, 0, "{said}");
        assert_eq!(held(&case, ALL), all, "{said}");
    }

    // a message is missing at the target: the new receipt does not list it, and `empty` says why it stays
    case.lose("bank");
    case.excepts("1: not at the target");
    assert_eq!(case.listed().len(), 6);
    let (_, said) = empty(&case);
    assert!(said.contains("1: not at the target"), "{said}");
    assert!(said.contains("total to remove: 6"), "{said}");
    assert_eq!(held(&case, ALL), all - 6, "{said}");
}

/// Two messages with the same bytes and two Google ids, and one of their two copies gone at the target: only
/// one of them may leave the source, and the other never by the copy that now stands for the first.
#[test]
fn two_identical_messages_and_one_copy_never_both_leave_the_source() {
    let Some(tools) = stalwart::server_tools("receipt_twins") else {
        return;
    };
    let mut state = gmail_account();
    let mut twin = all_mail(&mut state)[4].clone();
    (twin.uid, twin.gm_msgid) = (40, 9_000_040);
    all_mail(&mut state).push(twin);
    let case = Case::new(&tools, state, "");
    case.done("run");
    case.done("verify");
    assert_eq!((case.at_target(), case.listed().len()), (8, 8));

    case.lose("bank");
    case.excepts("1: not at the target");
    assert_eq!(case.listed().len(), 7);
    let before = held(&case, ALL);
    let (status, said) = empty(&case);
    assert_eq!(status, 0, "{said}");
    let twins = |case: &Case| {
        case.fake
            .folder(ALL)
            .messages
            .iter()
            .filter(|m| m.gm_msgid == 9_000_040 || m.uid == 5)
            .count()
    };
    assert_eq!(held(&case, ALL), before - 7, "{said}");
    assert_eq!(twins(&case), 1, "one of the two stays");

    // the one copy stands for the message that left: the one that stayed cannot use it
    case.refused("1 messages brought earlier are no longer at the target");
    let (status, said) = empty(&case);
    assert_ne!(status, 0, "{said}");
    assert_eq!(twins(&case), 1, "{said}");

    // what the owner deleted is not brought again, and the one without a copy stays at the source
    case.done("run");
    assert_eq!(case.at_target(), 7);
    case.excepts("1: not at the target");
    assert!(case.listed().is_empty());
    let (_, said) = empty(&case);
    assert_eq!(twins(&case), 1, "{said}");
}

/// Destroys the email that the record of one source message names.
fn destroy_copy_of(case: &Case, uid: u32) {
    let db = rusqlite::Connection::open(case.dir.path().join("inventory.sqlite")).unwrap();
    let id: String = db
        .query_row("SELECT email FROM arrived WHERE uid = ?1", [uid], |r| {
            r.get(0)
        })
        .unwrap();
    let new = case.server.new_account();
    let secret = cmli::secret::SecretRef::File(case.dir.write("destroy.pw", &new.password))
        .resolve()
        .unwrap();
    let url = case.server.http_url();
    let client = cmli::jmap::Client::connect(&url, &new.user, &secret, &new.user).unwrap();
    let state = client.email_state().unwrap();
    client.destroy(&[id], &state).unwrap().unwrap();
}

#[test]
fn a_copy_in_the_targets_trash_accounts_for_nothing_that_left_the_source() {
    let Some(tools) = stalwart::server_tools("receipt_trashed") else {
        return;
    };
    let case = Case::new(&tools, gmail_account(), "");
    case.done("run");
    case.done("verify");
    // the owner removes the bank's message at the source and throws its copy away at the target
    case.source(|state| {
        all_mail(state).remove(4);
    });
    case.server
        .move_first(&case.server.new_account(), "bank", "Deleted Items");
    case.refused("1 messages brought earlier are no longer at the target");
}

/// Google's id says which message it is, not what arrived: other bytes under the same id are not the copy that
/// the message left the source for.
#[test]
fn a_google_id_with_other_bytes_does_not_account_for_what_empty_took() {
    let Some(tools) = stalwart::server_tools("receipt_id_other_bytes") else {
        return;
    };
    let mut state = gmail_account();
    all_mail(&mut state).retain(|m| m.uid == 5);
    let case = Case::new(&tools, state, "");
    case.done("run");
    case.done("verify");
    let (status, said) = empty(&case);
    assert_eq!(status, 0, "{said}");
    // it is back under a new uid, and the server delivers less of it now than the size it lists
    case.source(|state| {
        let trash = state
            .folders
            .iter_mut()
            .find(|f| f.name == "[Gmail]/Trash")
            .unwrap();
        let at = trash
            .messages
            .iter()
            .position(|m| m.gm_msgid == 9_000_005)
            .unwrap();
        let mut back = trash.messages.remove(at);
        let whole = back.raw.len();
        (back.uid, back.size_listed) = (40, Some(whole as u64));
        back.raw.truncate(whole - 7);
        all_mail(state).push(back);
    });
    // and neither the inventory nor the copy that was proven is there any more
    destroy_copy_of(&case, 5);
    std::fs::remove_file(case.dir.path().join("inventory.sqlite")).unwrap();
    case.done("run");
    case.refused("1 messages brought earlier are no longer at the target");
}

/// Of two identical messages one left through `empty`, was put back and left again. With its copy it is accounted
/// for, under its new uid too. Without it, the copy that is left is the other one's: it does not count for the
/// first a second time, so the other one stays.
#[test]
fn one_copy_never_stands_for_the_one_that_left_and_the_one_that_stayed() {
    let Some(tools) = stalwart::server_tools("receipt_one_copy_twice") else {
        return;
    };
    for destroyed in [false, true] {
        left_put_back_and_left_again(&tools, destroyed);
    }
}

fn left_put_back_and_left_again(tools: &Tools, destroyed: bool) {
    let mut state = gmail_account();
    all_mail(&mut state).retain(|m| m.uid == 5);
    let first = all_mail(&mut state)[0].clone();
    let mut twin = first.clone();
    (twin.uid, twin.gm_msgid) = (40, 9_000_040);
    all_mail(&mut state).push(twin);
    let case = Case::new(tools, state, "");
    case.done("run");
    case.done("verify");
    assert_eq!((case.at_target(), case.listed().len()), (2, 2));
    let (status, said) = empty_with(&case, &["--limit", "1"]);
    assert_eq!(status, 0, "{said}");
    let uids = |case: &Case| -> Vec<u64> {
        case.fake
            .folder(ALL)
            .messages
            .iter()
            .map(|m| m.uid)
            .collect()
    };
    assert_eq!(uids(&case), [40], "{said}");

    // put back
    case.source(|s| {
        let mut again = first;
        again.uid = 50;
        all_mail(s).push(again);
    });
    if destroyed {
        destroy_copy_of(&case, 5);
    }
    case.done("run");
    if !destroyed {
        case.done("verify");
        assert_eq!(case.listed().len(), 2);
    }
    case.source(|s| all_mail(s).retain(|m| m.uid != 50));
    assert_eq!(case.at_target(), 2 - usize::from(destroyed));

    if !destroyed {
        case.done("verify");
        assert_eq!(case.listed().len(), 1);
        return;
    }
    case.refused("1 messages brought earlier are no longer at the target");
    let (status, said) = empty(&case);
    assert_ne!(status, 0, "{said}");
    assert_eq!(uids(&case), [40], "{said}");
}

/// A copy lost between the check and the removal keeps its own message at the source, though an identical one
/// has its copy at the target.
#[test]
fn an_identical_message_does_not_leave_on_the_others_copy() {
    let Some(tools) = stalwart::server_tools("receipt_twin_lost") else {
        return;
    };
    let mut state = gmail_account();
    all_mail(&mut state).retain(|m| m.uid == 5);
    let mut twin = all_mail(&mut state)[0].clone();
    (twin.uid, twin.gm_msgid) = (40, 9_000_040);
    all_mail(&mut state).push(twin);
    let case = Case::new(&tools, state, "");
    case.done("run");
    case.done("verify");
    destroy_copy_of(&case, 40);
    let (status, said) = empty(&case);
    assert_ne!(status, 0, "{said}");
    let left: Vec<u64> = case
        .fake
        .folder(ALL)
        .messages
        .iter()
        .map(|m| m.uid)
        .collect();
    assert_eq!(left, [40], "{said}");
}

/// The inventory and the journal together lost, or put back from before mail left: `empty` asks the target for
/// every portion anyway, and no new check can hand one copy to two messages of the source.
#[test]
fn old_or_lost_inventory_and_journal_lose_nothing() {
    let Some(tools) = stalwart::server_tools("receipt_both_old") else {
        return;
    };
    let mut state = gmail_account();
    let mut twin = all_mail(&mut state)[4].clone();
    (twin.uid, twin.gm_msgid) = (40, 9_000_040);
    all_mail(&mut state).push(twin);
    let case = Case::new(&tools, state, "");
    case.done("run");
    case.done("verify");
    let file = |name: &str| case.dir.path().join(name);
    let kept = ["inventory.sqlite", "inventory.sqlite.receipt.json"]
        .map(|name| (name, std::fs::read(file(name)).unwrap()));
    let put_back = || {
        for (name, bytes) in &kept {
            std::fs::write(file(name), bytes).unwrap();
        }
        let _ = std::fs::remove_file(file("inventory.sqlite.receipt.json.journal"));
    };
    // one of the two copies of the bank's message goes, so only one of the two may ever leave
    case.lose("bank");
    let whole = |when: &str| {
        let left = case
            .fake
            .folder(ALL)
            .messages
            .iter()
            .filter(|m| m.gm_msgid == 9_000_040 || m.uid == 5)
            .count();
        assert!(left >= 1, "{when}: both left the source with one copy here");
    };

    // the receipt from before the loss
    let (_, said) = empty(&case);
    whole(&said);

    // both lost: nothing is known to have arrived, so nothing is listed
    for name in [
        "inventory.sqlite",
        "inventory.sqlite.receipt.json",
        "inventory.sqlite.receipt.json.journal",
    ] {
        let _ = std::fs::remove_file(file(name));
    }
    let (_, said) = case.cmli("verify");
    assert!(
        case.receipt().is_none_or(|r| r.total() == 0),
        "nothing is on record: {said}"
    );
    let (_, said) = empty(&case);
    whole(&said);

    // both as they were before anything left
    put_back();
    let (_, said) = empty(&case);
    whole(&said);
    put_back();
    let (_, said) = case.cmli("verify");
    whole(&said);
    let (_, said) = empty(&case);
    whole(&said);
}

/// The source renumbers the folder while it is surveyed, and later while its messages are being read: nothing
/// is taken for another message, and nothing is brought twice.
#[test]
fn a_folder_renumbered_during_the_survey_or_the_run_brings_nothing_twice_or_wrong() {
    let Some(tools) = stalwart::server_tools("receipt_renumbered") else {
        return;
    };
    for during in ["the survey", "the run"] {
        let mut state = gmail_account();
        if during == "the survey" {
            state.renumber_at_fetch = Some((2, ALL.into()));
        } else {
            state.renumber_at_body = Some((1, ALL.into()));
        }
        let case = Case::new(&tools, state, "");
        let (status, said) = case.cmli("run");
        println!("{during}: {status}: {said}");
        {
            let now = case.fake.state.lock().unwrap();
            assert!(now.renumber_at_fetch.is_none() && now.renumber_at_body.is_none());
        }
        case.done("run");
        assert_eq!(case.at_target(), 7, "{during}");
        case.done("verify");
        let listed = case.listed();
        assert_eq!(listed.len(), 7, "{during}: {listed:?}");
        assert!(
            listed.iter().all(|m| m.1 == 2000 && m.2 > 100),
            "{during}: {listed:?}"
        );
    }
}

#[test]
fn a_message_the_source_lists_and_never_delivers_gives_no_receipt_and_is_named() {
    let Some(tools) = stalwart::server_tools("receipt_never") else {
        return;
    };
    let case = Case::new(&tools, gmail_account(), "");
    let uid = all_mail(&mut case.fake.state.lock().unwrap())[0].uid;
    case.done("run");
    case.done("verify");
    let at_target = case.at_target();
    // a new one that only the listing shows
    case.source(|s| {
        let mut late = msg(
            900,
            &[],
            mail(
                &[("Message-ID", "<late@example.org>"), ("Subject", "late")],
                "late",
            ),
        );
        late.gm_msgid = 9000;
        all_mail(s).push(late);
        s.fetch_never = Some(900);
    });
    assert_ne!(uid, 900);
    let (status, said) = case.cmli("run");
    assert_ne!(status, 0, "{said}");
    assert!(said.contains("(uid 900)"), "{said}");
    assert_eq!(case.at_target(), at_target);
    let (status, said) = case.cmli("verify");
    assert_ne!(status, 0, "{said}");
    assert!(said.contains("(uid 900)"), "{said}");
    assert!(case.receipt().is_none(), "{said}");
}

#[test]
fn the_receipt_after_a_limited_run_says_first_that_it_is_partial() {
    let Some(tools) = stalwart::server_tools("receipt_partial") else {
        return;
    };
    let case = Case::new(&tools, gmail_account(), "");
    let out = Command::new(env!("CARGO_BIN_EXE_cmli"))
        .args(["run", "--limit", "2", "--job"])
        .arg(&case.job)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let said = case.done("verify");
    let first = said.lines().next().unwrap();
    assert!(
        first.starts_with("PARTIAL receipt: 2 of 10 messages"),
        "{said}"
    );
    case.done("run");
    let said = case.done("verify");
    assert!(!said.contains("PARTIAL"), "{said}");
}

/// Source and target are one account of one real server, under two names the job cannot tell apart. The receipt
/// is as good as any; the empty folder made at the target is what tells.
#[test]
fn empty_refuses_a_real_mailbox_that_is_its_own_target() {
    let Some(t) = stalwart::server_tools("receipt_itself") else {
        return;
    };
    let server = Server::start(&t);
    let who = server.new_account();
    let raw = mail(
        &[("Message-ID", "<only@example.org>"), ("Subject", "x")],
        "only copy",
    );
    server.append(&who, "INBOX", "", "18-Mar-2024 13:00:00 +0000", &raw);
    let dir = TempDir::new("itself");
    let pw = dir.write("pw", &who.password);
    let job = |source: &str| {
        let text = format!(
            "[source]\nkind = \"imap\"\nurl = \"imap://{source}:{}\"\nuser = \"{}\"\npassword = \"file:{}\"\nallow_cleartext = true\n\n[target]\nurl = \"http://127.0.0.1:{}\"\nuser = \"{}\"\npassword = \"file:{}\"\naccount = \"{}\"\n\n[archive]\npath = \"{}\"\n",
            server.imap,
            who.user,
            pw.display(),
            server.http,
            who.user,
            pw.display(),
            who.user,
            dir.path().join("a.sqlite").display()
        );
        cmli::job::Job::parse(&text, "test")
    };
    let job = job("0.0.0.0").unwrap();
    let opts = || cmli::imap::Options {
        allow_cleartext: true,
        ..cmli::imap::Options::default()
    };
    let listed = cmli::verify::list_imap(&job, opts(), 0).unwrap();
    assert_eq!(listed.len(), 1);
    let login = cmll::Login::basic(
        &format!("http://127.0.0.1:{}", server.http),
        &who.user,
        cmll::Secret::new(&who.password),
    )
    .keep_origin();
    let client = cmll::Client::connect(&login).unwrap();
    let a = client.account(&who.user).unwrap();
    let ids = client
        .ids(&a, "Email", cmll::Value::Null, cmll::Value::Null)
        .unwrap();
    let got = client.get(&a, "Email", &ids, &["id", "blobId"]).unwrap();
    let blob = got.list[0]["blobId"].as_str().unwrap().to_owned();
    let digest = cmll::mail::digests(&client, &a, std::slice::from_ref(&blob)).unwrap()[&blob];
    let place = |url: &str| cmli::receipt::Place {
        url: url.to_owned(),
        who: who.user.clone(),
        act_as: None,
    };
    let receipt = Receipt {
        version: cmli::receipt::VERSION,
        created: cmli::receipt::now(),
        source: place(job.source.url.as_deref().unwrap()),
        target: place(&job.target().unwrap().url),
        folders: vec![cmli::receipt::Folder {
            name: listed[0].folder.clone(),
            uidvalidity: listed[0].uidvalidity,
            messages: vec![(listed[0].uid, listed[0].size)],
            gm_msgids: Default::default(),
            arrived: [(
                listed[0].uid,
                cmli::receipt::Arrived {
                    account: who.user.clone(),
                    blob,
                    sha256: digest.iter().map(|b| format!("{b:02x}")).collect(),
                },
            )]
            .into(),
        }],
        target_limit: None,
        too_large: 0,
        listed: 0,
        stays: Default::default(),
        fingerprint: Some(job.fingerprint().unwrap()),
    };
    receipt.write(&job.receipt_path().unwrap()).unwrap();
    let phrase = cmli::empty::plan(
        &job,
        cmli::empty::Mode::Delete,
        None,
        opts(),
        cmli::receipt::now(),
    )
    .unwrap()
    .phrase;
    let err = cmli::empty::run(
        &job,
        cmli::empty::Mode::Delete,
        None,
        Some(&phrase),
        opts(),
        &mut Vec::new(),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("one mailbox under two names"), "{err}");
    let folders = server.read(&who);
    assert_eq!(folders["INBOX"].len(), 1, "the only copy is still there");
    assert!(
        !folders.keys().any(|f| f.contains("one-mailbox")),
        "{:?}",
        folders.keys()
    );
}

/// `empty` wrote down that it was about to move a portion and the connection dropped. A copy the owner then
/// deletes at the target belongs to a mail that never left: it stays at the source and stops nothing else.
/// One that did leave is still asked for.
#[test]
fn a_mail_that_never_left_does_not_stop_the_receipt_after_empty_broke_off() {
    let Some(tools) = stalwart::server_tools("receipt_never_left") else {
        return;
    };
    for (moved, marked) in [(false, false), (false, true), (true, false)] {
        let case = Case::new(&tools, gmail_account(), "");
        case.done("run");
        case.done("verify");
        let all = case.listed().len();
        // the first portion is one message, the canary; the connection drops at the second
        case.source(|s| {
            let cut = Some(s.moves + 2);
            if moved {
                s.cut_after_move = cut;
            } else {
                s.cut_before_move = cut;
            }
        });
        let (status, said) = empty(&case);
        assert_ne!(status, 0, "{said}");
        let mut uid = 0;
        case.source(|s| {
            (s.cut_after_move, s.cut_before_move) = (None, None);
            let cut = s.changes.iter().rfind(|c| c.starts_with("MOVE ")).unwrap();
            let set = cut.split(' ').next_back().unwrap();
            uid = set.split([',', ':']).next().unwrap().parse().unwrap();
        });
        let mark = |on: bool| {
            case.source(|s| {
                for m in all_mail(s) {
                    if m.uid == u64::from(uid) {
                        m.flags.retain(|f| f != "\\Deleted");
                        if on {
                            m.flags.push("\\Deleted".into());
                        }
                    }
                }
            });
        };
        let what = format!("moved {moved}, marked {marked}");
        if marked {
            // as a server without MOVE leaves it between marking and removing; with its copy there, nothing is
            // missing
            mark(true);
            let (status, said) = case.cmli("verify");
            assert_eq!(status, 0, "{what}, copy there: {said}");
        }
        // the owner deletes the copy of that mail of the portion
        destroy_copy_of(&case, uid);
        case.cmli("run");
        let (status, said) = case.cmli("verify");
        // `empty` announced it and its mark may be `empty`'s: it is on its way out, so the copy is asked for
        if moved || marked {
            assert_eq!(status, 3, "{what}: {said}");
            assert!(said.contains("no longer at the target"), "{what}: {said}");
            assert!(case.receipt().is_none(), "{what}: {said}");
            if moved {
                continue;
            }
            mark(false);
        }
        let (status, said) = case.cmli("verify");
        assert_eq!(status, 0, "{what}: {said}");
        // all but the canary, which has left, and the one without a copy, which stays
        assert_eq!(case.listed().len(), all - 2, "{what}: {said}");
    }
}

/// The owner's own `\Deleted` mark on a mail `empty` never announced: that mail stays at the source, and that its
/// copy is gone from the target holds nothing else up.
#[test]
fn a_mail_the_owner_marked_deleted_does_not_stop_the_receipt() {
    let Some(tools) = stalwart::server_tools("receipt_owner_marked") else {
        return;
    };
    let case = Case::new(&tools, gmail_account(), "");
    case.done("run");
    case.done("verify");
    let all = case.listed().len();
    let mut uid = 0;
    case.source(|s| {
        let m = &mut all_mail(s)[0];
        m.flags.push("\\Deleted".into());
        uid = u32::try_from(m.uid).unwrap();
    });
    destroy_copy_of(&case, uid);
    case.done("verify");
    assert_eq!(case.listed().len(), all - 1);
}
