// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! What goes wrong between reading an account and moving its mail: other ids after conversations join, mail
//! that moved or arrived since the plan was shown, journals with a changed end, mail in no folder, a target
//! folder that goes away, and a source whose flags changed.

use crate::fake_jmap;
use crate::stalwart::{self, Server, Tools};
use crate::support::TempDir;
use cmli::inventory::Store;
use cmli::jmap::Client;
use cmli::job::Job;
use cmli::place::{self, Done, Options};
use cmli::secret::SecretRef;
use cmli::survey;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

fn client(url: &str, user: &str, password: &str, dir: &TempDir) -> Client {
    let secret = dir.write("probe.pw", password);
    Client::connect(url, user, &SecretRef::File(secret).resolve().unwrap(), user).unwrap()
}

/// A job that files the account `user` at `url` into itself from the given folders.
fn job(dir: &TempDir, url: &str, user: &str, password: &str, to: &str, from: &[&str]) -> Job {
    let (local, domain) = user.split_once('@').unwrap();
    let password = dir.write("job.pw", password);
    let table = dir.write(
        &format!("{to}.toml"),
        format!("version = 1\ncomplete = true\nunmatched = \"{local}+{to}@{domain}\"\n"),
    );
    let path = dir.write(
        &format!("job-{to}.toml"),
        format!(
            "[source]\nkind = \"jmap\"\nurl = \"{url}\"\nuser = \"{user}\"\npassword = \"file:{}\"\naccount = \"{user}\"\n[inventory]\npath = \"{}\"\n[sorting]\ntable = \"{}\"\naddresses = [\"{user}\"]\n[place]\nfrom = {from:?}\n",
            password.display(),
            dir.path().join("inventory.sqlite").display(),
            table.display()
        ),
    );
    Job::load(&path).unwrap()
}

fn phrase(text: &str) -> String {
    text.split("--confirm \"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_else(|| panic!("the plan names its phrase: {text}"))
        .to_owned()
}

fn place_run(job: &Job, confirm: Option<&str>) -> (cmli::error::Result<Option<Done>>, String) {
    let mut out = Vec::new();
    let done = place::run(job, confirm, Options::default(), &mut out);
    (done, String::from_utf8_lossy(&out).into_owned())
}

/// Shows the plan and carries it out.
fn placed(job: &Job) -> Done {
    let (done, shown) = place_run(job, None);
    done.unwrap_or_else(|e| panic!("{e}\n{shown}"));
    let (done, text) = place_run(job, Some(&phrase(&shown)));
    done.unwrap_or_else(|e| panic!("{e}\n{text}")).unwrap()
}

fn undone(job: &Job) -> (Done, String) {
    let journal = place::default_journal(job).unwrap();
    let mut out = Vec::new();
    place::undo(job, &journal, None, Options::default(), &mut out).unwrap();
    let phrase = phrase(&String::from_utf8_lossy(&out));
    let mut out = Vec::new();
    let done = place::undo(job, &journal, Some(&phrase), Options::default(), &mut out);
    let text = String::from_utf8_lossy(&out).into_owned();
    (
        done.unwrap_or_else(|e| panic!("{e}\n{text}")).unwrap(),
        text,
    )
}

/// Every message by its Message-ID with the folders it is in.
fn places(client: &Client) -> BTreeMap<String, String> {
    let paths = cmli::account::paths(&client.mailboxes().unwrap());
    let ids = client.email_ids().unwrap();
    let (_, list) = client
        .emails_by_id(&ids, &["messageId", "mailboxIds"])
        .unwrap();
    list.iter()
        .map(|e| {
            let mut folders: Vec<String> = e["mailboxIds"]
                .as_object()
                .unwrap()
                .keys()
                .map(|id| paths[id].join("/"))
                .collect();
            folders.sort();
            (
                e["messageId"][0].as_str().unwrap().to_owned(),
                folders.join("+"),
            )
        })
        .collect()
}

fn count(client: &Client) -> BTreeMap<String, usize> {
    let mut n = BTreeMap::new();
    for folder in places(client).into_values() {
        *n.entry(folder).or_default() += 1;
    }
    n
}

fn message(id: &str, subject: &str, references: &str) -> Vec<u8> {
    let references = if references.is_empty() {
        String::new()
    } else {
        format!("References: {references}\r\n")
    };
    format!(
        "Message-ID: <{id}>\r\nFrom: a@example.org\r\nSubject: {subject}\r\n{references}Date: Wed, 15 Jan 2020 10:00:00 +0000\r\n\r\nbody of {id}\r\n"
    )
    .into_bytes()
}

fn put(server: &Server, folder: &str, messages: &[Vec<u8>]) {
    let all: Vec<_> = messages
        .iter()
        .map(|m| {
            (
                folder.to_owned(),
                String::new(),
                "15-Jan-2020 10:00:00 +0000".to_owned(),
                m.clone(),
            )
        })
        .collect();
    server.append_all(&server.new_account(), &all);
}

#[test]
fn a_reply_that_joins_two_conversations_loses_no_message_to_place_or_undo() {
    let Some(tools) =
        stalwart::tools("a_reply_that_joins_two_conversations_loses_no_message_to_place_or_undo")
    else {
        return;
    };
    for before_place in [true, false] {
        joined(&tools, before_place);
    }
}

fn joined(tools: &Tools, before_place: bool) {
    let server = Server::start(tools);
    let dir = TempDir::new("joined");
    let new = server.new_account();
    let own = client(&server.http_url(), &new.user, &new.password, &dir);
    // two conversations about one thing that do not know of each other, and a message alone
    let mut all = vec![
        message("a0@example.org", "topic", ""),
        message("a1@example.org", "Re: topic", "<a0@example.org>"),
        message("alone@example.org", "other", ""),
        message("c0@example.org", "topic", ""),
    ];
    for i in 1..6 {
        all.push(message(
            &format!("c{i}@example.org"),
            "Re: topic",
            "<c0@example.org>",
        ));
    }
    put(&server, "INBOX", &all);
    let start = places(&own);
    let join = || {
        let reply = message(
            "reply@example.org",
            "Re: topic",
            "<a1@example.org> <c5@example.org>",
        );
        put(&server, "Later", &[reply]);
        // the server joins the conversations after it has taken the message
        std::thread::sleep(std::time::Duration::from_secs(3));
    };
    let url = server.http_url();
    let job = job(&dir, &url, &new.user, &new.password, "rest", &["INBOX"]);
    let (_, shown) = place_run(&job, None);
    if before_place {
        join();
    }
    let (done, text) = place_run(&job, Some(&phrase(&shown)));
    let done = done.unwrap_or_else(|e| panic!("{e}\n{text}")).unwrap();
    assert_eq!((done.moved, done.gone), (9, 0), "{text}");
    if !before_place {
        join();
    }
    let (done, text) = undone(&job);
    assert_eq!((done.moved, done.gone), (9, 0), "{text}");
    let mut back = places(&own);
    back.remove("reply@example.org");
    assert_eq!(back, start, "{text}");
}

#[test]
fn the_phrase_holds_for_new_mail_and_not_for_another_table() {
    let Some(tools) = stalwart::tools("the_phrase_holds_for_new_mail_and_not_for_another_table")
    else {
        return;
    };
    let server = Server::start(&tools);
    let dir = TempDir::new("phrase");
    let new = server.new_account();
    let own = client(&server.http_url(), &new.user, &new.password, &dir);
    let old: Vec<_> = (0..3)
        .map(|i| message(&format!("o{i}@example.org"), "s", ""))
        .collect();
    put(&server, "Old", &old);
    let url = server.http_url();
    let job = job(&dir, &url, &new.user, &new.password, "rest", &["Old"]);
    let (_, shown) = place_run(&job, None);
    // one is taken out of the folder, another arrives there
    server.move_first(&new, "Old", "INBOX");
    put(&server, "Old", &[message("late@example.org", "s", "")]);
    let (done, text) = place_run(&job, Some(&phrase(&shown)));
    assert_eq!(done.unwrap().unwrap().moved, 3, "{text}");
    let at = places(&own);
    assert_eq!(at["o0@example.org"], "Inbox", "{at:?}");
    assert_ne!(at["late@example.org"], "Old", "{at:?}");
    // another table is another phrase
    let other = self::job(&dir, &url, &new.user, &new.password, "other", &["Old"]);
    assert_ne!(phrase(&place_run(&other, None).1), phrase(&shown));
}

#[test]
fn a_journal_without_its_last_newline_and_a_move_after_an_undo() {
    let Some(tools) =
        stalwart::tools("a_journal_without_its_last_newline_and_a_move_after_an_undo")
    else {
        return;
    };
    let server = Server::start(&tools);
    let dir = TempDir::new("ends");
    let new = server.new_account();
    let own = client(&server.http_url(), &new.user, &new.password, &dir);
    let all: Vec<_> = (0..5)
        .map(|i| message(&format!("m{i}@example.org"), "s", ""))
        .collect();
    put(&server, "INBOX", &all);
    own.create_mailbox("shops", None, None).unwrap();
    own.create_mailbox("other", None, None).unwrap();
    let url = server.http_url();
    let from = ["INBOX", "shops", "other"];
    let shops = job(&dir, &url, &new.user, &new.password, "shops", &from);
    assert_eq!(placed(&shops).moved, 5);
    let journal = place::default_journal(&shops).unwrap();
    let mut bytes = std::fs::read(&journal).unwrap();
    assert_eq!(bytes.pop(), Some(b'\n'));
    std::fs::write(&journal, bytes).unwrap();
    let (done, text) = undone(&shops);
    assert_eq!(done.moved, 5, "{text}");

    // by hand into the folder the undone run had used, then placed elsewhere
    server.move_first(&new, "INBOX", "shops");
    let before = places(&own);
    let other = job(&dir, &url, &new.user, &new.password, "other", &from);
    assert_eq!(placed(&other).moved, 5);
    let (done, text) = undone(&other);
    assert_eq!(done.moved, 5, "{text}");
    assert_eq!(places(&own), before, "{text}");
    assert_eq!(count(&own)["shops"], 1);
}

#[test]
fn what_the_owner_puts_back_stays_also_after_a_run_that_was_cut_off() {
    let Some(tools) =
        stalwart::tools("what_the_owner_puts_back_stays_also_after_a_run_that_was_cut_off")
    else {
        return;
    };
    let server = Server::start(&tools);
    let dir = TempDir::new("back");
    let new = server.new_account();
    let own = client(&server.http_url(), &new.user, &new.password, &dir);
    let all: Vec<_> = (0..3)
        .map(|i| message(&format!("b{i}@example.org"), "s", ""))
        .collect();
    put(&server, "INBOX", &all);
    own.create_mailbox("shops", None, None).unwrap();
    let url = server.http_url();
    let job = job(
        &dir,
        &url,
        &new.user,
        &new.password,
        "shops",
        &["INBOX", "shops"],
    );
    assert_eq!(placed(&job).moved, 3);
    // cut off before the line that says the batch is done
    let journal = place::default_journal(&job).unwrap();
    let text = std::fs::read_to_string(&journal).unwrap();
    let kept: String = text
        .split_inclusive('\n')
        .filter(|line| !line.starts_with("{\"moved\""))
        .collect();
    assert_ne!(kept, text);
    std::fs::write(&journal, kept).unwrap();
    assert_eq!(placed(&job).moved, 0);

    server.move_first(&new, "shops", "INBOX");
    let shown = place_run(&job, None).1;
    let (done, text) = place_run(&job, Some(&phrase(&shown)));
    let done = done.unwrap().unwrap();
    assert_eq!((done.moved, done.put_back), (0, 1), "{text}");
    assert_eq!(count(&own)["Inbox"], 1, "{text}");
    // a way back ends the chain: everything moves again
    undone(&job);
    assert_eq!(placed(&job).moved, 3);
}

/// A small account in memory: folders, and emails with the folders they are in.
#[derive(Default)]
struct Account {
    folders: Vec<(String, String)>,
    emails: BTreeMap<String, Vec<String>>,
    /// The folder that is made goes away again as soon as mail is put into it.
    takes_folders_away: bool,
}

impl Account {
    fn answer(&mut self, method: &str, args: &Value) -> Value {
        match method {
            "Mailbox/get" => {
                let list: Vec<Value> = self
                    .folders
                    .iter()
                    .map(|(id, name)| json!({"id": id, "name": name}))
                    .collect();
                json!({ "list": list })
            }
            "Mailbox/set" => {
                let name = args["create"]["new"]["name"].as_str().unwrap().to_owned();
                let id = format!("f{}", self.folders.len() + 1);
                self.folders.push((id.clone(), name));
                json!({"created": {"new": {"id": id}}})
            }
            "Email/query" => {
                let ids: Vec<&String> = match args.get("anchor") {
                    Some(_) => Vec::new(),
                    None => self.emails.keys().collect(),
                };
                json!({ "ids": ids })
            }
            "Email/changes" => json!({"newState": "1", "hasMoreChanges": false}),
            "Email/get" => {
                let list: Vec<Value> = args["ids"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(|id| {
                        let id = id.as_str()?;
                        let within: serde_json::Map<String, Value> = self
                            .emails
                            .get(id)?
                            .iter()
                            .map(|f| (f.clone(), Value::Bool(true)))
                            .collect();
                        Some(json!({
                            "id": id, "blobId": format!("blob-{id}"), "mailboxIds": within, "keywords": {},
                            "size": 100, "receivedAt": "2020-01-15T10:00:00Z",
                            "header:from:asRaw:all": [" a@example.org"],
                        }))
                    })
                    .collect();
                json!({"state": "1", "list": list})
            }
            "Email/set" => {
                let mut updated = serde_json::Map::new();
                for (id, change) in args["update"].as_object().unwrap() {
                    let within = change["mailboxIds"].as_object().unwrap().keys().cloned();
                    self.emails.insert(id.clone(), within.collect());
                    updated.insert(id.clone(), Value::Null);
                }
                if self.takes_folders_away {
                    self.folders.pop();
                }
                json!({ "updated": updated })
            }
            other => panic!("not expected: {other}"),
        }
    }
}

fn faked(account: Account) -> (fake_jmap::Fake, Arc<Mutex<Account>>) {
    let account = Arc::new(Mutex::new(account));
    let seen = account.clone();
    let fake = fake_jmap::start(
        &["me@example.org".to_owned()],
        Box::new(move |calls| {
            let mut account = seen.lock().unwrap();
            Ok(calls
                .iter()
                .map(|c| {
                    let method = c[0].as_str().unwrap();
                    json!([method, account.answer(method, &c[1]), c[2]])
                })
                .collect())
        }),
    );
    (fake, account)
}

fn one_message(folders: &[&str]) -> Account {
    Account {
        folders: vec![("f1".into(), "Old".into())],
        emails: [(
            "e1".to_owned(),
            folders.iter().map(|f| (*f).to_owned()).collect(),
        )]
        .into(),
        takes_folders_away: false,
    }
}

#[test]
fn a_message_in_no_folder_is_listed_and_put_where_the_table_says() {
    let (fake, account) = faked(one_message(&[]));
    let dir = TempDir::new("no-folder");
    let job = job(&dir, &fake.url, "me@example.org", "x", "rest", &["Old"]);
    let survey = survey::run(&job).unwrap();
    assert!(
        survey
            .notes
            .iter()
            .any(|n| n.contains("1 messages are in no folder")),
        "{:?}",
        survey.notes
    );
    assert_eq!(placed(&job).moved, 1);
    assert_eq!(account.lock().unwrap().emails["e1"], ["f2"]);
}

#[test]
fn a_target_folder_that_goes_away_fails_the_run() {
    let mut one = one_message(&["f1"]);
    one.takes_folders_away = true;
    let (fake, _) = faked(one);
    let dir = TempDir::new("folder-away");
    let job = job(&dir, &fake.url, "me@example.org", "x", "rest", &["Old"]);
    let (_, shown) = place_run(&job, None);
    let (done, text) = place_run(&job, Some(&phrase(&shown)));
    let e = done.expect_err(&text).to_string();
    assert!(e.contains("not in a folder"), "{e}");
}

#[test]
fn display_names_are_filled_into_an_inventory_from_before() {
    let mut account = one_message(&["f1"]);
    account.emails.insert("e2".into(), vec!["f1".into()]);
    let (fake, _) = faked(account);
    let dir = TempDir::new("names");
    let job = job(&dir, &fake.url, "me@example.org", "x", "rest", &["Old"]);
    survey::run(&job).unwrap();
    let inventory = dir.path().join("inventory.sqlite");
    let unnamed = |path: &Path| -> i64 {
        Store::open_existing(path)
            .unwrap()
            .db()
            .query_row(
                "SELECT COUNT(*) FROM messages WHERE from_name IS NULL",
                [],
                |r| r.get(0),
            )
            .unwrap()
    };
    Store::open_existing_rw(&inventory)
        .unwrap()
        .db()
        .execute("UPDATE messages SET from_name = NULL", [])
        .unwrap();
    assert_eq!(unnamed(&inventory), 2);
    survey::run(&job).unwrap();
    assert_eq!(unnamed(&inventory), 0);
}

/// A listing whose anchor the server denies must end.
#[test]
fn a_server_that_denies_its_own_anchor_ends_the_listing() {
    let fake = fake_jmap::start(
        &["me@example.org".to_owned()],
        Box::new(|calls| {
            let next = match calls[0][1]["anchor"].as_str() {
                None => json!(["Email/query", {"ids": ["w"]}, "q"]),
                Some("w") => json!(["Email/query", {"ids": ["x"]}, "q"]),
                Some(_) => json!(["error", {"type": "anchorNotFound"}, "q"]),
            };
            Ok(vec![next])
        }),
    );
    let dir = TempDir::new("anchor");
    let client = client(&fake.url, "me@example.org", "x", &dir);
    assert!(client.email_ids().is_err());
}

#[test]
fn flags_changed_at_an_imap_source_are_read_again() {
    let Some(tools) = stalwart::tools("flags_changed_at_an_imap_source_are_read_again") else {
        return;
    };
    let server = Server::start(&tools);
    let dir = TempDir::new("flags");
    let new = server.new_account();
    put(&server, "Mail", &[message("f@example.org", "s", "")]);
    let password = dir.write("imap.pw", &new.password);
    let inventory: PathBuf = dir.path().join("inventory.sqlite");
    let path = dir.write(
        "job.toml",
        format!(
            "[source]\nkind = \"imap\"\nurl = \"{}\"\nuser = \"{}\"\npassword = \"file:{}\"\nallow_cleartext = true\n[inventory]\npath = \"{}\"\n",
            server.imap_url(),
            new.user,
            password.display(),
            inventory.display()
        ),
    );
    let job = Job::load(&path).unwrap();
    let flags = || -> String {
        Store::open_existing(&inventory)
            .unwrap()
            .db()
            .query_row("SELECT flags FROM messages", [], |r| r.get(0))
            .unwrap()
    };
    survey::run(&job).unwrap();
    assert!(!flags().contains("\\Flagged"), "{}", flags());
    // the server numbers its changes: the next survey asks only for what changed after this one
    let numbered = || -> i64 {
        Store::open_existing(&inventory)
            .unwrap()
            .db()
            .query_row("SELECT modseq FROM folders WHERE name = 'Mail'", [], |r| {
                r.get(0)
            })
            .unwrap()
    };
    let first = numbered();
    assert!(first > 0);
    server.flag_first(&new, "Mail", "\\Flagged \\Answered");
    survey::run(&job).unwrap();
    assert!(
        flags().contains("\\Flagged") && flags().contains("\\Answered"),
        "{}",
        flags()
    );
    assert!(numbered() > first);

    // removed at the source, from a folder that stays: it leaves the inventory
    put(&server, "Mail", &[message("g@example.org", "s", "")]);
    survey::run(&job).unwrap();
    let ids = || -> Vec<String> {
        let store = Store::open_existing(&inventory).unwrap();
        let mut st = store
            .db()
            .prepare("SELECT message_id FROM messages ORDER BY uid")
            .unwrap();
        let rows = st.query_map([], |r| r.get(0)).unwrap();
        rows.map(|r| r.unwrap()).collect()
    };
    assert_eq!(ids(), ["f@example.org", "g@example.org"]);
    server.expunge_first(&new, "Mail");
    survey::run(&job).unwrap();
    assert_eq!(ids(), ["g@example.org"]);
}
