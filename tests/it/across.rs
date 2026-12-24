// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! `place` into the accounts of a team, against the real mail server: one login, a personal account and two
//! team accounts.

use crate::stalwart::{self, Server, TEAMS, Tools};
use crate::support::TempDir;
use cmli::inventory::Store;
use cmli::jmap::{Client, CopyRequest};
use cmli::job::Job;
use cmli::place::{self, Done, Options};
use cmli::secret::SecretRef;
use cmli::sorting::{self, Table};
use cmli::survey;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

fn name(local: &str) -> String {
    format!("{local}@{}", stalwart::DOMAIN)
}

fn client(server: &Server, dir: &TempDir, account: &str) -> Client {
    let new = server.new_account();
    let secret = dir.write("probe.pw", &new.password);
    Client::connect(
        &server.http_url(),
        &new.user,
        &SecretRef::File(secret).resolve().unwrap(),
        account,
    )
    .unwrap_or_else(|e| panic!("{e}\n{}", server.log_tail()))
}

/// One email as it lies on the server.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Lying {
    account: String,
    folder: String,
    message_id: String,
    keywords: Vec<String>,
    received: String,
    sha256: Vec<u8>,
}

fn everything(own: &Client) -> Vec<Lying> {
    let mut all = Vec::new();
    for local in std::iter::once("new").chain(TEAMS) {
        let client = own.for_account(&name(local)).unwrap();
        let paths = cmli::account::paths(&client.mailboxes().unwrap());
        let ids = client.email_ids().unwrap();
        for chunk in ids.chunks(client.batch()) {
            let (_, list) = client
                .emails_by_id(
                    chunk,
                    &[
                        "blobId",
                        "keywords",
                        "receivedAt",
                        "mailboxIds",
                        "messageId",
                    ],
                )
                .unwrap();
            let blobs: Vec<String> = list
                .iter()
                .map(|e| e["blobId"].as_str().unwrap().to_owned())
                .collect();
            let sums = client.digests(&blobs).unwrap();
            for e in &list {
                let mut folders: Vec<String> = e["mailboxIds"]
                    .as_object()
                    .unwrap()
                    .keys()
                    .map(|id| paths[id].join("/"))
                    .collect();
                folders.sort();
                all.push(Lying {
                    account: local.to_owned(),
                    folder: folders.join("+"),
                    message_id: e["messageId"][0].as_str().unwrap().to_owned(),
                    keywords: e["keywords"].as_object().unwrap().keys().cloned().collect(),
                    received: e["receivedAt"].as_str().unwrap().to_owned(),
                    sha256: sums[e["blobId"].as_str().unwrap()].to_vec(),
                });
            }
        }
    }
    all.sort();
    all
}

/// What a message is, wherever it lies.
fn content(all: &[Lying]) -> BTreeSet<(String, Vec<String>, String, Vec<u8>)> {
    all.iter()
        .map(|l| {
            (
                l.message_id.clone(),
                l.keywords.clone(),
                l.received.clone(),
                l.sha256.clone(),
            )
        })
        .collect()
}

fn counts(all: &[Lying]) -> BTreeMap<(&str, &str), usize> {
    let mut n = BTreeMap::new();
    for l in all {
        *n.entry((l.account.as_str(), l.folder.as_str()))
            .or_default() += 1;
    }
    n
}

fn mail(n: usize, sender: &str, extra: &str) -> Vec<u8> {
    format!(
        "Message-ID: <m{n}@example.org>\r\nFrom: {sender}\r\nTo: {}\r\nSubject: note {n}\r\n{extra}Date: Wed, 15 Jan 2020 10:00:00 +0000\r\n\r\nbody {n}\r\n",
        name("new")
    )
    .into_bytes()
}

/// `(folder, sender, extra header, how many)`.
type Lot = (&'static str, &'static str, &'static str, usize);

fn fill(server: &Server, lots: &[Lot]) {
    let mut n = 0;
    let mut messages = Vec::new();
    for (folder, sender, extra, many) in lots {
        for i in 0..*many {
            let sender = sender.replace('#', &i.to_string());
            let flags = ["\\Seen", "", "\\Seen \\Flagged"][n % 3];
            messages.push((
                (*folder).to_owned(),
                flags.to_owned(),
                format!("{:02}-Jan-2020 10:00:{:02} +0000", 1 + n % 28, n % 60),
                mail(n, &sender, extra),
            ));
            n += 1;
        }
    }
    server.append_all(&server.new_account(), &messages);
}

fn table() -> String {
    format!(
        r#"version = 1
complete = true
unmatched = "{new}+rest@{d}"
[services]
ebay = ["ebay.test"]
amazon = ["amazon.test"]
chirp = ["chirp.test"]
[groups]
shop = ["ebay", "amazon"]
social = ["chirp"]
[[row]]
name = "drafts"
role = "drafts"
when = {{ label = "wip" }}
[[row]]
name = "sent"
role = "sent"
when = {{ sent = true }}
[[row]]
name = "lists"
to = "social+lists@{d}"
when = {{ list_id = "*.lists.example.org" }}
[[row]]
name = "shops"
to = "shops+{{service}}@{d}"
when = {{ group = "shop" }}
[[row]]
name = "social"
to = "social+{{service}}@{d}"
when = {{ group = "social" }}
[[row]]
name = "people"
to = "{new}+people@{d}"
when = {{ from_domain = "friends.example.net", bulk = false, list_unsubscribe = false, not = {{ from = ["info@*", "noreply@*"] }} }}
[[row]]
name = "services"
to = "{new}+{{service}}@{d}"
"#,
        new = "new",
        d = stalwart::DOMAIN
    )
}

/// The job of `new`, filing into itself and both team accounts.
fn job_file(dir: &TempDir, server: &Server, inventory: &str) -> PathBuf {
    job_moving(dir, server, inventory, &["Import"])
}

fn job_moving(dir: &TempDir, server: &Server, inventory: &str, from: &[&str]) -> PathBuf {
    let new = server.new_account();
    let password = dir.write("new.pw", &new.password);
    let table = dir.write("table.toml", table());
    let accounts: String = std::iter::once("new")
        .chain(TEAMS)
        .map(|a| {
            format!(
                "[[sorting.account]]\naccount = \"{0}\"\naddresses = [\"{0}\"]\n",
                name(a)
            )
        })
        .collect();
    dir.write(
        &format!("{inventory}.toml"),
        format!(
            "[source]\nkind = \"jmap\"\nurl = \"{}\"\nuser = \"{}\"\npassword = \"file:{}\"\naccount = \"{}\"\n\n[inventory]\npath = \"{}\"\n\n[sorting]\ntable = \"{}\"\nrare = {{ below = 5, name = \"various\" }}\n{accounts}\n[place]\nfrom = {from:?}\n",
            server.http_url(),
            new.user,
            password.display(),
            new.user,
            dir.path().join(format!("{inventory}.sqlite")).display(),
            table.display(),
        ),
    )
}

fn survey_and_sort(path: &Path) -> (survey::Survey, sorting::SortReport) {
    let job = Job::load(path).unwrap();
    let survey = survey::run(&job).unwrap();
    let table = Table::for_job(job.sorting().unwrap()).unwrap();
    let mut store = Store::open_existing_rw(job.inventory_path().unwrap()).unwrap();
    let report = sorting::record(&mut store, &table, &job.sort_limits()).unwrap();
    (survey, report)
}

fn phrase(text: &str) -> String {
    text.split("--confirm \"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_else(|| panic!("the plan names its phrase: {text}"))
        .to_owned()
}

/// Runs `place` (or with a journal, its way back), stopping at the `stop`th point where it can be cut off.
/// Returns what was done, the text, and whether the stop was reached.
fn carry(
    path: &Path,
    undo: bool,
    confirm: Option<&str>,
    batch: Option<usize>,
    stop: usize,
) -> (cmli::error::Result<Option<Done>>, String, bool) {
    let job = Job::load(path).unwrap();
    let mut seen = 0;
    let mut hit = false;
    let mut step = |_: &str| {
        seen += 1;
        if seen == stop {
            hit = true;
            return Err(cmli::error::Error::Io("interrupted".into()));
        }
        Ok(())
    };
    let options = Options {
        batch,
        after_batch: None,
        step: Some(&mut step),
    };
    let mut out = Vec::new();
    let done = if undo {
        let journal = place::default_journal(&job).unwrap();
        place::undo(&job, &journal, confirm, options, &mut out)
    } else {
        place::run(&job, confirm, options, &mut out)
    };
    (done, String::from_utf8_lossy(&out).into_owned(), hit)
}

fn plan(path: &Path, undo: bool) -> String {
    let (done, text, _) = carry(path, undo, None, None, 0);
    assert!(done.unwrap().is_none(), "{text}");
    phrase(&text)
}

const LOTS: &[Lot] = &[
    ("Wip", "new@example.test", "", 10),
    ("Sent Items", "new@example.test", "", 20),
    (
        "News",
        "digest@news.test",
        "List-Id: <one.lists.example.org>\r\n",
        20,
    ),
    ("Shops", "orders@ebay.test", "", 40),
    ("Shops", "orders@amazon.test", "", 30),
    ("News", "ping@chirp.test", "", 30),
    ("INBOX", "friend#@friends.example.net", "", 50),
    ("INBOX", "info@friends.example.net", "", 10),
    ("INBOX", "bill@frequent.test", "", 60),
    ("INBOX", "once@rare#.test", "", 30),
];

#[test]
fn three_hundred_messages_are_filed_into_three_accounts_and_come_back() {
    let Some(tools) =
        stalwart::tools("three_hundred_messages_are_filed_into_three_accounts_and_come_back")
    else {
        return;
    };
    run_three_hundred(&tools);
}

fn run_three_hundred(tools: &Tools) {
    let server = Server::start(tools);
    let dir = TempDir::new("across");
    let own = client(&server, &dir, &name("new"));
    fill(&server, LOTS);

    let before = everything(&own);
    assert_eq!(before.len(), 300);

    let job = job_moving(
        &dir,
        &server,
        "first",
        &["Wip", "Sent Items", "News", "Shops", "INBOX"],
    );
    let (_, sorted) = survey_and_sort(&job);
    let rare = sorted.rare.unwrap();
    assert_eq!((rare.services, rare.messages), (30, 30));
    let ungrouped: Vec<&str> = sorted.ungrouped.iter().map(|u| u.0.as_str()).collect();
    assert_eq!(
        ungrouped[..2],
        ["example", "frequent"],
        "{:?}",
        sorted.ungrouped
    );

    // one message is in the team account already, where it would be put
    let shops = own.for_account(&name("shops")).unwrap();
    let ebay = shops.create_mailbox("ebay", None, None).unwrap();
    let held = held_already(&own, &shops, &ebay);

    let (done, text, _) = carry(&job, false, None, None, 0);
    assert!(done.unwrap().is_none());
    eprintln!("{text}");
    assert_eq!(everything(&own).len(), 301, "a plan changes nothing");
    let (done, text, _) = carry(&job, false, Some(&phrase(&text)), None, 0);
    let done = done.unwrap().unwrap_or_else(|| panic!("{text}"));
    eprintln!("{text}\n{done:?}");
    let after = everything(&own);
    let expected: BTreeMap<(&str, &str), usize> = [
        (("new", "Drafts"), 10),
        (("new", "Sent Items"), 20),
        (("new", "example"), 10),
        (("new", "frequent"), 60),
        (("new", "people"), 50),
        (("new", "various"), 30),
        (("shops", "amazon"), 30),
        (("shops", "ebay"), 40),
        (("social", "chirp"), 30),
        (("social", "lists"), 20),
    ]
    .into();
    // `Drafts` and `Sent Items` come from `role` rows that name no account: that mail stays where it is
    assert_eq!(counts(&after), expected, "{text}");
    assert_eq!(content(&after), content(&before));

    // the same command again has nothing left to do
    let (again, text, _) = carry(&job, false, Some(&plan(&job, false)), None, 0);
    assert_eq!(again.unwrap().unwrap().moved, 0, "{text}");
    assert_eq!(everything(&own), after);

    let (done, text, _) = carry(&job, true, Some(&plan(&job, true)), None, 0);
    let done = done.unwrap().unwrap_or_else(|| panic!("{text}"));
    eprintln!("{text}\n{done:?}");
    let back = everything(&own);
    let mut want = before.clone();
    want.push(held);
    want.sort();
    assert_eq!(back, want, "{text}");
}

/// Copies one message of `ebay.test` into the team folder before `place` runs. Returns how it lies there.
fn held_already(own: &Client, shops: &Client, ebay: &str) -> Lying {
    let ids = own.email_ids().unwrap();
    let (_, list) = own
        .emails_by_id(
            &ids[..own.batch()],
            &["id", "from", "keywords", "receivedAt"],
        )
        .unwrap();
    let one = list
        .iter()
        .find(|e| e["from"][0]["email"] == "orders@ebay.test")
        .expect("an order among the first messages");
    let keywords: BTreeSet<String> = one["keywords"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    let into: BTreeSet<String> = [ebay.to_owned()].into();
    let answers = shops
        .copy(
            own,
            &[CopyRequest {
                id: one["id"].as_str().unwrap(),
                mailboxes: &into,
                keywords: &keywords,
                received: one["receivedAt"].as_str().unwrap(),
            }],
        )
        .unwrap();
    eprintln!("copied beforehand: {answers:?}");
    everything(own)
        .into_iter()
        .find(|l| l.account == "shops")
        .expect("the copy")
}

const FEW: &[Lot] = &[
    ("INBOX", "orders@ebay.test", "", 3),
    ("INBOX", "ping@chirp.test", "", 3),
    ("INBOX", "friend#@friends.example.net", "", 3),
];

#[test]
fn a_run_cut_off_at_any_point_finishes_and_never_leaves_a_message_without_a_copy() {
    let Some(tools) = stalwart::tools(
        "a_run_cut_off_at_any_point_finishes_and_never_leaves_a_message_without_a_copy",
    ) else {
        return;
    };
    let server = Server::start(&tools);
    let dir = TempDir::new("across");
    let own = client(&server, &dir, &name("new"));
    fill(&server, FEW);
    server.move_all(&server.new_account(), &["INBOX"], "Import");
    let start = everything(&own);
    let whole = content(&start);
    let mut reached = BTreeSet::new();
    for stop in 1.. {
        let job = job_file(&dir, &server, &format!("cut{stop}"));
        survey_and_sort(&job);
        let confirm = plan(&job, false);
        let (cut, text, hit) = carry(&job, false, Some(&confirm), Some(2), stop);
        assert_eq!(cut.is_err(), hit, "{text}");
        assert!(
            content(&everything(&own)).is_superset(&whole),
            "stop {stop}"
        );
        if hit {
            let (done, text, _) = carry(&job, false, Some(&confirm), Some(2), 0);
            done.unwrap_or_else(|e| panic!("stop {stop}: {e}\n{text}"));
        }
        let placed = everything(&own);
        assert_eq!(placed.len(), 9, "stop {stop}: {placed:#?}");
        assert_eq!(content(&placed), whole, "stop {stop}");
        assert_eq!(
            counts(&placed),
            BTreeMap::from([
                (("new", "people"), 3),
                (("shops", "ebay"), 3),
                (("social", "chirp"), 3)
            ]),
            "stop {stop}"
        );

        let back = plan(&job, true);
        let (cut, text, hit_back) = carry(&job, true, Some(&back), Some(2), stop);
        assert_eq!(cut.is_err(), hit_back, "{text}");
        assert!(
            content(&everything(&own)).is_superset(&whole),
            "undo stop {stop}"
        );
        if hit_back {
            let (done, text, _) = carry(&job, true, Some(&back), Some(2), 0);
            let done = done.unwrap_or_else(|e| panic!("undo stop {stop}: {e}\n{text}"));
            eprintln!("{text}\n{done:?}");
        }
        assert_eq!(everything(&own), start, "undo stop {stop}");
        reached.insert((hit, hit_back));
        if !hit && !hit_back {
            eprintln!("cut off at each of {} points", stop - 1);
            assert!(stop > 12, "{stop}");
            break;
        }
    }
    assert!(reached.contains(&(true, true)));
}

#[test]
fn after_a_cut_an_identical_copy_of_another_date_is_not_taken_for_ours() {
    let Some(tools) =
        stalwart::tools("after_a_cut_an_identical_copy_of_another_date_is_not_taken_for_ours")
    else {
        return;
    };
    let server = Server::start(&tools);
    let dir = TempDir::new("dated");
    let own = client(&server, &dir, &name("new"));
    fill(&server, &[("INBOX", "orders@ebay.test", "", 1)]);
    server.move_all(&server.new_account(), &["INBOX"], "Import");
    let job = job_file(&dir, &server, "dated");
    survey_and_sort(&job);
    let confirm = plan(&job, false);
    // cut off with the move written down and no copy made
    let (cut, text, hit) = carry(&job, false, Some(&confirm), None, 1);
    assert!(hit && cut.is_err(), "{text}");

    // the same content turns up in the target folder, with another arrival date
    let shops = own.for_account(&name("shops")).unwrap();
    let ebay = shops
        .mailboxes()
        .unwrap()
        .into_iter()
        .find(|m| m.name == "ebay")
        .expect("made before the cut")
        .id;
    let (_, list) = own
        .emails_by_id(&own.email_ids().unwrap(), &["id", "keywords"])
        .unwrap();
    let into: BTreeSet<String> = [ebay].into();
    let none = BTreeSet::new();
    shops
        .copy(
            &own,
            &[CopyRequest {
                id: list[0]["id"].as_str().unwrap(),
                mailboxes: &into,
                keywords: &none,
                received: "2001-02-03T04:05:06Z",
            }],
        )
        .unwrap();

    let (done, text, _) = carry(&job, false, Some(&confirm), None, 0);
    let done = done.unwrap().unwrap_or_else(|| panic!("{text}"));
    // the server keeps one email per content and account: the stranger is in the way, so the original stays
    assert_eq!((done.moved, done.held), (0, 1), "{text}");
    let accounts: Vec<String> = everything(&own).into_iter().map(|l| l.account).collect();
    assert_eq!(accounts, ["new", "shops"], "{text}");
}

#[test]
fn a_missing_account_and_a_folder_limit_refuse_before_anything_moves() {
    let Some(tools) =
        stalwart::tools("a_missing_account_and_a_folder_limit_refuse_before_anything_moves")
    else {
        return;
    };
    let server = Server::start(&tools);
    let dir = TempDir::new("across");
    let own = client(&server, &dir, &name("new"));
    fill(&server, FEW);
    server.move_all(&server.new_account(), &["INBOX"], "Import");
    let job = job_file(&dir, &server, "limits");
    survey_and_sort(&job);
    let start = everything(&own);
    let text = std::fs::read_to_string(&job).unwrap();
    for (from, to, why) in [
        (
            "[place]",
            "[[sorting.account]]\naccount = \"nobody@example.test\"\naddresses = [\"nobody@example.test\"]\n[place]",
            "no account named nobody@example.test",
        ),
        ("rare =", "max_mailboxes = 3\nrare =", "are allowed"),
    ] {
        let path = dir.write("refused.toml", text.replace(from, to));
        // the outcomes belong to one table and its accounts
        survey_and_sort(&path);
        let (done, out, _) = carry(&path, false, None, None, 0);
        let error = done.unwrap_err().to_string();
        assert!(error.contains(why), "{error}\n{out}");
    }
    assert_eq!(everything(&own), start);
}
