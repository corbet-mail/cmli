// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! The inventory: what a survey keeps of every message, the report read back from it, and a survey that
//! stops and goes on. Servers here are throwaway stand-ins on loopback ports; nothing leaves the machine.

use crate::fake_imap::{Fake, State, folder, msg};
use crate::support::{TempDir, mail};
use cmli::error::Error;
use cmli::imap::Options;
use cmli::job::Job;
use cmli::report::{self, Report};
use cmli::survey;
use std::time::Duration;

pub(crate) fn quick() -> Options {
    Options {
        allow_cleartext: true,
        retry_base: Duration::from_millis(1),
        ..Options::default()
    }
}

pub(crate) fn job_text(dir: &TempDir, url: &str, user: &str, extra_source: &str) -> String {
    let secret = dir.write("source.secret", "pw\n");
    format!(
        "[source]\nkind = \"imap\"\nurl = \"{url}\"\nuser = \"{user}\"\npassword = \"file:{}\"\nallow_cleartext = true\n{extra_source}\n\n[inventory]\npath = \"{}\"\n",
        secret.display(),
        dir.path().join("inventory.sqlite").display()
    )
}

fn job(dir: &TempDir, url: &str, extra_source: &str) -> Job {
    Job::parse(&job_text(dir, url, "user", extra_source), "test").unwrap()
}

fn report_of(dir: &TempDir) -> Report {
    report::from_file(&dir.path().join("inventory.sqlite"), 200).unwrap()
}

const BULK: &[(&str, &str)] = &[
    ("From", "Shop <Shop@news.example.com>"),
    ("To", "me+shop@example.org"),
    ("Date", "Sat, 01 May 2021 10:00:00 +0000"),
    ("List-Id", "<news.example.com>"),
    ("List-Unsubscribe", "<mailto:stop@news.example.com>"),
    ("Precedence", "bulk"),
];

/// A Gmail-like account: the owner's address `me@example.org`, a newsletter, a friend he wrote to,
/// a colleague in the same conversation, an automatic notice, a draft, one spam and one trashed message.
pub(crate) fn gmail_account() -> State {
    let m = |id, headers: &[(&str, &str)]| {
        let mut all = vec![("Message-ID", id)];
        all.extend_from_slice(headers);
        mail(&all, "body")
    };
    let all_mail = vec![
        msg(1, &[], m("<n1@x>", BULK))
            .labels(&["\\Inbox", "Shop"])
            .dated("01-May-2021 10:00:00 +0000"),
        msg(
            2,
            &["\\Seen"],
            m(
                "<n2@x>",
                &[
                    ("From", "shop@news.example.com"),
                    ("To", "me+shop@example.org"),
                    ("List-Id", "<news.example.com>"),
                    ("List-Unsubscribe", "<mailto:stop@news.example.com>"),
                    ("Precedence", "bulk"),
                ],
            ),
        )
        .labels(&["\\Inbox"])
        .dated("01-Jun-2022 10:00:00 +0000"),
        msg(
            3,
            &["\\Seen"],
            m(
                "<f1@x>",
                &[
                    ("From", "Friend <friend@example.net>"),
                    ("To", "me@example.org"),
                    ("Delivered-To", "me@example.org"),
                ],
            ),
        )
        .labels(&["\\Inbox"])
        .thread(100)
        .dated("15-Jan-2020 09:00:00 +0000"),
        msg(
            4,
            &["\\Seen"],
            m(
                "<s1@x>",
                &[
                    ("From", "me@example.org"),
                    ("To", "Friend <friend@example.net>"),
                    ("In-Reply-To", "<f1@x>"),
                ],
            ),
        )
        .labels(&["\\Sent"])
        .thread(100)
        .dated("16-Jan-2020 09:00:00 +0000"),
        msg(
            5,
            &["\\Seen"],
            m(
                "<b1@x>",
                &[
                    ("From", "bank@example.com"),
                    ("To", "me+bank@example.org"),
                    ("Auto-Submitted", "auto-generated"),
                ],
            ),
        )
        .labels(&["\\Inbox", "Bank"])
        .thread(200)
        .dated("02-Feb-2021 10:00:00 +0000"),
        msg(
            6,
            &["\\Seen"],
            m(
                "<f2@x>",
                &[
                    ("From", "friend@example.net"),
                    ("To", "me@example.org"),
                    ("Cc", "colleague@example.org"),
                ],
            ),
        )
        .labels(&["\\Inbox"])
        .thread(300)
        .dated("03-Mar-2021 10:00:00 +0000"),
        msg(
            7,
            &["\\Seen"],
            m(
                "<c1@x>",
                &[
                    ("From", "colleague@example.org"),
                    ("To", "me@example.org, friend@example.net"),
                    ("In-Reply-To", "<s1@x>"),
                ],
            ),
        )
        .labels(&["\\Inbox"])
        .thread(100)
        .dated("17-Jan-2020 09:00:00 +0000"),
        msg(
            8,
            &["\\Seen", "\\Draft"],
            m(
                "<d1@x>",
                &[("From", "me@example.org"), ("To", "nobody@example.net")],
            ),
        )
        .labels(&["\\Draft"])
        .dated("04-Apr-2021 10:00:00 +0000"),
    ];
    State {
        user: "user".into(),
        password: "pw".into(),
        gmail: true,
        folders: vec![
            folder("[Gmail]", &["\\Noselect", "\\HasChildren"], vec![]),
            folder("INBOX", &[], vec![]),
            folder("Shop", &[], vec![]),
            folder("[Gmail]/Sent Mail", &["\\Sent"], vec![]),
            folder("[Gmail]/All Mail", &["\\All"], all_mail),
            folder(
                "[Gmail]/Spam",
                &["\\Junk"],
                vec![
                    msg(
                        1,
                        &[],
                        m(
                            "<sp1@x>",
                            &[("From", "spam@spam.example"), ("To", "me@example.org")],
                        ),
                    )
                    .labels(&["\\Spam"])
                    .dated("05-May-2021 10:00:00 +0000"),
                ],
            ),
            folder(
                "[Gmail]/Trash",
                &["\\Trash"],
                vec![
                    msg(
                        1,
                        &[],
                        m(
                            "<t1@x>",
                            &[("From", "old@example.com"), ("To", "me@example.org")],
                        ),
                    )
                    .labels(&["\\Trash"])
                    .dated("06-Jun-2019 10:00:00 +0000"),
                ],
            ),
        ],
        ..State::default()
    }
}

fn row<'a>(rows: &'a [report::SenderRow], name: &str) -> &'a report::SenderRow {
    rows.iter().find(|r| r.name == name).unwrap_or_else(|| {
        panic!(
            "no row for {name}: {:?}",
            rows.iter().map(|r| &r.name).collect::<Vec<_>>()
        )
    })
}

#[test]
fn a_gmail_inventory_keeps_who_wrote_to_which_address_and_only_reads() {
    let dir = TempDir::new("inv-gmail");
    let fake = Fake::start(gmail_account());
    let j = job(&dir, &fake.url(), "skip_roles = [\"junk\", \"trash\"]");
    let s = survey::run_with(&j, quick()).unwrap();
    assert_eq!(
        s.totals.messages, 8,
        "only All Mail is imported; spam and trash are left out"
    );
    let t = s
        .transfer
        .as_ref()
        .expect("a network source reports its traffic");
    assert!(t.commands > 5 && t.received_bytes > 500, "{t:?}");
    assert!(s.inventory.is_some());
    assert_eq!(s.labels["\\Inbox"], 6);
    assert_eq!(s.labels["Shop"], 1);
    let shop_folder = s.folders.iter().find(|f| f.name == "Shop").unwrap();
    assert_eq!(
        shop_folder.messages, 1,
        "a label folder shows its membership"
    );
    assert!(!shop_folder.imported);

    let r = report_of(&dir);
    assert_eq!(
        r.totals.messages, 10,
        "the inventory holds spam and trash too, so the owner can judge them"
    );
    assert_eq!(r.totals.sent, 1, "the draft is not written mail");
    assert_eq!(r.totals.received, 9);
    assert_eq!(r.totals.folders_unfinished, 0);
    assert_eq!(r.totals.first.as_deref(), Some("2019-06-06"));
    assert_eq!(r.totals.last.as_deref(), Some("2022-06-01"));

    let shop = row(&r.senders, "shop@news.example.com");
    assert_eq!(
        (
            shop.messages,
            shop.with_list_id,
            shop.with_unsubscribe,
            shop.bulk
        ),
        (2, 2, 2, 2)
    );
    assert_eq!(shop.first.as_deref(), Some("2021-05-01"));
    assert_eq!(shop.last.as_deref(), Some("2022-06-01"));
    assert!(!shop.he_wrote);
    assert_eq!(
        r.senders[0].name, "shop@news.example.com",
        "the most frequent sender comes first"
    );

    let friend = row(&r.senders, "friend@example.net");
    assert!(friend.he_wrote, "he wrote to the friend");
    assert_eq!(friend.messages, 2);
    assert_eq!(
        friend.in_his_conversations, 1,
        "only the first message is in the conversation he joined"
    );
    let colleague = row(&r.senders, "colleague@example.org");
    assert!(!colleague.he_wrote);
    assert_eq!(
        colleague.in_his_conversations, 1,
        "he answered in the colleague's conversation without writing to them"
    );
    assert_eq!(row(&r.senders, "bank@example.com").automatic, 1);
    assert!(
        row(&r.senders, "me@example.org").own,
        "his own address is marked as his"
    );

    let domain = r
        .sender_domains
        .iter()
        .find(|d| d.name == "example.com")
        .unwrap();
    assert_eq!(
        domain.addresses,
        Some(3),
        "news.example.com, bank and the trashed old@ share the domain above the public suffix"
    );
    assert!(!domain.he_wrote);
    assert!(
        r.sender_domains
            .iter()
            .find(|d| d.name == "example.net")
            .unwrap()
            .he_wrote
    );

    assert_eq!(r.own_addresses.len(), 1);
    assert_eq!(r.own_addresses[0].address, "me@example.org");
    let tags: Vec<(&str, &str, u64)> = r
        .plus_addresses
        .iter()
        .map(|p| (p.address.as_str(), p.tag.as_deref().unwrap(), p.messages))
        .collect();
    assert!(
        tags.contains(&("me+shop@example.org", "shop", 2)),
        "{tags:?}"
    );
    assert!(
        tags.contains(&("me+bank@example.org", "bank", 1)),
        "{tags:?}"
    );
    let plain = r
        .recipients
        .iter()
        .find(|p| p.address == "me@example.org")
        .unwrap();
    assert_eq!(plain.base, "me@example.org");
    assert!(
        plain.fields.contains("to") && plain.fields.contains("delivered-to"),
        "{}",
        plain.fields
    );
    assert_eq!(
        r.years.iter().filter_map(|y| y.year).collect::<Vec<_>>(),
        [2019, 2020, 2021, 2022]
    );

    let text = report::render(&r);
    assert!(text.contains("shop@news.example.com"), "{text}");
    assert!(text.contains("me+shop@example.org"), "{text}");

    for v in fake.verbs() {
        assert!(
            [
                "CAPABILITY",
                "AUTHENTICATE",
                "LIST",
                "EXAMINE",
                "UID SEARCH",
                "FETCH",
                "LOGOUT"
            ]
            .contains(&v.as_str()),
            "the survey sent {v}"
        );
    }
    let asked = fake.fetch_log().join("\n");
    assert!(asked.contains("BODY.PEEK[HEADER.FIELDS"), "{asked}");
    assert!(
        !asked.contains("BODY[]") && !asked.contains("RFC822 ") && !asked.contains("BODY.PEEK[]"),
        "no body is ever asked for: {asked}"
    );
}

#[test]
fn a_survey_that_was_stopped_goes_on_where_it_stopped() {
    let dir = TempDir::new("inv-resume");
    let mut state = gmail_account();
    let tiny = |i: u64| {
        mail(
            &[
                ("Message-ID", &format!("<bulk{i}@x>")),
                ("From", &format!("sender{}@bulk.example", i % 7)),
                ("To", "me@example.org"),
            ],
            "b",
        )
    };
    let many: Vec<_> = (1..=1200)
        .map(|i| msg(i, &["\\Seen"], tiny(i)).labels(&["\\Inbox"]))
        .collect();
    state.folders.retain(|f| f.name != "[Gmail]/All Mail");
    state
        .folders
        .insert(1, folder("[Gmail]/All Mail", &["\\All"], many));
    state.refuse_fetch_from = Some((
        3,
        "ALERT".into(),
        "Account exceeded command or bandwidth limits.".into(),
    ));
    let fake = Fake::start(state);
    let j = job(&dir, &fake.url(), "skip_roles = [\"junk\", \"trash\"]");

    let err = survey::run_with(&j, quick()).unwrap_err();
    assert!(matches!(err, Error::Wall(_)), "{err}");
    assert_eq!(err.status(), 75);
    let partial = report_of(&dir);
    assert_eq!(
        partial.totals.messages, 1000,
        "two chunks of 500 were kept before the wall"
    );
    assert!(partial.totals.folders_unfinished >= 1);
    assert!(report::render(&partial).contains("not read to the end"));

    fake.state.lock().unwrap().refuse_fetch_from = None;
    let before = fake.fetch_log().len();
    let s = survey::run_with(&j, quick()).unwrap();
    assert_eq!(s.totals.messages, 1200);
    let again: Vec<String> = fake.fetch_log().into_iter().skip(before).collect();
    let full: Vec<&String> = again
        .iter()
        .filter(|c| c.contains("HEADER.FIELDS"))
        .collect();
    assert_eq!(
        full.len(),
        3,
        "the 1200 were not read again; only the 200 new ones, plus the two small folders: {again:?}"
    );
    assert!(
        again.iter().any(|c| c.starts_with("1001:1200 ")),
        "{again:?}"
    );
    assert!(
        again
            .iter()
            .all(|c| !c.starts_with("1:500 ") && !c.starts_with("501:1000 ")),
        "{again:?}"
    );
    let done = report_of(&dir);
    assert_eq!(done.totals.folders_unfinished, 0);
    assert_eq!(done.totals.messages, 1200 + 2, "plus spam and trash");
}

#[test]
fn a_renumbered_folder_is_read_again_from_the_start_without_doubling() {
    let dir = TempDir::new("inv-renumber");
    let fake = Fake::start(gmail_account());
    let j = job(&dir, &fake.url(), "");
    survey::run_with(&j, quick()).unwrap();
    let first = report_of(&dir).totals.messages;
    {
        let mut st = fake.state.lock().unwrap();
        for f in st.folders.iter_mut() {
            f.uidvalidity = 2000;
        }
    }
    survey::run_with(&j, quick()).unwrap();
    assert_eq!(report_of(&dir).totals.messages, first);
}

#[test]
fn an_inventory_file_is_never_continued_with_another_account() {
    let dir = TempDir::new("inv-other");
    let fake = Fake::start(gmail_account());
    survey::run_with(&job(&dir, &fake.url(), ""), quick()).unwrap();
    let other = Job::parse(&job_text(&dir, &fake.url(), "somebody else", ""), "test").unwrap();
    let err = survey::run_with(&other, quick()).unwrap_err();
    assert!(matches!(err, Error::Refused(_)), "{err}");
    assert!(!err.to_string().contains("somebody"), "{err}");
}

#[test]
fn a_plain_imap_account_knows_its_sent_folder_by_role_or_by_name() {
    let dir = TempDir::new("inv-plain");
    let state = State {
        user: "user".into(),
        password: "pw".into(),
        folders: vec![
            folder(
                "INBOX",
                &[],
                vec![msg(
                    1,
                    &[],
                    mail(
                        &[
                            ("Message-ID", "<i1@x>"),
                            ("From", "Pal <pal@example.net>"),
                            ("To", "me@example.org"),
                            ("Date", "Mon, 18 Mar 2024 12:00:00 +0000"),
                        ],
                        "x",
                    ),
                )],
            ),
            folder(
                "Sent Items",
                &[],
                vec![msg(
                    1,
                    &["\\Seen"],
                    mail(
                        &[
                            ("Message-ID", "<o1@x>"),
                            ("From", "me@example.org"),
                            ("To", "pal@example.net"),
                        ],
                        "y",
                    ),
                )],
            ),
        ],
        ..State::default()
    };
    let fake = Fake::start(state);
    let s = survey::run_with(&job(&dir, &fake.url(), ""), quick()).unwrap();
    assert_eq!(s.enumeration, "folders");
    let r = report_of(&dir);
    assert_eq!((r.totals.sent, r.totals.received), (1, 1));
    assert!(row(&r.senders, "pal@example.net").he_wrote);
    assert_eq!(r.totals.from_correspondents, 1);
}

#[test]
fn a_takeout_tree_keeps_labels_threads_and_the_sent_label() {
    let dir = TempDir::new("inv-takeout");
    let mbox = "From 1@xxx Mon Mar 18 12:00:00 +0000 2024\nMessage-ID: <a@x>\nX-Gmail-Labels: Inbox,Unread\nX-GM-THRID: 55\nFrom: Pal <pal@example.net>\nTo: me+club@example.org\nDate: Mon, 18 Mar 2024 12:00:00 +0000\n\nbody\n\nFrom 2@xxx Tue Mar 19 12:00:00 +0000 2024\nMessage-ID: <b@x>\nX-Gmail-Labels: Sent\nX-GM-THRID: 55\nFrom: me@example.org\nTo: pal@example.net\nDate: Tue, 19 Mar 2024 12:00:00 +0000\n\nbody\n";
    dir.write("Takeout/Mail/All mail Including Spam and Trash.mbox", mbox);
    let text = format!(
        "[source]\nkind = \"takeout\"\npath = \"{}\"\n\n[inventory]\npath = \"{}\"\n",
        dir.path().join("Takeout").display(),
        dir.path().join("inventory.sqlite").display()
    );
    let s = survey::run(&Job::parse(&text, "test").unwrap()).unwrap();
    assert_eq!(s.totals.messages, 2);
    assert!(s.transfer.is_none());
    let r = report_of(&dir);
    assert_eq!((r.totals.sent, r.totals.received), (1, 1));
    let pal = row(&r.senders, "pal@example.net");
    assert!(pal.he_wrote);
    assert_eq!(pal.in_his_conversations, 1);
    assert_eq!(r.plus_addresses[0].tag.as_deref(), Some("club"));
    assert_eq!(r.years.len(), 1);
    assert_eq!(r.years[0].year, Some(2024));
}

#[test]
fn a_maildir_tree_is_inventoried_with_its_sent_folder() {
    let dir = TempDir::new("inv-maildir");
    dir.write(
        "mail/cur/1700000000.M1.host:2,S",
        mail(
            &[
                ("Message-ID", "<a@x>"),
                ("From", "pal@example.net"),
                ("To", "me@example.org"),
                ("Date", "Mon, 18 Mar 2024 12:00:00 +0000"),
            ],
            "1",
        ),
    );
    dir.write(
        "mail/.Sent/cur/1700000002.M3.host:2,S",
        mail(
            &[
                ("Message-ID", "<b@x>"),
                ("From", "me@example.org"),
                ("To", "pal@example.net"),
            ],
            "2",
        ),
    );
    let text = format!(
        "[source]\nkind = \"maildir\"\npath = \"{}\"\n\n[inventory]\npath = \"{}\"\n",
        dir.path().join("mail").display(),
        dir.path().join("inventory.sqlite").display()
    );
    survey::run(&Job::parse(&text, "test").unwrap()).unwrap();
    let r = report_of(&dir);
    assert_eq!((r.totals.sent, r.totals.received), (1, 1));
    assert!(row(&r.senders, "pal@example.net").he_wrote);
}

#[test]
fn the_report_command_needs_no_network_and_prints_tables_or_json() {
    let dir = TempDir::new("inv-cli");
    let store = {
        let fake = Fake::start(gmail_account());
        survey::run_with(&job(&dir, &fake.url(), ""), quick()).unwrap();
        dir.path().join("inventory.sqlite")
        // the server stops here: everything below works from the file
    };
    let run = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_cmli"))
            .args(args)
            .output()
            .unwrap()
    };
    let out = run(&["report", "--store", store.to_str().unwrap(), "--top", "3"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        text.contains("sender addresses by messages (top 3)"),
        "{text}"
    );
    assert!(text.contains("shop@news.example.com"), "{text}");

    let out = run(&["report", "--store", store.to_str().unwrap(), "--json"]);
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["totals"]["messages"], 10);
    assert_eq!(json["senders"][0]["name"], "shop@news.example.com");

    let out = run(&[
        "report",
        "--store",
        dir.path().join("none.sqlite").to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    let out = run(&["report"]);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn a_survey_job_needs_no_target_and_no_archive_and_the_other_commands_say_so() {
    let dir = TempDir::new("inv-notarget");
    let fake = Fake::start(gmail_account());
    let file = dir.write("job.toml", job_text(&dir, &fake.url(), "user", ""));
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_cmli"))
        .args(["verify", "--job"])
        .arg(&file)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("[target]"));
}
