// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! `sort` and the plan of `place` on an account of 146,265 messages, 1,390 services and ten accounts to file
//! into, up to 217 folders in one. Run it with `cargo test --release --test it scale -- --ignored --nocapture`.

use crate::fake_jmap;
use crate::support::TempDir;
use cmli::inventory::{FolderInfo, Rec, Store};
use cmli::job::Job;
use cmli::place::{self, Options};
use cmli::sorting::{self, Table};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

const MESSAGES: usize = 146_265;
/// Services with five messages or more, and with fewer.
const FREQUENT: usize = 560;
const RARE: usize = 830;
/// How many frequent services each group holds; the account of the largest then has 217 folders or so.
const GROUPS: [usize; 8] = [210, 90, 60, 50, 40, 30, 20, 10];

fn account(n: usize) -> String {
    format!("box{n}@example.org")
}

/// The service of every message: the rare ones have one to four messages each, the frequent share the rest.
fn services() -> Vec<usize> {
    let mut all: Vec<usize> = (0..RARE)
        .flat_map(|r| std::iter::repeat_n(FREQUENT + r, 1 + r % 4))
        .collect();
    let rare = all.len();
    all.extend((0..MESSAGES - rare).map(|i| i % FREQUENT));
    all
}

fn table() -> String {
    let mut table = "version = 1\ncomplete = true\n".to_owned();
    table += &format!(
        "unmatched = \"{}\"\n[groups]\n",
        account(0).replace('@', "+rest@")
    );
    let mut next = 0;
    for (g, size) in GROUPS.iter().enumerate() {
        let names: Vec<String> = (next..next + size).map(|s| format!("\"s{s}\"")).collect();
        next += size;
        table += &format!("g{g} = [{}]\n", names.join(", "));
    }
    table += "[[row]]\nname = \"sent\"\nrole = \"sent\"\nwhen = { sent = true }\n";
    table += "[[row]]\nname = \"lists\"\nto = \"box9+lists@example.org\"\nwhen = { list_id = \"*.lists.example.org\" }\n";
    // long lists of exact sender domains, as a hand-made table has them; none of them sends here
    for r in 0..25 {
        let domains: Vec<String> = (0..107).map(|d| format!("\"d{d}.list{r}.test\"")).collect();
        table += &format!(
            "[[row]]\nname = \"list{r}\"\nto = \"box1+list@example.org\"\nwhen = {{ from_domain = [{}] }}\n",
            domains.join(", ")
        );
    }
    for g in 0..GROUPS.len() {
        table += &format!(
            "[[row]]\nname = \"g{g}\"\nto = \"box{}+{{service}}@example.org\"\nwhen = {{ group = \"g{g}\" }}\n",
            g + 1
        );
    }
    table += "[[row]]\nname = \"people\"\nto = \"box9+people@example.org\"\nwhen = { from = \"friend*\", bulk = false, list_unsubscribe = false, not = { from = [\"info@*\", \"noreply@*\"] } }\n";
    table += "[[row]]\nname = \"rest\"\nto = \"box0+{service}@example.org\"\n";
    table
}

fn fill(path: &std::path::Path, identity: &str) {
    let mut store = Store::open(Some(path), identity).unwrap();
    let info = FolderInfo {
        name: "Import".into(),
        read: true,
        ..FolderInfo::default()
    };
    let folder = store.begin_folder(&info, 0, 0, true).unwrap().id;
    let mut chunk = Vec::new();
    for (i, s) in services().into_iter().enumerate() {
        let local = if i % 13 == 0 { "friend" } else { "news" };
        chunk.push(Rec {
            uid: i as u64 + 1,
            size: 20_000,
            received: Some(1_500_000_000 + i as i64),
            seen: true,
            labels: vec!["Import".into()],
            header: format!(
                "Message-ID: <{i}@example.org>\r\nFrom: {local}@mail.s{s}.test\r\nTo: me+x{}@example.org\r\nSubject: a note number {i}\r\n",
                i % 7
            )
            .into_bytes(),
            jmap: Some((format!("e{i}"), "imp".into())),
            ..Rec::default()
        });
        if chunk.len() == 5000 {
            store.add_chunk(folder, &chunk).unwrap();
            chunk.clear();
        }
    }
    store.add_chunk(folder, &chunk).unwrap();
    store.finish_folder(folder).unwrap();
    store.finish_pass().unwrap();
}

#[test]
#[ignore = "builds an inventory of 146,265 messages: run in release"]
fn sort_and_the_plan_of_place_stay_under_a_minute() {
    let accounts: Vec<String> = (0..10).map(account).collect();
    let mut all: Vec<String> = (0..MESSAGES).map(|i| format!("e{i}")).collect();
    all.sort();
    let fake = fake_jmap::start(
        &accounts,
        Box::new(move |calls| {
            let (method, args) = (calls[0][0].as_str().unwrap(), &calls[0][1]);
            let source = args["accountId"] == format!("id-{}", account(0));
            Ok(vec![match method {
                "Mailbox/get" => {
                    let list: Vec<Value> = if source {
                        vec![json!({"id": "imp", "name": "Import"})]
                    } else {
                        Vec::new()
                    };
                    json!([method, {"list": list}, "m"])
                }
                "Email/query" => {
                    let from = args["anchor"].as_str().map_or(0, |a| {
                        all.binary_search_by(|id| id.as_str().cmp(a)).unwrap() + 1
                    });
                    let limit = args["limit"].as_u64().unwrap() as usize;
                    let ids: Vec<&String> = all.iter().skip(from).take(limit).collect();
                    json!([method, {"ids": ids}, "q"])
                }
                "Email/get" => {
                    let list: Vec<Value> = args["ids"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|id| {
                            json!({"id": id, "blobId": format!("b{}", id.as_str().unwrap()),
                                "mailboxIds": {"imp": true}, "keywords": {"$seen": true}})
                        })
                        .collect();
                    json!([method, {"state": "1", "list": list}, "g"])
                }
                "Email/changes" => json!([method, {"newState": "1", "hasMoreChanges": false}, "c"]),
                other => panic!("a plan reads only, and asked for {other}"),
            }])
        }),
    );
    let dir = TempDir::new("scale");
    let password = dir.write("pw", "x");
    let table = dir.write("table.toml", table());
    let inventory = dir.path().join("inventory.sqlite");
    let declared: String = accounts
        .iter()
        .map(|a| format!("[[sorting.account]]\naccount = \"{a}\"\naddresses = [\"{a}\"]\n"))
        .collect();
    let job = dir.write(
        "job.toml",
        format!(
            "[source]\nkind = \"jmap\"\nurl = \"{}\"\nuser = \"a\"\npassword = \"file:{}\"\naccount = \"{}\"\n[inventory]\npath = \"{}\"\n[sorting]\ntable = \"{}\"\nrare = {{ below = 5, name = \"various\" }}\nmax_mailboxes = 250\n{declared}[place]\nfrom = [\"Import\"]\n",
            fake.url,
            password.display(),
            account(0),
            inventory.display(),
            table.display()
        ),
    );
    let started = Instant::now();
    fill(&inventory, &format!("jmap:{}:a:{}", fake.url, account(0)));
    eprintln!("inventory made in {:?}", started.elapsed());

    let job = Job::load(&job).unwrap();
    let started = Instant::now();
    let table = Table::for_job(job.sorting().unwrap()).unwrap();
    let mut store = Store::open_existing_rw(&inventory).unwrap();
    let report = sorting::record(&mut store, &table, &job.sort_limits()).unwrap();
    drop(store);
    let sort = started.elapsed();
    let rare = report.rare.as_ref().unwrap();
    assert_eq!(rare.services, RARE as u64);
    assert_eq!(report.totals.messages, MESSAGES as u64);

    let started = Instant::now();
    let mut out = Vec::new();
    let done = place::run(&job, None, Options::default(), &mut out).unwrap();
    let plan = started.elapsed();
    assert!(done.is_none());
    let text = String::from_utf8(out).unwrap();
    eprintln!("{text}\nsort {sort:?}, plan of place {plan:?}");
    assert!(text.contains(&format!("{MESSAGES} to move")), "{text}");
    assert!(sort < Duration::from_secs(60), "{sort:?}");
    assert!(plan < Duration::from_secs(60), "{plan:?}");
}
