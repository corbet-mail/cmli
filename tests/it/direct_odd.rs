// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! The direct import when things go wrong around it, with the program itself: a stand-in IMAP source, a real
//! target, and between cmli and the target a proxy that can lose, change or delay any request.

use crate::fake_imap::{Fake, FakeMsg, Odd, State, folder, msg};
use crate::stalwart::{self, Server, Tools};
use crate::support::{TempDir, mail};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const TABLE: &str = "version = 1\nunmatched = \"me+rest@example.org\"\n[[row]]\nname = \"kept\"\nto = \"me+kept@example.org\"\nwhen = { folder = [\"Kept\", \"Kept/*\"] }\n[[row]]\nname = \"shop\"\nto = \"me+shop@example.org\"\nwhen = { from = \"*@shop.example.com\" }\n";

pub enum Do {
    Pass,
    /// The server gets the request, cmli gets no answer.
    Lose,
    /// The server does not get it.
    Reply(u16, Value),
    /// The server's answer is held back until this is done.
    Then(Box<dyn FnOnce() + Send>),
    /// The server's JSON answer, changed.
    Edit(Box<dyn FnOnce(&mut Value) + Send>),
    /// The server gets this request instead.
    Send(Value),
    /// The server gets this request instead, cmli gets no answer.
    Cut(Value),
}

type Hook = Arc<Mutex<Box<dyn FnMut(&str, &[u8]) -> Do + Send>>>;

pub fn has(body: &[u8], word: &str) -> bool {
    body.windows(word.len()).any(|w| w == word.as_bytes())
}

fn proxy(to: u16) -> (String, Hook) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let hook: Hook = Arc::new(Mutex::new(Box::new(|_, _| Do::Pass)));
    let shared = hook.clone();
    std::thread::spawn(move || {
        for client in listener.incoming().flatten() {
            let hook = shared.clone();
            std::thread::spawn(move || {
                let _ = pass(client, to, &hook);
            });
        }
    });
    (url, hook)
}

fn say(out: &mut TcpStream, status: u16, body: &[u8]) -> std::io::Result<()> {
    write!(
        out,
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    out.write_all(body)
}

fn pass(client: TcpStream, to: u16, hook: &Hook) -> std::io::Result<()> {
    let mut r = BufReader::new(client.try_clone()?);
    let (mut head, mut length, mut first) = (Vec::new(), 0, String::new());
    loop {
        let mut line = String::new();
        if r.read_line(&mut line)? == 0 {
            return Ok(());
        }
        if line == "\r\n" {
            break;
        }
        if first.is_empty() {
            first = line.trim().to_owned();
        }
        let lower = line.to_ascii_lowercase();
        if let Some(n) = lower.strip_prefix("content-length:") {
            length = n.trim().parse().unwrap_or(0);
        }
        if lower.starts_with("authorization:") {
            *AUTH.lock().unwrap() = line.trim().to_owned();
        }
        if !lower.starts_with("connection:") {
            head.extend_from_slice(line.as_bytes());
        }
    }
    head.extend_from_slice(b"Connection: close\r\n\r\n");
    let mut body = vec![0; length];
    r.read_exact(&mut body)?;
    let mut out = client;
    let what = (hook.lock().unwrap())(&first, &body);
    if let Do::Reply(status, v) = &what {
        return say(&mut out, *status, v.to_string().as_bytes());
    }
    if let Do::Send(v) | Do::Cut(v) = &what {
        body = v.to_string().into_bytes();
        let text = String::from_utf8_lossy(&head);
        head = text
            .lines()
            .map(|l| {
                if l.to_ascii_lowercase().starts_with("content-length:") {
                    format!("Content-Length: {}\r\n", body.len())
                } else {
                    format!("{l}\r\n")
                }
            })
            .collect::<String>()
            .into_bytes();
    }
    let mut server = TcpStream::connect(("127.0.0.1", to))?;
    server.write_all(&head)?;
    server.write_all(&body)?;
    let mut answer = Vec::new();
    server.read_to_end(&mut answer)?;
    match what {
        Do::Lose | Do::Cut(_) => Ok(()),
        Do::Then(f) => {
            f();
            out.write_all(&answer)
        }
        Do::Edit(f) => {
            let at = answer.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            let mut v: Value = serde_json::from_slice(&answer[at..])?;
            f(&mut v);
            say(&mut out, 200, v.to_string().as_bytes())
        }
        _ => out.write_all(&answer),
    }
}

struct Case {
    server: Server,
    fake: Fake,
    dir: TempDir,
    job: PathBuf,
    hook: Hook,
}

fn plain(id: &str, from: &str, body: &str) -> Vec<u8> {
    mail(
        &[
            ("Message-ID", &format!("<{id}@example.org>")),
            ("From", from),
            ("To", "me@example.org"),
            ("Subject", id),
        ],
        body,
    )
}

fn some(n: u64, tag: &str) -> Vec<FakeMsg> {
    (1..=n)
        .map(|u| {
            msg(
                u,
                &["\\Seen"],
                plain(
                    &format!("{tag}{u}"),
                    if u % 3 == 0 {
                        "x@shop.example.com"
                    } else {
                        "a@example.org"
                    },
                    "text",
                ),
            )
        })
        .collect()
}

fn state(folders: Vec<crate::fake_imap::FakeFolder>) -> State {
    State {
        folders,
        user: "user".into(),
        password: "pw".into(),
        ..State::default()
    }
}

impl Case {
    fn new(tools: &Tools, state: State, more: &str) -> Case {
        Case::with(
            tools,
            state,
            more,
            TABLE,
            "addresses = [\"me@example.org\"]",
        )
    }

    fn with(tools: &Tools, state: State, more: &str, table: &str, accounts: &str) -> Case {
        let server = Server::start(tools);
        let fake = Fake::start(state);
        let (url, hook) = proxy(server.http);
        let dir = TempDir::new("onestep");
        let source = dir.write("source.pw", "pw\n");
        let new = server.new_account();
        let target = dir.write("target.pw", &new.password);
        let table = dir.write("table.toml", table);
        let job = dir.write("job.toml", format!(
            "[source]\nkind = \"imap\"\nurl = \"{}\"\nuser = \"user\"\npassword = \"file:{}\"\nallow_cleartext = true\n\n[target]\nurl = \"{url}\"\nuser = \"{}\"\npassword = \"file:{}\"\naccount = \"{}\"\n\n[inventory]\npath = \"{}\"\n\n[sorting]\ntable = \"{}\"\n{accounts}\n{more}",
            fake.url(), source.display(), new.user, target.display(), new.user, dir.path().join("inventory.sqlite").display(), table.display()));
        Case {
            server,
            fake,
            dir,
            job,
            hook,
        }
    }

    fn start(&self, command: &str) -> Child {
        Command::new(env!("CARGO_BIN_EXE_cmli"))
            .args(command.split(' '))
            .arg("--job")
            .arg(&self.job)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    fn cmli(&self, command: &str) -> (i32, String) {
        let o = self.start(command).wait_with_output().unwrap();
        (
            o.status.code().unwrap_or(-1),
            format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            ),
        )
    }

    fn on(&self, f: impl FnMut(&str, &[u8]) -> Do + Send + 'static) {
        *self.hook.lock().unwrap() = Box::new(f);
    }

    fn off(&self) {
        self.on(|_, _| Do::Pass);
    }

    /// folder -> Message-IDs, sorted
    fn there(&self) -> BTreeMap<String, Vec<String>> {
        self.server
            .read(&self.server.new_account())
            .into_iter()
            .filter(|(_, m)| !m.is_empty())
            .map(|(f, m)| {
                let mut ids: Vec<String> = m
                    .into_iter()
                    .map(|m| {
                        m.message_id
                            .unwrap_or_else(|| "-".into())
                            .trim_matches(['<', '>'])
                            .split('@')
                            .next()
                            .unwrap()
                            .to_owned()
                    })
                    .collect();
                ids.sort();
                (f, ids)
            })
            .collect()
    }

    /// The arrival dates of everything at the target.
    fn dates(&self) -> Vec<String> {
        self.server
            .read(&self.server.new_account())
            .into_values()
            .flatten()
            .filter_map(|m| m.internal_date)
            .collect()
    }

    fn source_cleared(&self) {
        for f in &mut self.fake.state.lock().unwrap().folders {
            f.messages.clear();
        }
    }

    fn count(&self) -> (usize, usize) {
        let all: Vec<String> = self.there().into_values().flatten().collect();
        let mut one = all.clone();
        one.sort();
        one.dedup();
        (all.len(), all.len() - one.len())
    }

    fn receipt(&self) -> Option<usize> {
        let t = std::fs::read(self.dir.path().join("inventory.sqlite.receipt.json")).ok()?;
        let v: Value = serde_json::from_slice(&t).unwrap();
        Some(
            v["folders"]
                .as_array()
                .unwrap()
                .iter()
                .map(|f| f["messages"].as_array().unwrap().len())
                .sum(),
        )
    }

    fn rows(&self) -> Vec<String> {
        let db = rusqlite::Connection::open(self.dir.path().join("inventory.sqlite")).unwrap();
        let mut st = db
            .prepare("SELECT state || ' ' || COUNT(*) FROM arrived GROUP BY state")
            .unwrap();
        st.query_map([], |r| r.get(0))
            .unwrap()
            .map(|x| x.unwrap())
            .collect()
    }

    #[track_caller]
    fn says(&self, command: &str, words: &[&str]) {
        let (code, said) = self.cmli(command);
        assert_eq!(code, 0, "{said}");
        for word in words {
            assert!(said.contains(word), "{word}: {said}");
        }
    }

    /// What must hold after a step: the exit status, the messages at the target, how many of them are there twice,
    /// and how many the receipt lists.
    #[track_caller]
    fn must(
        &self,
        what: &str,
        command: &str,
        status: i32,
        there: usize,
        twice: usize,
        receipt: Option<usize>,
    ) {
        assert_eq!(
            (self.step(what, command), self.count(), self.receipt()),
            (status, (there, twice), receipt),
            "{what}: {command}"
        );
    }

    fn step(&self, what: &str, command: &str) -> i32 {
        let (code, said) = self.cmli(command);
        let said: Vec<&str> = said
            .lines()
            .filter(|l| !l.trim().is_empty() && !l.contains("messages have arrived"))
            .collect();
        println!(
            " {what}: `{command}` exit {code}; at the target {:?} (messages, of them twice); record {:?}; receipt {:?}\n    said: {}",
            self.count(),
            self.rows(),
            self.receipt(),
            said.join(" | ")
        );
        code
    }
}

fn given(tools: &str) -> Option<Tools> {
    stalwart::server_tools(tools)
}

/// A message the source leaves out of its answer. It must be asked for again by the next run as long as the
/// source lists it, and must not be called gone while it is listed.
#[test]
fn one_body_left_out() {
    let Some(t) = given("one_body_left_out") else {
        return;
    };
    let c = Case::new(&t, state(vec![folder("INBOX", &[], some(6, "m"))]), "");
    c.fake.state.lock().unwrap().odd.insert(4, Odd::Omit);
    c.must("uid 4 is left out", "run", 3, 5, 0, None);
    // one the source never delivers does not hold the others up: it is named and stays
    c.must("uid 4 is left out", "verify", 0, 5, 0, Some(5));
    c.says(
        "verify",
        &[
            "the source lists 6: 5 proven, 1 stay at the source",
            "1: not delivered by the source",
        ],
    );
    c.fake.state.lock().unwrap().odd.clear();
    c.must("the source delivers it again", "run", 0, 6, 0, Some(5));
    c.must("the source delivers it again", "verify", 0, 6, 0, Some(6));
}

/// A message without a body, on every attempt. The other messages must arrive, the run must say what is missing.
#[test]
fn one_body_nil() {
    let Some(t) = given("one_body_nil") else {
        return;
    };
    let c = Case::new(&t, state(vec![folder("INBOX", &[], some(250, "m"))]), "");
    c.fake.state.lock().unwrap().odd.insert(4, Odd::Nil);
    c.must("uid 4 has no body", "run", 3, 249, 0, None);
    c.must("uid 4 has no body", "run", 3, 249, 0, None);
}

/// A flags line of its own among the bodies (RFC 3501 section 7: another client changed a flag). All must arrive.
#[test]
fn a_flags_line_among_the_bodies() {
    let Some(t) = given("a_flags_line_among_the_bodies") else {
        return;
    };
    let c = Case::new(&t, state(vec![folder("INBOX", &[], some(6, "m"))]), "");
    c.fake.state.lock().unwrap().odd.insert(4, Odd::FlagsToo);
    c.must("a flags line before uid 4", "run", 0, 6, 0, None);
}

/// The source delivers half of a message. It must not be in the receipt (`empty` would delete the whole one).
#[test]
fn half_a_message() {
    let Some(t) = given("half_a_message") else {
        return;
    };
    let mut m = some(6, "m");
    m[3].size_listed = Some(m[3].raw.len() as u64 * 2);
    let c = Case::new(&t, state(vec![folder("INBOX", &[], m)]), "");
    c.must("uid 4 is listed with twice its size", "run", 0, 6, 0, None);
    // said by `run` itself, not only by `verify`
    c.says(
        "run",
        &["1: delivered by the source with less than the size it lists"],
    );
    c.must(
        "uid 4 is listed with twice its size",
        "verify",
        0,
        6,
        0,
        Some(5),
    );
}

/// The target refuses the upload, or the import, of one message for good. The rest must arrive, and the run
/// must say which one and why.
#[test]
fn one_message_the_target_refuses() {
    let Some(t) = given("one_message_the_target_refuses") else {
        return;
    };
    let c = Case::new(&t, state(vec![folder("INBOX", &[], some(250, "m"))]), "");
    c.on(|head, body| {
        if head.contains("/upload/") && has(body, "<m4@") {
            Do::Reply(413, json!({"type": "about:blank", "status": 413}))
        } else {
            Do::Pass
        }
    });
    c.must("the upload of one is refused (413)", "run", 3, 249, 0, None);
    c.must("again", "run", 3, 249, 0, None);
    c.must("without it", "verify", 0, 249, 0, Some(249));
    c.says("verify", &["1: refused by the target: upload answered 413"]);
    let c = Case::new(&t, state(vec![folder("INBOX", &[], some(250, "m"))]), "");
    let once = Arc::new(AtomicBool::new(false));
    c.on(move |_, body| {
        if !has(body, "\"Email/import\"") || once.swap(true, Ordering::SeqCst) {
            return Do::Pass;
        }
        Do::Edit(Box::new(|v| {
            let made = v["methodResponses"][0][1]["created"]
                .as_object_mut()
                .unwrap();
            let key = made.keys().next().unwrap().clone();
            made.remove(&key);
            v["methodResponses"][0][1]["notCreated"] =
                json!({key: {"type": "invalidEmail", "description": "x"}});
        }))
    });
    c.must("the import of one is refused", "run", 3, 250, 0, None);
    c.must("without it", "verify", 0, 250, 0, Some(249));
    c.says("verify", &["1: refused by the target: invalidEmail"]);
}

/// Over the message limit of the server but under its upload limit (the values of production: 50 MiB and 52 MiB).
#[test]
fn between_the_two_limits() {
    let Some(t) = given("between_the_two_limits") else {
        return;
    };
    let mut m = some(5, "m");
    m.push(msg(
        6,
        &[],
        plain(
            "m6",
            "a@example.org",
            &"0123456789012345678901234567890123456789012345678901234567890123\r\n"
                .repeat(51 * 1024 * 1024 / 66),
        ),
    ));
    let c = Case::new(&t, state(vec![folder("INBOX", &[], m)]), "");
    c.must("one of 51 MiB", "run", 0, 6, 0, None);
    c.must("one of 51 MiB", "run", 0, 6, 0, None);
    c.must("one of 51 MiB", "verify", 0, 6, 0, Some(6));
}

/// An account that is full. The other accounts must get theirs, and the run must say "full", not go on reading for hours.
#[test]
fn a_full_account() {
    let Some(t) = given("a_full_account") else {
        return;
    };
    let table = "version = 1\nunmatched = \"new+rest@example.test\"\n[[row]]\nname = \"shop\"\nto = \"shops+shop@example.test\"\nwhen = { from = \"*@shop.example.com\" }\n";
    let accounts = "[[sorting.account]]\naccount = \"new@example.test\"\naddresses = [\"new@example.test\"]\n[[sorting.account]]\naccount = \"shops@example.test\"\naddresses = [\"shops@example.test\"]\n";
    let c = Case::with(
        &t,
        state(vec![folder("INBOX", &[], some(400, "m"))]),
        "",
        table,
        accounts,
    );
    let full = Arc::new(Mutex::new(String::new()));
    let (bytes, seen) = (Arc::new(AtomicUsize::new(0)), full.clone());
    let b = bytes.clone();
    c.on(move |head, body| {
        if head.contains("/upload/") { b.fetch_add(body.len(), Ordering::SeqCst); }
        if !has(body, "\"Email/import\"") { return Do::Pass; }
        let q: Value = serde_json::from_slice(body).unwrap();
        let account = q["methodCalls"][0][1]["accountId"].as_str().unwrap().to_owned();
        let mut f = seen.lock().unwrap();
        // the first account that imports is the full one
        if f.is_empty() { *f = account.clone(); }
        if *f != account { return Do::Pass; }
        let not: serde_json::Map<String, Value> = q["methodCalls"][0][1]["emails"].as_object().unwrap().keys().map(|k| (k.clone(), json!({"type": "overQuota"}))).collect();
        Do::Reply(200, json!({"methodResponses": [["Email/import", {"accountId": account, "newState": "x", "created": null, "notCreated": not}, "0"]], "sessionState": "s"}))
    });
    c.must("one of two accounts is full", "run", 3, 133, 0, None);
    // the reason is said, and a second run does not read the full account's mail again: one batch, then no more
    let (_, said) = c.cmli("run");
    assert!(
        said.contains("refused by the target: overQuota ("),
        "{said}"
    );
    println!(" bytes uploaded {}", bytes.load(Ordering::SeqCst));
}

/// The server refuses to make one folder (its limit of folders). What has a folder must still arrive.
#[test]
fn one_folder_cannot_be_made() {
    let Some(t) = given("one_folder_cannot_be_made") else {
        return;
    };
    let c = Case::new(&t, state(vec![folder("INBOX", &[], some(9, "m"))]), "");
    c.on(|_, body| if has(body, "\"Mailbox/set\"") && has(body, "\"shop\"") {
        Do::Reply(200, json!({"methodResponses": [["Mailbox/set", {"accountId": "x", "newState": "x", "notCreated": {"new": {"type": "overQuota"}}}, "0"]], "sessionState": "s"}))
    } else { Do::Pass });
    c.must("the folder `shop` cannot be made", "run", 1, 0, 0, None);
}

/// Google's daily limit in the middle. What was read must have arrived; exit 75; the next run brings the rest.
#[test]
fn the_daily_limit() {
    let Some(t) = given("the_daily_limit") else {
        return;
    };
    let c = Case::new(&t, state(vec![folder("INBOX", &[], some(450, "m"))]), "");
    c.fake.state.lock().unwrap().refuse_body_from = Some((
        3,
        "OVERQUOTA".into(),
        "Account exceeded command or bandwidth limits. (Failure)".into(),
    ));
    c.must("the third batch is refused", "run", 75, 200, 0, None);
    c.fake.state.lock().unwrap().refuse_body_from = None;
    c.must("next day", "run", 0, 450, 0, None);
    c.must("next day", "verify", 0, 450, 0, Some(450));
}

/// The owner acts on a message between the answer of the import and the reading back. Nothing may stay
/// undecided for good, and nothing may come twice.
#[test]
fn the_owner_is_faster_than_the_reading_back() {
    let Some(t) = given("the_owner_is_faster_than_the_reading_back") else {
        return;
    };
    for act in ["moves", "deletes"] {
        let c = Case::new(&t, state(vec![folder("INBOX", &[], some(6, "m"))]), "");
        let who = c.server.new_account();
        let (imap, act2) = (c.server.imap, act);
        let once = Arc::new(AtomicBool::new(false));
        c.on(move |_, body| {
            if !has(body, "\"Email/import\"") || once.swap(true, Ordering::SeqCst) {
                return Do::Pass;
            }
            let who = (who.user.clone(), who.password.clone());
            Do::Then(Box::new(move || {
                let last = if act2 == "moves" {
                    "MOVE 1 \"INBOX\""
                } else {
                    "EXPUNGE"
                };
                let mut cmds = vec!["SELECT \"rest\""];
                if act2 != "moves" {
                    cmds.push("STORE 1 +FLAGS (\\Deleted)");
                }
                cmds.push(last);
                imap_commands(imap, &who, &cmds);
            }))
        });
        c.must(
            &format!("the owner {act} one"),
            "run",
            3,
            if act == "moves" { 6 } else { 5 },
            0,
            None,
        );
        c.off();
        c.must(&format!("the owner {act} one"), "run", 0, 6, 0, None);
        c.must(&format!("the owner {act} one"), "verify", 0, 6, 0, Some(6));
    }
}

fn imap_commands(port: u16, who: &(String, String), cmds: &[&str]) {
    let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let mut w = s.try_clone().unwrap();
    let mut r = BufReader::new(s);
    let mut line = String::new();
    r.read_line(&mut line).unwrap();
    for (i, c) in std::iter::once(format!("LOGIN \"{}\" \"{}\"", who.0, who.1))
        .chain(cmds.iter().map(|c| (*c).to_owned()))
        .enumerate()
    {
        write!(w, "p{i} {c}\r\n").unwrap();
        loop {
            line.clear();
            assert!(r.read_line(&mut line).unwrap() > 0);
            if line.starts_with(&format!("p{i} ")) {
                assert!(line.contains("OK"), "{c}: {line}");
                break;
            }
        }
    }
}

/// The answer of the import is lost, and before the next run the owner moves, flags or deletes one, or a reply
/// joins the conversation. Every message must be there once at the end.
#[test]
fn a_lost_answer_and_the_owner() {
    let Some(t) = given("a_lost_answer_and_the_owner") else {
        return;
    };
    for act in [
        "nothing",
        "moves",
        "flags",
        "copies",
        "deletes",
        "a reply arrives",
        "restart",
    ] {
        let mut c = Case::new(&t, state(vec![folder("INBOX", &[], some(6, "m"))]), "");
        let once = Arc::new(AtomicBool::new(false));
        c.on(move |_, body| {
            if once.load(Ordering::SeqCst) {
                return Do::Reply(400, json!({}));
            }
            if has(body, "\"Email/import\"") {
                once.store(true, Ordering::SeqCst);
                return Do::Lose;
            }
            Do::Pass
        });
        c.must(&format!("lost, {act}"), "run", 1, 6, 0, None);
        c.off();
        // a copy the owner made, or a new message, is one more
        let there = 6 + usize::from(matches!(act, "copies" | "a reply arrives"));
        let twice = usize::from(act == "copies");
        let new = c.server.new_account();
        let who = (new.user.clone(), new.password.clone());
        match act {
            "moves" => imap_commands(
                c.server.imap,
                &who,
                &["SELECT \"rest\"", "MOVE 1 \"INBOX\""],
            ),
            "copies" => imap_commands(
                c.server.imap,
                &who,
                &["SELECT \"rest\"", "COPY 1 \"INBOX\""],
            ),
            "flags" => imap_commands(
                c.server.imap,
                &who,
                &["SELECT \"rest\"", "STORE 1 +FLAGS (\\Flagged)"],
            ),
            "deletes" => imap_commands(
                c.server.imap,
                &who,
                &["SELECT \"rest\"", "STORE 1 +FLAGS (\\Deleted)", "EXPUNGE"],
            ),
            "a reply arrives" => {
                let raw = mail(
                    &[
                        ("Message-ID", "<reply@example.org>"),
                        ("References", "<m1@example.org> <m2@example.org>"),
                        ("In-Reply-To", "<m2@example.org>"),
                        ("From", "a@example.org"),
                        ("Subject", "Re: m1"),
                    ],
                    "x",
                );
                c.server
                    .append(&new, "INBOX", "", "18-Mar-2024 13:00:00 +0000", &raw);
            }
            "restart" => c.server.restart(),
            _ => {}
        }
        c.must(&format!("lost, {act}"), "run", 0, there, twice, None);
        println!("    {:?}", c.there());
        c.must(&format!("lost, {act}"), "verify", 0, there, twice, Some(6));
    }
}

/// The answer to an import is lost and the server names none of what it made as new: the account itself is
/// asked before anything is imported again.
#[test]
fn a_lost_answer_and_a_server_that_names_nothing_new() {
    let Some(t) = given("a_lost_answer_and_a_server_that_names_nothing_new") else {
        return;
    };
    let c = Case::new(&t, state(vec![folder("INBOX", &[], some(6, "m"))]), "");
    let once = Arc::new(AtomicBool::new(false));
    c.on(move |_, body| {
        if once.load(Ordering::SeqCst) {
            return Do::Reply(400, json!({}));
        }
        if has(body, "\"Email/import\"") {
            once.store(true, Ordering::SeqCst);
            return Do::Lose;
        }
        Do::Pass
    });
    c.must("names nothing", "run", 1, 6, 0, None);
    c.on(|_, body| {
        if !has(body, "\"Email/changes\"") {
            return Do::Pass;
        }
        Do::Edit(Box::new(|answer| {
            let changes = &mut answer["methodResponses"][0][1];
            changes["newState"] = changes["oldState"].clone();
            changes["hasMoreChanges"] = json!(false);
            for list in ["created", "updated", "destroyed"] {
                changes[list] = json!([]);
            }
        }))
    });
    c.must("names nothing", "run", 0, 6, 0, None);
    c.off();
    // a second email with the content of one brought: said, and not held against the check
    let new = c.server.new_account();
    let raw = some(6, "m")[0].raw.clone();
    c.server
        .append(&new, "INBOX", "", "18-Mar-2024 13:00:00 +0000", &raw);
    let (code, said) = c.cmli("verify");
    assert_eq!(code, 0, "{said}");
    assert!(
        said.contains("1: further copies at the target of messages brought"),
        "{said}"
    );
}

/// An import never reached the server, and meanwhile the owner put a mail there that has the content of one of its
/// messages and the date of the other. It is the owner's: it is not taken for ours, and so not tidied away.
#[test]
fn a_mail_of_the_owner_with_a_date_of_the_same_import_stays() {
    let Some(t) = given("a_mail_of_the_owner_with_a_date_of_the_same_import_stays") else {
        return;
    };
    let mut m = some(2, "m");
    m[0].internal_date = "18-Mar-2024 13:00:00 +0000".into();
    m[1].internal_date = "19-Mar-2024 13:00:00 +0000".into();
    let raw = m[0].raw.clone();
    assert_eq!(raw.len(), m[1].raw.len());
    let c = Case::new(&t, state(vec![folder("INBOX", &[], m)]), "");
    c.on(|_, body| {
        if has(body, "\"Email/import\"") {
            Do::Reply(502, json!({}))
        } else {
            Do::Pass
        }
    });
    c.step("not carried out", "run");
    assert_eq!(c.count(), (0, 0));
    c.off();
    let new = c.server.new_account();
    c.server
        .append(&new, "rest", "\\Seen", "19-Mar-2024 13:00:00 +0000", &raw);
    c.must("the owner's mail", "run", 0, 3, 1, None);
    c.must("the owner's mail", "run", 0, 3, 1, None);
    c.must("the owner's mail", "verify", 0, 3, 1, Some(2));
}

/// The program is killed while the server works on an import, and started again at once. Nothing may come twice.
#[test]
fn killed_in_the_import_and_started_at_once() {
    let Some(t) = given("killed_in_the_import_and_started_at_once") else {
        return;
    };
    let mut twice = 0;
    for round in 0..3u64 {
        let mut m = some(300, "m");
        for x in &mut m {
            x.raw
                .extend_from_slice("line of text for the index\r\n".repeat(1500).as_bytes());
        }
        let c = Case::new(&t, state(vec![folder("INBOX", &[], m)]), "");
        // straight to the server, as in life
        let job = std::fs::read_to_string(&c.job).unwrap();
        let (kill, killed) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicUsize::new(0)),
        );
        let k = kill.clone();
        let count = killed.clone();
        let port = c.server.http;
        c.on(move |_, body| {
            if has(body, "\"Email/import\"") && count.fetch_add(1, Ordering::SeqCst) == 1 {
                // the second batch: hand it to the server ourselves, hang up after a moment
                let _ = port;
                k.store(true, Ordering::SeqCst);
            }
            Do::Pass
        });
        let _ = job;
        let mut child = c.start("run");
        let end = Instant::now() + Duration::from_secs(60);
        while !kill.load(Ordering::SeqCst) && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(2));
        }
        std::thread::sleep(Duration::from_millis(20 + round * 40));
        let _ = child.kill();
        let _ = child.wait();
        let at_kill = c.count().0;
        let (code, _) = c.cmli("run");
        std::thread::sleep(Duration::from_secs(2));
        let (n, d) = c.count();
        println!(
            " killed {} ms into the second import: {at_kill} there at the kill, next run exit {code}, at the end {n} of 300, twice {d}",
            20 + round * 40
        );
        assert_eq!((code, n, d), (0, 300, 0));
        twice += d;
    }
    println!(" killed in the import: {twice} twice in all");
}

/// Two runs of one job at the same time. The second must be refused.
#[test]
fn two_runs_at_once() {
    let Some(t) = given("two_runs_at_once") else {
        return;
    };
    let c = Case::new(&t, state(vec![folder("INBOX", &[], some(600, "m"))]), "");
    c.on(|_, body| {
        if has(body, "\"Email/import\"") {
            std::thread::sleep(Duration::from_millis(150));
        }
        Do::Pass
    });
    let a = c.start("run");
    std::thread::sleep(Duration::from_millis(700));
    let b = c.start("run");
    let ends = [a, b].map(|x| x.wait_with_output().unwrap());
    let refused =
        |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).contains("another cmli");
    assert_eq!(
        (ends[0].status.success(), refused(&ends[1])),
        (true, true),
        "{ends:?}"
    );
    println!(
        " two at once: at the target {:?} of 600; record {:?}",
        c.count(),
        c.rows()
    );
    c.must("two at once, then one alone", "run", 0, 600, 0, None);
    c.must(
        "two at once, then one alone",
        "verify",
        0,
        600,
        0,
        Some(600),
    );
}

/// Between two runs the owner files a message into another folder of the source, or renames the folder. It was
/// brought: the same content and date, and the place it was brought from is gone, so nothing comes a second time.
#[test]
fn moved_at_the_source_between_two_runs() {
    let Some(t) = given("moved_at_the_source_between_two_runs") else {
        return;
    };
    for act in [
        "moves to a folder with the same target",
        "moves to a folder with another target",
        "renames the folder",
    ] {
        let c = Case::new(
            &t,
            state(vec![
                folder("INBOX", &[], some(6, "m")),
                folder("Old", &[], some(3, "o")),
                folder("Kept", &[], vec![]),
            ]),
            "",
        );
        c.must(act, "run", 0, 9, 0, None);
        {
            let mut s = c.fake.state.lock().unwrap();
            if act.starts_with("renames") {
                s.folders[1].name = "Older".into();
            } else {
                let mut m = s.folders[0].messages.remove(0);
                m.uid = 77;
                s.folders[if act.contains("same") { 1 } else { 2 }]
                    .messages
                    .push(m);
            }
        }
        c.must(act, "run", 0, 9, 0, None);
        println!("    {:?}", c.there());
        c.must(act, "verify", 0, 9, 0, Some(9));
    }
}

/// The run is cut by the daily limit, and before the next one a folder is deleted at the source. The rest must arrive.
#[test]
fn a_folder_goes_before_its_mail_was_read() {
    let Some(t) = given("a_folder_goes_before_its_mail_was_read") else {
        return;
    };
    let c = Case::new(
        &t,
        state(vec![
            folder("A", &[], some(3, "a")),
            folder("B", &[], some(3, "b")),
            folder("C", &[], some(3, "c")),
        ]),
        "",
    );
    c.fake.state.lock().unwrap().refuse_body_from =
        Some((2, "OVERQUOTA".into(), "bandwidth limits".into()));
    c.must("cut after folder A", "run", 75, 3, 0, None);
    {
        let mut s = c.fake.state.lock().unwrap();
        s.refuse_body_from = None;
        s.folders.remove(1);
    }
    c.must("B is gone", "run", 0, 6, 0, None);
    c.must("B is gone", "run", 0, 6, 0, None);
    c.must("B is gone", "verify", 0, 6, 0, Some(6));
}

/// The server is killed right after it answered an import and starts again. Nothing may be missing at the end.
#[test]
fn the_server_dies_after_an_import() {
    let Some(t) = given("the_server_dies_after_an_import") else {
        return;
    };
    let mut c = Case::new(&t, state(vec![folder("INBOX", &[], some(350, "m"))]), "");
    let n = Arc::new(AtomicUsize::new(0));
    let (m, seen) = (Arc::new(AtomicBool::new(false)), n.clone());
    let dead = m.clone();
    c.on(move |_, body| {
        if dead.load(Ordering::SeqCst) {
            return Do::Reply(502, json!({}));
        }
        if has(body, "\"Email/import\"") && seen.fetch_add(1, Ordering::SeqCst) == 1 {
            m.store(true, Ordering::SeqCst);
        }
        Do::Pass
    });
    c.must(
        "the server is gone after the second import",
        "run",
        1,
        200,
        0,
        None,
    );
    c.server.restart();
    c.off();
    c.must("the server is back", "run", 0, 350, 0, None);
    c.must("the server is back", "verify", 0, 350, 0, Some(350));
}

/// Headers of all sorts: does the Message-ID of the survey fit the one of the body? A misfit ends every run.
#[test]
fn odd_message_ids() {
    let Some(t) = given("odd_message_ids") else {
        return;
    };
    let odd: Vec<(&str, Vec<u8>)> = vec![
        (
            "folded",
            b"Message-ID:\r\n <a1@x>\r\nFrom: a@x\r\n\r\nb\r\n".to_vec(),
        ),
        (
            "two of them",
            b"Message-ID: <a2@x>\r\nFrom: a@x\r\nMessage-ID: <b2@x>\r\n\r\nb\r\n".to_vec(),
        ),
        (
            "lower case",
            b"message-id: <a3@x>\r\nfrom: a@x\r\n\r\nb\r\n".to_vec(),
        ),
        (
            "space before the colon",
            b"Message-ID : <a4@x>\r\nFrom: a@x\r\n\r\nb\r\n".to_vec(),
        ),
        (
            "a second one after a line without a colon",
            b"From: a@x\r\nnonsense\r\nMessage-ID: <a5@x>\r\n\r\nb\r\n".to_vec(),
        ),
        (
            "bare line feeds",
            b"Message-ID: <a6@x>\nFrom: a@x\n\nMessage-ID: <c6@x>\n".to_vec(),
        ),
        (
            "no header end",
            b"Message-ID: <a7@x>\r\nFrom: a@x\r\n".to_vec(),
        ),
        (
            "8-bit",
            b"Message-ID: <a8\xe4@x>\r\nFrom: a@x\r\n\r\nb\r\n".to_vec(),
        ),
        (
            "without brackets",
            b"Message-ID: a9 x\r\nFrom: a@x\r\n\r\nb\r\n".to_vec(),
        ),
        ("empty", b"Message-ID:\r\nFrom: a@x\r\n\r\nb\r\n".to_vec()),
        (
            "names nothing",
            b"Message-ID: <>\r\nFrom: a@x\r\n\r\nb\r\n".to_vec(),
        ),
        (
            "mbox line first",
            b"From a@x Mon Jan 1 00:00:00 2020\r\nMessage-ID: <a11@x>\r\n\r\nb\r\n".to_vec(),
        ),
        (
            "comment",
            b"Message-ID: <a12@x> (added by x)\r\nFrom: a@x\r\n\r\nb\r\n".to_vec(),
        ),
        (
            "NUL",
            b"Message-ID: <a13\0@x>\r\nFrom: a@x\r\n\r\nb\r\n".to_vec(),
        ),
    ];
    for (what, raw) in odd {
        // the source is the real server here: its own header fetch against its own body
        let server = Server::start(&t);
        server.append(
            &server.old(),
            "INBOX",
            "",
            "18-Mar-2024 12:00:00 +0000",
            &raw,
        );
        server.append(
            &server.old(),
            "INBOX",
            "",
            "18-Mar-2024 12:00:00 +0000",
            &plain("after", "a@example.org", "x"),
        );
        let dir = TempDir::new("ids");
        let (old, new) = (server.old(), server.new_account());
        let (o, n) = (dir.write("o", &old.password), dir.write("n", &new.password));
        let table = dir.write("t.toml", TABLE);
        let job = dir.write("job.toml", format!("[source]\nkind = \"imap\"\nurl = \"{}\"\nuser = \"{}\"\npassword = \"file:{}\"\nallow_cleartext = true\n\n[target]\nurl = \"{}\"\nuser = \"{}\"\npassword = \"file:{}\"\naccount = \"{}\"\n\n[inventory]\npath = \"{}\"\n\n[sorting]\ntable = \"{}\"\naddresses = [\"me@example.org\"]\n",
            server.imap_url(), old.user, o.display(), server.http_url(), new.user, n.display(), new.user, dir.path().join("i.sqlite").display(), table.display()));
        let mut said = String::new();
        for c in ["survey", "run", "verify"] {
            if c == "run" {
                // as an earlier version wrote down a Message-ID that names nothing
                rusqlite::Connection::open(dir.path().join("i.sqlite"))
                    .unwrap()
                    .execute(
                        "UPDATE messages SET message_id = '' WHERE message_id IS NULL",
                        [],
                    )
                    .unwrap();
            }
            let out = Command::new(env!("CARGO_BIN_EXE_cmli"))
                .args([c, "--job"])
                .arg(&job)
                .output()
                .unwrap();
            said += &format!(
                "{c} {:?} {} ",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        let n: usize = server.read(&new).values().map(Vec::len).sum();
        assert_eq!(n, 2, "{what}: {said}");
    }
}

/// A target that only keeps ids, digests and sizes, for runs with very many or very large messages.
pub(crate) struct Light {
    /// blob -> (digest, size)
    uploads: BTreeMap<String, (String, u64)>,
    /// (blob, mailbox, date, digest, size, keywords)
    pub(crate) emails: Vec<(String, String, String, String, u64, Value)>,
    /// Called before a request is carried out; `false` loses the request.
    pub(crate) tick: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    port: u16,
}

/// Nobody holds it any more: its listener wakes up and ends.
impl Drop for Light {
    fn drop(&mut self) {
        let _ = TcpStream::connect(("127.0.0.1", self.port));
    }
}

pub(crate) fn light() -> (String, Arc<Mutex<Light>>) {
    use base64::Engine as _;
    use sha2::{Digest, Sha256};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let url = format!("http://127.0.0.1:{port}");
    let held = Arc::new(Mutex::new(Light {
        uploads: BTreeMap::new(),
        emails: Vec::new(),
        tick: None,
        port,
    }));
    // whoever asked for the target holds it, its threads do not
    let shared = Arc::downgrade(&held);
    let base = url.clone();
    let answer = move |first: &str, body: &[u8]| -> Value {
        if first.starts_with("GET") {
            return json!({"apiUrl": format!("{base}/jmap/"), "downloadUrl": format!("{base}/d/{{accountId}}/{{blobId}}/{{name}}/{{type}}"), "uploadUrl": format!("{base}/upload/{{accountId}}/"), "state": "s",
                "capabilities": {"urn:ietf:params:jmap:core": {"maxObjectsInGet": 1000, "maxObjectsInSet": 500, "maxCallsInRequest": 16, "maxSizeRequest": 10000000, "maxSizeUpload": 60000000, "maxConcurrentUpload": 4}, "urn:ietf:params:jmap:mail": {}, "urn:ietf:params:jmap:blob": {}},
                "accounts": {"a": {"name": "me", "isPersonal": true, "isReadOnly": false, "accountCapabilities": {"urn:ietf:params:jmap:mail": {}, "urn:ietf:params:jmap:blob": {}}}}});
        }
        let Some(held) = shared.upgrade() else {
            return Value::Null;
        };
        let mut l = held.lock().unwrap();
        if first.contains("/upload/") {
            let d = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(body));
            let id = format!("up{}", l.uploads.len());
            l.uploads.insert(id.clone(), (d, body.len() as u64));
            return json!({"accountId": "a", "blobId": id, "type": "message/rfc822", "size": body.len()});
        }
        let q: Value = serde_json::from_slice(body).unwrap();
        let (method, args) = (
            q["methodCalls"][0][0].as_str().unwrap().to_owned(),
            &q["methodCalls"][0][1],
        );
        let number = |v: &Value| v.as_str().and_then(|i| i[1..].parse::<usize>().ok());
        let state = l.emails.len().to_string();
        let result = match method.as_str() {
            "Mailbox/get" => {
                json!({"state": "m", "list": [{"id": "in", "name": "Inbox", "parentId": null, "role": "inbox", "myRights": {}}, {"id": "r", "name": "rest", "parentId": null, "role": null, "myRights": {}}], "notFound": []})
            }
            "Email/query" => {
                let from = args["anchor"]
                    .as_str()
                    .map_or(0, |a| a[1..].parse::<usize>().unwrap() + 1);
                let to = (from + args["limit"].as_u64().unwrap() as usize).min(l.emails.len());
                json!({"ids": (from..to).map(|i| format!("e{i}")).collect::<Vec<_>>()})
            }
            "Email/changes" => {
                let from: usize = args["sinceState"].as_str().unwrap().parse().unwrap();
                json!({"oldState": from.to_string(), "newState": state, "hasMoreChanges": false, "created": (from..l.emails.len()).map(|i| format!("e{i}")).collect::<Vec<_>>(), "updated": [], "destroyed": []})
            }
            "Email/get" => {
                let list: Vec<Value> = args["ids"].as_array().unwrap().iter().map(|id| {
                    let e = &l.emails[number(id).unwrap()];
                    json!({"id": id, "blobId": e.0, "mailboxIds": {e.1.clone(): true}, "receivedAt": e.2, "size": e.4, "keywords": e.5})
                }).collect();
                json!({"state": state, "list": list, "notFound": []})
            }
            "Blob/get" => {
                let list: Vec<Value> = args["ids"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|id| json!({"id": id, "digest:sha-256": l.emails[number(id).unwrap()].3}))
                    .collect();
                json!({"list": list, "notFound": []})
            }
            "Email/import" => {
                let mut created = serde_json::Map::new();
                for (k, e) in args["emails"].as_object().unwrap() {
                    let (d, size) = l.uploads[e["blobId"].as_str().unwrap()].clone();
                    let n = l.emails.len();
                    let mailbox = e["mailboxIds"]
                        .as_object()
                        .unwrap()
                        .keys()
                        .next()
                        .unwrap()
                        .clone();
                    l.emails.push((
                        format!("b{n}"),
                        mailbox,
                        e["receivedAt"].as_str().unwrap().to_owned(),
                        d,
                        size,
                        e["keywords"].clone(),
                    ));
                    created.insert(k.clone(), json!({"id": format!("e{n}"), "blobId": format!("b{n}"), "threadId": "t", "size": size}));
                }
                json!({"oldState": state, "newState": l.emails.len().to_string(), "created": created, "notCreated": null})
            }
            // the empty folder `empty` asks with: made and removed, never shown by the source
            "Mailbox/set" => match args["create"].get("new") {
                Some(new) => {
                    json!({"oldState": "m", "newState": "m", "created": {"new": {"id": new["name"]}}})
                }
                None => json!({"oldState": "m", "newState": "m", "destroyed": args["destroy"]}),
            },
            other => panic!("{other}"),
        };
        json!({"methodResponses": [[method, result, q["methodCalls"][0][2]]], "sessionState": "s"})
    };
    let answer = Arc::new(answer);
    let ticked = Arc::downgrade(&held);
    std::thread::spawn(move || {
        for client in listener.incoming().flatten() {
            if ticked.strong_count() == 0 {
                return;
            }
            let answer = answer.clone();
            let ticked = ticked.clone();
            std::thread::spawn(move || {
                // without this each answer waits for the client's delayed acknowledgement
                let _ = client.set_nodelay(true);
                let mut r = BufReader::new(client.try_clone().unwrap());
                let mut out = client;
                loop {
                    let (mut length, mut first) = (0usize, String::new());
                    loop {
                        let mut line = String::new();
                        if r.read_line(&mut line).unwrap_or(0) == 0 {
                            return;
                        }
                        if line == "\r\n" {
                            break;
                        }
                        if first.is_empty() {
                            first = line.trim().to_owned();
                        }
                        if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                            length = n.trim().parse().unwrap();
                        }
                    }
                    let mut body = vec![0; length];
                    if r.read_exact(&mut body).is_err() {
                        return;
                    }
                    let Some(tick) = ticked.upgrade().map(|l| l.lock().unwrap().tick.clone())
                    else {
                        return;
                    };
                    if first.starts_with("POST") && tick.is_some_and(|t| !t()) {
                        return;
                    }
                    let v = answer(&first, &body).to_string();
                    if write!(
                        out,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{v}",
                        v.len()
                    )
                    .is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    (url, held)
}

fn measured(job: &std::path::Path, command: &str) -> (i32, u64, Duration, String) {
    let begun = Instant::now();
    let mut child = Command::new(env!("CARGO_BIN_EXE_cmli"))
        .args([command, "--job"])
        .arg(job)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (mut most, mut written) = (0, 0);
    loop {
        if let Ok(io) = std::fs::read_to_string(format!("/proc/{}/io", child.id()))
            && let Some(n) = io.lines().find_map(|l| l.strip_prefix("wchar: "))
        {
            written = n.parse::<u64>().unwrap_or(written);
        }
        if let Ok(s) = std::fs::read_to_string(format!("/proc/{}/status", child.id()))
            && let Some(kb) = s
                .lines()
                .find_map(|l| l.strip_prefix("VmHWM:"))
                .and_then(|l| l.trim().split(' ').next()?.parse::<u64>().ok())
        {
            most = most.max(kb / 1024);
        }
        if let Some(s) = child.try_wait().unwrap() {
            let mut e = String::new();
            child.stderr.take().unwrap().read_to_string(&mut e).unwrap();
            println!(
                " {command}: {} MiB written (files and sockets)",
                written >> 20
            );
            return (s.code().unwrap_or(-1), most, begun.elapsed(), e);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn light_job(dir: &TempDir, fake: &Fake, url: &str) -> PathBuf {
    let (o, n) = (dir.write("o", "pw"), dir.write("n", "pw"));
    let table = dir.write(
        "t.toml",
        "version = 1\nunmatched = \"me+rest@example.org\"\n",
    );
    dir.write("job.toml", format!("[source]\nkind = \"imap\"\nurl = \"{}\"\nuser = \"user\"\npassword = \"file:{}\"\nallow_cleartext = true\n\n[target]\nurl = \"{url}\"\nuser = \"me\"\npassword = \"file:{}\"\naccount = \"me\"\n\n[inventory]\npath = \"{}\"\n\n[sorting]\ntable = \"{}\"\naddresses = [\"me@example.org\"]\n",
        fake.url(), o.display(), n.display(), dir.path().join("i.sqlite").display(), table.display()))
}

/// Time, memory and bytes written with very many small messages (CMLI_PROBE_MANY, default 20000), from a source
/// with a daily allowance (CMLI_PROBE_DAYS of them bring everything, default 3): the run stops at it and goes
/// on the next day.
#[test]
#[ignore = "a measurement"]
fn very_many_messages() {
    let number = |name: &str, or: u64| {
        std::env::var(name)
            .ok()
            .and_then(|n| n.parse().ok())
            .unwrap_or(or)
    };
    let n = number("CMLI_PROBE_MANY", 20_000);
    let days = number("CMLI_PROBE_DAYS", 3);
    let mut all = some(n, "m");
    let bytes: u64 = all.iter().map(|m| m.raw.len() as u64).sum();
    // folders of a thousand: the fake source looks a folder through for every batch
    let mut folders = Vec::new();
    for i in 0..n.div_ceil(1000) {
        let rest = all.split_off(all.len().min(1000));
        folders.push(folder(&format!("f{i:04}"), &[], all));
        all = rest;
    }
    let fake = Fake::start(state(folders));
    let allowance = bytes / days + 1;
    fake.state.lock().unwrap().daily_budget = Some(allowance);
    let (url, held) = light();
    let dir = TempDir::new("many");
    let job = light_job(&dir, &fake, &url);
    let mut day = 0;
    loop {
        day += 1;
        fake.state.lock().unwrap().served_today = 0;
        let (code, mib, took, e) = measured(&job, "run");
        let there = held.lock().unwrap().emails.len();
        println!(
            " day {day}: run exit {code}, {mib} MiB at most, {took:.1?}, {there} at the target {e}"
        );
        if code != 75 {
            assert_eq!(code, 0, "{e}");
            break;
        }
        assert!(day <= days + 1, "it does not get on");
    }
    assert_eq!(held.lock().unwrap().emails.len() as u64, n);
    for (what, c) in [("a run with nothing new", "run"), ("verify", "verify")] {
        let (code, mib, took, e) = measured(&job, c);
        assert_eq!(code, 0, "{e}");
        println!(" {what}: {mib} MiB at most, {took:.1?}");
    }
    assert_eq!(held.lock().unwrap().emails.len() as u64, n);
    let inventory = std::fs::metadata(dir.path().join("i.sqlite"))
        .unwrap()
        .len();
    println!(
        " {n} messages, {bytes} bytes of mail, inventory {} MiB",
        inventory >> 20
    );
}

/// Memory with large messages: 60 of 25 MiB, then 6 of 49 MiB.
#[test]
#[ignore = "a measurement"]
fn large_messages() {
    for (n, mib) in [(60u64, 25usize), (6, 49)] {
        let line = "0123456789012345678901234567890123456789012345678901234567890123\r\n";
        let text = line.repeat(mib * 1024 * 1024 / line.len());
        let all = (1..=n)
            .map(|u| msg(u, &[], plain(&format!("m{u}"), "a@example.org", &text)))
            .collect();
        let fake = Fake::start(state(vec![folder("INBOX", &[], all)]));
        let (url, held) = light();
        let dir = TempDir::new("large");
        let job = light_job(&dir, &fake, &url);
        let (code, most, took, e) = measured(&job, "run");
        println!(
            " {n} messages of {mib} MiB: exit {code}, {most} MiB at most, {took:.1?}, {} at the target {e}",
            held.lock().unwrap().emails.len()
        );
    }
}

/// The program is gone while the server has only begun with its import: here the proxy hands the server two halves of
/// it, the second one later. Nothing may come twice.
#[test]
fn the_server_goes_on_after_the_program_is_gone() {
    let Some(t) = given("the_server_goes_on_after_the_program_is_gone") else {
        return;
    };
    let c = Case::new(&t, state(vec![folder("INBOX", &[], some(20, "m"))]), "");
    let once = Arc::new(AtomicBool::new(false));
    let port = c.server.http;
    c.on(move |head, body| {
        if once.load(Ordering::SeqCst) {
            return Do::Reply(400, json!({}));
        }
        if !has(body, "\"Email/import\"") {
            return Do::Pass;
        }
        once.store(true, Ordering::SeqCst);
        let mut q: Value = serde_json::from_slice(body).unwrap();
        let mut all = q["methodCalls"][0][1]["emails"]
            .as_object()
            .unwrap()
            .clone();
        let later: serde_json::Map<String, Value> = all
            .keys()
            .skip(8)
            .cloned()
            .collect::<Vec<_>>()
            .into_iter()
            .map(|k| {
                let v = all.remove(&k).unwrap();
                (k, v)
            })
            .collect();
        let path = head.split(' ').nth(1).unwrap().to_owned();
        let auth = AUTH.lock().unwrap().clone();
        q["methodCalls"][0][1]["emails"] = Value::Object(all);
        post(port, &path, &auth, &q);
        q["methodCalls"][0][1]["emails"] = Value::Object(later);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(4));
            post(port, &path, &auth, &q);
        });
        Do::Reply(504, json!({}))
    });
    c.must("the server goes on", "run", 1, 8, 0, None);
    c.off();
    c.must("the server goes on", "run", 0, 20, 0, None);
    std::thread::sleep(Duration::from_secs(5));
    c.must("the server goes on", "verify", 0, 20, 0, Some(20));
}

static AUTH: Mutex<String> = Mutex::new(String::new());

fn post(port: u16, path: &str, auth: &str, q: &Value) -> String {
    let body = q.to_string();
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(s, "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
    let mut a = String::new();
    s.read_to_string(&mut a).unwrap();
    assert!(a.starts_with("HTTP/1.1 200"), "{a}");
    a.split_once("\r\n\r\n").unwrap().1.to_owned()
}

/// A message that arrived with another date than the source's, or without its keywords, is not proven by its
/// content alone on the next run: the keywords are set, the wrongly dated one is brought again and our own
/// wrong copy removed once the right one is there.
#[test]
fn a_wrong_date_or_missing_keywords_are_not_forgotten() {
    let Some(t) = given("a_wrong_date_or_missing_keywords_are_not_forgotten") else {
        return;
    };
    let mut m = some(6, "m");
    for x in &mut m {
        x.flags = vec!["\\Seen".into()];
    }
    let c = Case::new(&t, state(vec![folder("INBOX", &[], m)]), "");
    c.on(|_, body| {
        if !has(body, "\"Email/import\"") {
            return Do::Pass;
        }
        let mut q: Value = serde_json::from_slice(body).unwrap();
        let mut all: Vec<&mut Value> = q["methodCalls"][0][1]["emails"]
            .as_object_mut()
            .unwrap()
            .values_mut()
            .collect();
        all[0]["receivedAt"] = json!("2030-01-01T00:00:00Z");
        all[1]["keywords"] = json!({});
        Do::Send(q)
    });
    c.must("one wrongly dated, one unread", "run", 3, 6, 0, None);
    c.off();
    c.must("put right", "run", 0, 6, 0, None);
    c.must("put right", "verify", 0, 6, 0, Some(6));
    for m in c.server.read(&c.server.new_account()).values().flatten() {
        let date = m.internal_date.as_deref().unwrap_or_default();
        assert!(!date.contains("2030"), "{date}");
        assert!(m.flags.iter().any(|f| f == "\\Seen"), "{:?}", m.flags);
    }
}

/// Three messages, the second arrives wrongly dated: after this the next run brings it again.
fn one_wrongly_dated(t: &Tools) -> Case {
    let c = Case::new(t, state(vec![folder("INBOX", &[], some(3, "m"))]), "");
    c.on(|_, body| {
        if !has(body, "\"Email/import\"") {
            return Do::Pass;
        }
        let mut q: Value = serde_json::from_slice(body).unwrap();
        let emails = q["methodCalls"][0][1]["emails"].as_object_mut().unwrap();
        emails.values_mut().nth(1).unwrap()["receivedAt"] = json!("2030-01-01T00:00:00Z");
        Do::Send(q)
    });
    c.must("one wrongly dated", "run", 3, 3, 0, None);
    c.off();
    c
}

/// The right copy is gone while the inventory still names it, and the source no longer has the message: the
/// wrong copy is all there is left and stays.
#[test]
fn a_wrong_copy_stays_when_the_right_one_is_gone() {
    let Some(t) = given("a_wrong_copy_stays_when_the_right_one_is_gone") else {
        return;
    };
    let c = one_wrongly_dated(&t);
    c.must("brought again and ours removed", "run", 0, 3, 0, None);

    let c = one_wrongly_dated(&t);
    // the right one is brought again, but the removal does not get through this time
    let asked: Arc<Mutex<Option<(String, Value)>>> = Arc::default();
    let seen = asked.clone();
    c.on(move |head, body| {
        if !has(body, "\"destroy\"") {
            return Do::Pass;
        }
        let path = head.split(' ').nth(1).unwrap().to_owned();
        *seen.lock().unwrap() = Some((path, serde_json::from_slice(body).unwrap()));
        Do::Reply(500, json!({}))
    });
    let (code, said) = c.cmli("run");
    assert_ne!(code, 0, "{said}");
    assert_eq!(c.count().0, 4, "{said}");
    c.off();
    let (path, q) = asked.lock().unwrap().take().unwrap();
    destroy_all_others(c.server.http, &path, &q);
    c.source_cleared();
    let (_, said) = c.cmli("run");
    let dates = c.dates();
    assert_eq!(dates.len(), 1, "{said}");
    assert!(dates[0].contains("2030"), "{dates:?}");
}

/// The owner deletes the right copy between the check and the removal: nothing else is removed.
#[test]
fn a_right_copy_deleted_between_check_and_removal_keeps_the_wrong_one() {
    let Some(t) = given("a_right_copy_deleted_between_check_and_removal_keeps_the_wrong_one")
    else {
        return;
    };
    let c = one_wrongly_dated(&t);
    let port = c.server.http;
    c.on(move |head, body| {
        if has(body, "\"destroy\"") {
            let q: Value = serde_json::from_slice(body).unwrap();
            destroy_all_others(port, head.split(' ').nth(1).unwrap(), &q);
        }
        Do::Pass
    });
    let (code, said) = c.cmli("run");
    assert_ne!(code, 0, "{said}");
    let dates = c.dates();
    assert_eq!(dates.len(), 1, "{said}");
    assert!(dates[0].contains("2030"), "{dates:?}");
}

/// Destroys every email of the account but those a `destroy` request names, as the owner would.
fn destroy_all_others(port: u16, path: &str, q: &Value) {
    let auth = AUTH.lock().unwrap().clone();
    let call = |method: &str, mut args: Value| -> Value {
        args["accountId"] = q["methodCalls"][0][1]["accountId"].clone();
        let request = json!({"using": q["using"], "methodCalls": [[method, args, "0"]]});
        serde_json::from_str(&post(port, path, &auth, &request)).unwrap()
    };
    let all = call("Email/query", json!({}));
    let ours = q["methodCalls"][0][1]["destroy"].as_array().unwrap();
    let others: Vec<&Value> = all["methodResponses"][0][1]["ids"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|id| !ours.contains(id))
        .collect();
    assert_eq!(others.len(), 3);
    call("Email/set", json!({ "destroy": others }));
}

/// A wrong copy the owner filed or flagged is the owner's: it is kept and named.
#[test]
fn a_wrong_copy_the_owner_touched_is_kept_and_named() {
    let Some(t) = given("a_wrong_copy_the_owner_touched_is_kept_and_named") else {
        return;
    };
    let c = one_wrongly_dated(&t);
    let who = c.server.new_account();
    let there = c.server.read(&who);
    let (name, _) = there.iter().find(|(_, m)| !m.is_empty()).unwrap();
    c.server.flag_all(&who, name, "\\Flagged");
    let (_, said) = c.cmli("run");
    assert!(c.dates().iter().any(|d| d.contains("2030")), "{said}");
    assert!(said.contains("somebody filed or marked it"), "{said}");
}

/// A kill between the record of a wrong copy and the reopening of its arrival cannot leave the one without
/// the other, and a row that an earlier version left so is brought again.
#[test]
fn the_record_of_a_wrong_copy_and_the_reopening_are_one() {
    let Some(t) = given("the_record_of_a_wrong_copy_and_the_reopening_are_one") else {
        return;
    };
    let c = one_wrongly_dated(&t);
    let inventory = c.dir.path().join("inventory.sqlite");
    let sql = |text: &str| {
        rusqlite::Connection::open(&inventory)
            .unwrap()
            .execute_batch(text)
            .unwrap();
    };
    sql(
        "CREATE TRIGGER cut BEFORE UPDATE OF state ON arrived WHEN NEW.state = 'open'
         BEGIN SELECT RAISE(ABORT, 'cut'); END;",
    );
    let (code, said) = c.cmli("run");
    assert_ne!(code, 0, "{said}");
    let records: i64 = rusqlite::Connection::open(&inventory)
        .unwrap()
        .query_row("SELECT COUNT(*) FROM wrongs", [], |r| r.get(0))
        .unwrap();
    assert_eq!(records, 0, "{said}");
    sql("DROP TRIGGER cut;
         INSERT INTO wrongs SELECT folder, uidvalidity, uid, account, blob, sha256 FROM arrived WHERE state = 'bad';");
    c.must("the stuck row is brought again", "run", 0, 3, 0, None);
}

/// A server that keeps saying another date: brought once more, then named and left at the source.
#[test]
fn a_date_that_stays_wrong_is_a_named_exception() {
    let Some(t) = given("a_date_that_stays_wrong_is_a_named_exception") else {
        return;
    };
    let c = Case::new(&t, state(vec![folder("INBOX", &[], some(3, "m"))]), "");
    c.on(|_, body| {
        if !(has(body, "\"Email/get\"") && has(body, "\"receivedAt\"")) {
            return Do::Pass;
        }
        Do::Edit(Box::new(|v| {
            for e in v["methodResponses"][0][1]["list"].as_array_mut().unwrap() {
                e["receivedAt"] = json!("2030-01-01T00:00:00Z");
            }
        }))
    });
    c.must("first", "run", 3, 3, 0, None);
    c.must("brought once more", "run", 3, 6, 3, None);
    c.must("and no third time", "run", 3, 6, 3, None);
    c.must("named", "verify", 0, 6, 3, Some(0));
    c.says("verify", &["3: arrived otherwise than they were sent"]);
}

/// The source gives no arrival date for one message and one from before 1970 for another, which the test
/// server does not keep: both are named and stay at the source, and nothing else is held up.
#[test]
fn no_date_and_a_date_before_1970() {
    let Some(t) = given("no_date_and_a_date_before_1970") else {
        return;
    };
    let mut m = some(4, "m");
    m[1] = m[1].clone().dated("");
    m[2] = m[2].clone().dated("01-Jun-1965 10:00:00 +0000");
    let c = Case::new(&t, state(vec![folder("INBOX", &[], m)]), "");
    let (code, said) = c.cmli("run");
    assert_eq!(code, 0, "{said}");
    for why in [
        "1: without an arrival date at the source",
        "1: arrived before 1970 at the source",
    ] {
        assert!(said.contains(why), "{said}");
    }
    let there = c.server.read(&c.server.new_account());
    let dates: Vec<&str> = there
        .values()
        .flatten()
        .filter_map(|m| m.internal_date.as_deref())
        .collect();
    let now = dates.iter().filter(|d| d.contains("Mar-2024")).count();
    assert_eq!((dates.len(), now), (3, 2), "{dates:?}");
    // nor is it brought a second time
    let (_, said) = c.cmli("run");
    assert_eq!(c.count().0, 3, "{said}");
    c.says(
        "verify",
        &[
            "the source lists 4: 2 proven, 2 stay at the source",
            "1: no arrival date at the source",
            "1: arrived before 1970 at the source",
        ],
    );
    // it was never proven: the source losing it now is not nothing
    c.fake.state.lock().unwrap().folders[0]
        .messages
        .retain(|m| !has(&m.raw, "<m3@"));
    let (code, said) = c.cmli("verify");
    assert_eq!(code, 3, "{said}");
    assert!(said.contains("never proven"), "{said}");
}

/// `--limit` brings the oldest so many, the same ones every time; a run without it brings the rest.
#[test]
fn a_limited_run_takes_the_same_messages_and_the_next_one_goes_on() {
    let Some(t) = given("a_limited_run_takes_the_same_messages_and_the_next_one_goes_on") else {
        return;
    };
    let mut m = some(6, "m");
    for (day, x) in m.iter_mut().enumerate() {
        // the last uid is the oldest
        *x = x
            .clone()
            .dated(&format!("{:02}-Mar-2024 12:00:00 +0000", 20 - day));
    }
    let c = Case::new(&t, state(vec![folder("INBOX", &[], m)]), "");
    let run = |more: &[&str]| {
        let o = Command::new(env!("CARGO_BIN_EXE_cmli"))
            .args(["run", "--job"])
            .arg(&c.job)
            .args(more)
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&o.stdout).into_owned();
        assert!(o.status.success(), "{said}");
        said
    };
    let plan = run(&["--limit", "2", "--dry-run"]);
    for words in ["2 messages", "1 into rest", "1 into shop"] {
        assert!(plan.contains(words), "{words}: {plan}");
    }
    assert_eq!(c.count(), (0, 0));
    for _ in 0..2 {
        let said = run(&["--limit", "2"]);
        assert!(said.contains("4: after the limit"), "{said}");
        let ids: Vec<String> = c.there().into_values().flatten().collect();
        assert_eq!(ids, ["m5", "m6"]);
    }
    run(&[]);
    assert_eq!(c.count(), (6, 0));
}

#[path = "direct_odd/only_new.rs"]
mod only_new;

/// A message with a bare LF. Server 1.2.4 stores it as sent: it arrived. 1.4.0 puts a CR before that LF, and a
/// copy that is not the bytes sent never counts: the message stays at the source, and `run` and `verify` say
/// why. With a run that reads the import back itself, and with one cut off before that, after or before the
/// server's answer to the import: the next run finds the copy and does not bring the message again.
#[test]
fn a_bare_line_feed_arrives_or_is_named_as_the_reason() {
    let Some(t) = given("a_bare_line_feed_arrives_or_is_named_as_the_reason") else {
        return;
    };
    let why = "the server changes its line ends";
    for cut in ["", "before it is read back", "with the answer lost"] {
        let raw = b"Message-ID: <lf@example.org>\r\nFrom: a@example.org\r\nSubject: s\r\n\r\none\ntwo\r\n";
        let inbox = folder("INBOX", &[], vec![msg(1, &[], raw.to_vec())]);
        let c = Case::new(&t, state(vec![inbox]), "");
        if !cut.is_empty() {
            let answered = cut == "before it is read back";
            let imported = AtomicBool::new(false);
            c.on(move |_, body| {
                if !imported.load(Ordering::SeqCst) {
                    if has(body, "\"Email/import\"") {
                        imported.store(true, Ordering::SeqCst);
                        if !answered {
                            return Do::Lose;
                        }
                    }
                } else if !answered || (has(body, "\"Email/get\"") && has(body, "\"receivedAt\"")) {
                    return Do::Reply(400, json!({}));
                }
                Do::Pass
            });
            c.must(cut, "run", 1, 1, 0, None);
            c.off();
        }
        let refused = t.rewrites_line_ends();
        let code = if refused { 3 } else { 0 };
        for run in ["run", "run again"] {
            let (status, said) = c.cmli("run");
            assert_eq!((status, c.count()), (code, (1, 0)), "{run}: {said}");
            assert_eq!(said.contains(why), refused, "{run}: {said}");
            assert!(!said.contains("arrived otherwise"), "{run}: {said}");
        }
        let (status, said) = c.cmli("verify");
        assert_eq!(status, 0, "{said}");
        assert_eq!(said.contains(why), refused, "{said}");
        assert_eq!(c.receipt(), Some(usize::from(!refused)), "{said}");
    }
}

/// Two messages that differ only in their line ends, and only the CRLF one reached the server before the
/// answer was lost. Its copy is its own, not the rewritten form of the other: taken for that, the other would
/// never be brought where the server stores what it is sent.
#[test]
fn a_crlf_twin_keeps_its_own_copy_and_the_bare_line_feed_one_is_still_brought() {
    let Some(t) =
        given("a_crlf_twin_keeps_its_own_copy_and_the_bare_line_feed_one_is_still_brought")
    else {
        return;
    };
    let head = "Message-ID: <twin@example.org>\r\nFrom: a@example.org\r\nSubject: s\r\n\r\n";
    let raw = |body: &str| format!("{head}{body}").into_bytes();
    let inbox = folder(
        "INBOX",
        &[],
        vec![
            msg(1, &[], raw("one\ntwo\r\n")),
            msg(2, &[], raw("one\r\ntwo\r\n")),
        ],
    );
    let c = Case::new(&t, state(vec![inbox]), "");
    let once = AtomicBool::new(false);
    c.on(move |_, body| {
        if once.load(Ordering::SeqCst) {
            return Do::Reply(400, json!({}));
        }
        if !has(body, "\"Email/import\"") {
            return Do::Pass;
        }
        once.store(true, Ordering::SeqCst);
        let mut request: Value = serde_json::from_slice(body).unwrap();
        let emails = request["methodCalls"][0][1]["emails"]
            .as_object_mut()
            .unwrap();
        assert_eq!(emails.len(), 2);
        // the keys are the inventory's ids: the lower one is UID 1, with the bare line feed
        let first = emails.keys().min_by_key(|k| k.parse::<u64>().unwrap());
        let first = first.unwrap().clone();
        emails.remove(&first);
        Do::Cut(request)
    });
    c.must("only the twin arrives", "run", 1, 1, 0, None);
    c.off();
    let refused = t.rewrites_line_ends();
    let (status, said) = c.cmli("run");
    // one each; the count goes by Message-ID, which they share
    assert_eq!(
        (status, c.count()),
        (if refused { 3 } else { 0 }, (2, 1)),
        "{said}"
    );
    assert_eq!(
        said.contains("the server changes its line ends"),
        refused,
        "{said}"
    );
    let (status, said) = c.cmli("verify");
    assert_eq!(status, 0, "{said}");
    assert_eq!(c.receipt(), Some(if refused { 1 } else { 2 }), "{said}");
}

/// A server can name the password as its word for a refusal, inside an answer or as the problem of a failed
/// request. It is shown nowhere and not written down.
#[test]
fn a_refusal_word_that_is_the_password_is_shown_nowhere() {
    let Some(t) = given("a_refusal_word_that_is_the_password_is_shown_nowhere") else {
        return;
    };
    let c = Case::new(&t, state(vec![folder("INBOX", &[], some(2, "m"))]), "");
    let password = c.server.new_account().password;
    let hidden = |what: &str, status: i32, (code, said): (i32, String)| {
        assert_eq!(code, status, "{what}: {said}");
        assert!(!said.contains(&password), "{what}: {said}");
        assert!(said.contains("<redacted>"), "{what}: {said}");
    };
    // every request after the sign-in fails
    let fail = |c: &Case| {
        let word = password.clone();
        c.on(move |_, body| {
            if has(body, "\"methodCalls\"") {
                return Do::Reply(400, json!({"type": word, "status": 400}));
            }
            Do::Pass
        });
    };
    // The file that held the password is written anew while the command runs: what is blanked out is what was
    // sent, not what the file holds by then.
    let (word, file) = (password.clone(), c.dir.path().join("target.pw"));
    let old = std::fs::read_to_string(&file).unwrap();
    let replaced = file.clone();
    c.on(move |_, body| {
        if has(body, "\"methodCalls\"") {
            std::fs::write(&replaced, "another").unwrap();
            return Do::Reply(400, json!({"type": word, "status": 400}));
        }
        Do::Pass
    });
    hidden("run, the file replaced", 1, c.cmli("run"));
    std::fs::write(&file, old).unwrap();
    fail(&c);
    hidden("run", 1, c.cmli("run"));
    // every message refused, each with that word
    let word = password.clone();
    c.on(move |_, body| {
        if !has(body, "\"Email/import\"") {
            return Do::Pass;
        }
        let word = word.clone();
        Do::Edit(Box::new(move |v| {
            let answer = &mut v["methodResponses"][0][1];
            let made = answer["created"].as_object().unwrap();
            let refused: serde_json::Map<String, Value> = made
                .keys()
                .map(|k| (k.clone(), json!({"type": word})))
                .collect();
            answer["notCreated"] = Value::Object(refused);
            answer["created"] = json!({});
        }))
    });
    hidden("run, each refused", 3, c.cmli("run"));
    c.off();
    let db = rusqlite::Connection::open(c.dir.path().join("inventory.sqlite")).unwrap();
    let why: String = db
        .query_row("SELECT DISTINCT why FROM arrived", [], |r| r.get(0))
        .unwrap();
    assert_eq!(why, "<redacted>");
    hidden("verify", 0, c.cmli("verify"));
    fail(&c);
    hidden("verify, failing", 1, c.cmli("verify"));
    c.off();

    // `empty` asks the target again, after the phrase
    let c = Case::new(&t, state(vec![folder("INBOX", &[], some(2, "m"))]), "");
    c.must("run", "run", 0, 2, 0, None);
    c.must("verify", "verify", 0, 2, 0, Some(2));
    let empty = |more: &[&str]| {
        let o = Command::new(env!("CARGO_BIN_EXE_cmli"))
            .args(["empty", "--mode", "delete", "--job"])
            .arg(&c.job)
            .args(more)
            .output()
            .unwrap();
        let said = [o.stdout, o.stderr].concat();
        (
            o.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&said).into_owned(),
        )
    };
    let (status, plan) = empty(&[]);
    let phrase = plan.split("--confirm \"").nth(1);
    let phrase = phrase.and_then(|p| p.split('"').next());
    let phrase = phrase.unwrap_or_else(|| panic!("{status}: {plan}"));
    fail(&c);
    hidden("empty", 1, empty(&["--confirm", phrase]));
}
