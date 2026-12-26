// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! The direct import against a real server: one IMAP source, one login with its own account and team
//! accounts. What must arrive is what was generated here; both sides are read without cmli's own readers.

use crate::stalwart::{self, DOMAIN, Server};
use crate::support::TempDir;
use base64::Engine as _;
use cmli::direct::{self, Summary};
use cmli::imap::client::Options;
use cmli::inventory::Store;
use cmli::job::Job;
use cmli::sorting::{AccountWork, Item, Work};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const FOLDERS: [&str; 3] = ["Archive", "Projects/Alpha", "Projects/Beta"];
const ROLES: [&str; 2] = ["sent", "drafts"];
const SOURCE_FOLDERS: [&str; 3] = ["INBOX", "Kept", "Kept/Older"];

/// One generated message and where it has to arrive.
struct Spec {
    raw: Vec<u8>,
    source: &'static str,
    account: usize,
    /// An index into `FOLDERS`, or into `ROLES`.
    target: usize,
    role: bool,
    flags: &'static str,
    /// Day of March 2024.
    day: u32,
}

fn sha(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn plain(id: Option<&str>, subject: &str, body: &str) -> Vec<u8> {
    let id = id.map_or(String::new(), |id| format!("Message-ID: <{id}>\r\n"));
    format!("{id}From: a@example.org\r\nTo: b@example.org\r\nSubject: {subject}\r\nDate: Mon, 18 Mar 2024 12:00:00 +0000\r\n\r\n{body}\r\n").into_bytes()
}

fn specs(count: usize, accounts: usize, big: usize) -> Vec<Spec> {
    let flags = [
        "",
        "\\Seen",
        "\\Seen \\Answered",
        "\\Flagged",
        "\\Seen $Forwarded",
        "\\Seen Junk NonJunk",
    ];
    let spec = |n: usize, raw: Vec<u8>| {
        let role = n % 7 == 3;
        let target = if role { n / 7 % 2 } else { n % FOLDERS.len() };
        Spec {
            raw,
            source: SOURCE_FOLDERS[n / 3 % SOURCE_FOLDERS.len()],
            account: n % accounts,
            target,
            role,
            flags: if role && target == 1 {
                "\\Draft \\Seen"
            } else {
                flags[n % flags.len()]
            },
            day: 1 + (n % 28) as u32,
        }
    };
    // Two different messages under one Message-ID, and two identical ones side by side.
    let mut out: Vec<Spec> = vec![
        spec(
        0,
        plain(Some("twice@example.org"), "one", "the first"),
    ),
        spec(
        0,
        plain(Some("twice@example.org"), "two", "the second"),
    ),
        spec(1, plain(Some("same@example.org"), "same", "the same")),
        spec(1, plain(Some("same@example.org"), "same", "the same")),
        spec(1, plain(Some("same@example.org"), "same", "the same")),
        spec(2, plain(None, "no id", "without a Message-ID")),
        spec(
        4,
        [
            plain(Some("eight@example.org"), "8-bit", "").as_slice(),
            b"gr\xfc\xdfe \xff\xfe\r\n",
        ]
        .concat(),
    ),
        spec(5, b"Subject broken\r\nFrom <<<\r\nMessage-ID: <broken@example.org>\r\n =?bad?q?\r\n\r\nbody\r\n".to_vec()),
        spec(6, b"Message-ID: <invite@example.org>\r\nFrom: a@example.org\r\nSubject: invitation\r\nMIME-Version: 1.0\r\nContent-Type: text/calendar; method=REQUEST\r\n\r\nBEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:1@example.org\r\nDTSTART:20240401T100000Z\r\nSUMMARY:meet\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n".to_vec()),
    ];
    if big > 0 {
        let line = "0123456789abcdef".repeat(4) + "\r\n";
        out.push(spec(
            7,
            plain(
                Some("big@example.org"),
                "big",
                &line.repeat(big / line.len()),
            ),
        ));
    }
    for n in out.len()..count {
        let body = "words ".repeat(1 + n % 200);
        out.push(spec(
            n,
            plain(Some(&format!("m{n}@example.org")), &format!("n {n}"), &body),
        ));
    }
    out
}

/// Untagged answers, each with its literals.
type Answers = Vec<(String, Vec<Vec<u8>>)>;

/// An IMAP session of the test's own.
struct Imap {
    r: BufReader<TcpStream>,
    w: TcpStream,
    tag: u32,
}

impl Imap {
    fn open(server: &Server) -> Imap {
        let who = server.old();
        let w = TcpStream::connect(("127.0.0.1", server.imap)).unwrap();
        w.set_read_timeout(Some(Duration::from_secs(120))).unwrap();
        let mut imap = Imap {
            r: BufReader::new(w.try_clone().unwrap()),
            w,
            tag: 0,
        };
        imap.line();
        imap.command(
            format!("LOGIN \"{}\" \"{}\"", who.user, who.password).as_bytes(),
            true,
        );
        imap
    }

    fn line(&mut self) -> Vec<u8> {
        let mut line = Vec::new();
        let read = self.r.read_until(b'\n', &mut line).unwrap();
        assert!(read > 0, "the server closed the connection");
        line
    }

    /// The untagged answers, each with its literals.
    fn command(&mut self, text: &[u8], must: bool) -> Answers {
        let waited = Instant::now();
        loop {
            let (answers, status) = self.once(text);
            // A server that limits the requests of one login says so and takes the command later.
            if status.contains("[LIMIT]") && waited.elapsed() < Duration::from_secs(120) {
                std::thread::sleep(Duration::from_secs(2));
                continue;
            }
            assert!(!must || status.starts_with("OK"), "IMAP: {status}");
            return answers;
        }
    }

    fn once(&mut self, text: &[u8]) -> (Answers, String) {
        self.tag += 1;
        let tag = format!("t{} ", self.tag);
        let mut command = tag.clone().into_bytes();
        command.extend_from_slice(text);
        command.extend_from_slice(b"\r\n");
        self.w.write_all(&command).unwrap();
        let mut answers = Vec::new();
        loop {
            let mut text = String::from_utf8_lossy(&self.line()).into_owned();
            if let Some(rest) = text.strip_prefix(&tag) {
                return (answers, rest.to_owned());
            }
            let mut literals = Vec::new();
            while let Some(size) = text
                .trim_end()
                .strip_suffix('}')
                .and_then(|t| t.rsplit_once('{'))
                .and_then(|(_, n)| n.parse::<usize>().ok())
            {
                let mut literal = vec![0; size];
                self.r.read_exact(&mut literal).unwrap();
                literals.push(literal);
                text += &String::from_utf8_lossy(&self.line());
            }
            answers.push((text, literals));
        }
    }

    fn append(&mut self, s: &Spec) {
        let mut command = format!(
            "APPEND \"{}\" ({}) \"{:02}-Mar-2024 12:00:00 +0000\" {{{}+}}\r\n",
            s.source,
            s.flags,
            s.day,
            s.raw.len()
        )
        .into_bytes();
        command.extend_from_slice(&s.raw);
        self.command(&command, true);
    }
}

/// One message as the source lists it: folder, uid, flags and date as written, content.
#[derive(Clone, PartialEq, Eq)]
struct AtSource {
    folder: &'static str,
    uidvalidity: u64,
    uid: u64,
    flags: String,
    date: String,
    raw: Vec<u8>,
}

fn number_after(text: &str, word: &str) -> u64 {
    let rest = &text[text
        .find(word)
        .unwrap_or_else(|| panic!("no {word} in {text}"))
        + word.len()..];
    let digits: String = rest
        .trim_start()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().unwrap()
}

fn read_source(server: &Server) -> Vec<AtSource> {
    let mut imap = Imap::open(server);
    let mut out = Vec::new();
    for folder in SOURCE_FOLDERS {
        let opened = imap.command(format!("EXAMINE \"{folder}\"").as_bytes(), true);
        let validity = opened
            .iter()
            .find(|(t, _)| t.contains("UIDVALIDITY"))
            .map(|(t, _)| number_after(t, "UIDVALIDITY"))
            .unwrap();
        for (text, mut literals) in
            imap.command(b"UID FETCH 1:* (UID FLAGS INTERNALDATE BODY.PEEK[])", true)
        {
            if literals.is_empty() {
                continue;
            }
            let flags = text
                .split_once("FLAGS (")
                .unwrap()
                .1
                .split_once(')')
                .unwrap()
                .0;
            let mut flags: Vec<&str> = flags
                .split_whitespace()
                .filter(|f| *f != "\\Recent")
                .collect();
            flags.sort_unstable();
            out.push(AtSource {
                folder,
                uidvalidity: validity,
                uid: number_after(&text, "UID "),
                flags: flags.join(" "),
                date: text
                    .split_once("INTERNALDATE \"")
                    .unwrap()
                    .1
                    .split_once('"')
                    .unwrap()
                    .0
                    .to_owned(),
                raw: literals.remove(0),
            });
        }
    }
    out
}

fn account_name(n: usize) -> String {
    if n == 0 {
        format!("new@{DOMAIN}")
    } else {
        format!("team{n}@{DOMAIN}")
    }
}

/// The work the sorting would hand over for what the source holds.
fn work(specs: &[Spec], source: &[AtSource], accounts: usize) -> Work {
    let mut by_content: HashMap<(&str, String), Vec<&Spec>> = HashMap::new();
    for s in specs {
        by_content
            .entry((s.source, sha(&s.raw)))
            .or_default()
            .push(s);
    }
    let messages = source
        .iter()
        .enumerate()
        .map(|(i, m)| {
            let s = by_content
                .get_mut(&(m.folder, sha(&m.raw)))
                .and_then(Vec::pop)
                .expect("the source holds what was appended");
            Item {
                message: i as i64 + 1,
                folder: m.folder.to_owned(),
                uidvalidity: m.uidvalidity,
                uid: m.uid,
                size: m.raw.len() as u64,
                received: cmli::dates::parse_internaldate(&m.date),
                flags: m.flags.clone(),
                message_id: cmli::headers::message_id(&m.raw),
                account: s.account,
                target: if s.role { 0 } else { s.target },
                role: s.role.then(|| ROLES[s.target].to_owned()),
                ..Item::default()
            }
        })
        .collect();
    Work {
        accounts: (0..accounts)
            .map(|n| AccountWork {
                name: account_name(n),
                folders: FOLDERS.iter().map(|f| (*f).to_owned()).collect(),
            })
            .collect(),
        messages,
        ..Work::default()
    }
}

/// The target read over plain JMAP requests.
struct Jmap {
    url: String,
    auth: String,
    session: Value,
}

impl Jmap {
    fn open(server: &Server) -> Jmap {
        let who = server.new_account();
        let auth = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD
                .encode(format!("{}:{}", who.user, who.password))
        );
        let mut jmap = Jmap {
            url: server.http_url(),
            auth,
            session: Value::Null,
        };
        jmap.session =
            serde_json::from_slice(&jmap.get(&format!("{}/.well-known/jmap", jmap.url))).unwrap();
        jmap
    }

    fn get(&self, url: &str) -> Vec<u8> {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .redirect_auth_headers(ureq::config::RedirectAuthHeaders::SameHost)
            .build()
            .into();
        agent
            .get(url)
            .header("Authorization", &self.auth)
            .call()
            .unwrap()
            .body_mut()
            .with_config()
            .limit(200 << 20)
            .read_to_vec()
            .unwrap()
    }

    fn call(&self, method: &str, args: Value) -> Value {
        let body = json!({
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
            "methodCalls": [[method, args, "c"]]
        });
        let answer: Value = ureq::post(format!("{}/jmap/", self.url))
            .header("Authorization", &self.auth)
            .send_json(body)
            .unwrap()
            .body_mut()
            .with_config()
            .limit(200 << 20)
            .read_json()
            .unwrap();
        assert_eq!(answer["methodResponses"][0][0], method, "{answer}");
        answer["methodResponses"][0][1].clone()
    }

    fn account(&self, n: usize) -> String {
        let name = account_name(n);
        self.session["accounts"]
            .as_object()
            .unwrap()
            .iter()
            .find(|(_, a)| a["name"] == name.as_str())
            .map(|(id, _)| id.clone())
            .unwrap_or_else(|| panic!("no account {name}: {}", self.session["accounts"]))
    }

    fn emails(&self, account: &str) -> Vec<String> {
        let mut ids: Vec<String> = Vec::new();
        loop {
            let got = self.call(
                "Email/query",
                json!({"accountId": account, "position": ids.len(), "limit": 200}),
            );
            let page = got["ids"].as_array().unwrap();
            if page.is_empty() {
                return ids;
            }
            ids.extend(page.iter().map(|i| i.as_str().unwrap().to_owned()));
        }
    }

    /// Everything in the accounts, one line per email: account, folder, content, keywords, date.
    fn everything(&self, accounts: usize) -> BTreeMap<String, usize> {
        let mut out = BTreeMap::new();
        for n in 0..accounts {
            let account = self.account(n);
            let boxes = self.call("Mailbox/get", json!({"accountId": account}));
            let boxes: HashMap<&str, &Value> = boxes["list"]
                .as_array()
                .unwrap()
                .iter()
                .map(|b| (b["id"].as_str().unwrap(), b))
                .collect();
            let path = |id: &str| {
                let b = boxes[id];
                if let Some(role) = b["role"].as_str() {
                    return format!("role:{role}");
                }
                let mut names = vec![b["name"].as_str().unwrap()];
                let mut parent = b["parentId"].as_str();
                while let Some(p) = parent {
                    names.push(boxes[p]["name"].as_str().unwrap());
                    parent = boxes[p]["parentId"].as_str();
                }
                names.reverse();
                names.join("/")
            };
            for part in self.emails(&account).chunks(200) {
                let got = self.call(
                    "Email/get",
                    json!({"accountId": account, "ids": part,
                           "properties": ["blobId", "mailboxIds", "keywords", "receivedAt"]}),
                );
                for email in got["list"].as_array().unwrap() {
                    let blob = email["blobId"].as_str().unwrap();
                    let url = self.session["downloadUrl"]
                        .as_str()
                        .unwrap()
                        .replace("{accountId}", &account)
                        .replace("{blobId}", blob)
                        .replace("{name}", "m")
                        .replace("{type}", "message/rfc822");
                    let url = format!("{}{}", self.url, &url[url.find("/jmap/").unwrap()..]);
                    // The server marks on its own whether an email has attachments.
                    let mut keywords: Vec<&String> = email["keywords"]
                        .as_object()
                        .unwrap()
                        .keys()
                        .filter(|k| !k.ends_with("attachment"))
                        .collect();
                    keywords.sort();
                    let folders: Vec<String> = email["mailboxIds"]
                        .as_object()
                        .unwrap()
                        .keys()
                        .map(|i| path(i))
                        .collect();
                    let line = format!(
                        "{n} {} {} {:?} {}",
                        folders.join("+"),
                        sha(&self.get(&url)),
                        keywords,
                        email["receivedAt"].as_str().unwrap()
                    );
                    *out.entry(line).or_default() += 1;
                }
            }
        }
        out
    }

    fn empty(&self, accounts: usize) {
        for n in 0..accounts {
            let account = self.account(n);
            for part in self.emails(&account).chunks(200) {
                self.call("Email/set", json!({"accountId": account, "destroy": part}));
            }
        }
    }
}

/// What the target has to hold, from what was generated.
fn expected(specs: &[Spec]) -> BTreeMap<String, usize> {
    let mut out = BTreeMap::new();
    for s in specs {
        let folder = if s.role {
            format!("role:{}", ROLES[s.target])
        } else {
            FOLDERS[s.target].to_owned()
        };
        let mut keywords: Vec<String> = s
            .flags
            .split_whitespace()
            .filter_map(direct::keyword)
            .map(str::to_owned)
            .collect();
        keywords.sort();
        let line = format!(
            "{} {folder} {} {keywords:?} 2024-03-{:02}T12:00:00Z",
            s.account,
            sha(&s.raw),
            s.day
        );
        *out.entry(line).or_default() += 1;
    }
    out
}

/// Stands between cmli and the server and ends a run at one request: before it reaches the server, or after
/// the server answered it. From then on every request is refused, as if the program were gone.
struct Cut {
    port: u16,
    seen: Arc<AtomicUsize>,
    at: Arc<AtomicUsize>,
    after: Arc<AtomicBool>,
    /// Seconds to ask the next request to come back in.
    pause: Arc<AtomicUsize>,
    /// Ends the run when the first import was done: its answer is lost.
    import: Arc<AtomicBool>,
    /// Answers the next `Email/changes` that the server can no longer tell.
    forgot: Arc<AtomicBool>,
}

impl Cut {
    fn new(server: &Server) -> Cut {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let cut = Cut {
            port: listener.local_addr().unwrap().port(),
            seen: Arc::default(),
            at: Arc::new(AtomicUsize::new(usize::MAX)),
            after: Arc::default(),
            pause: Arc::default(),
            import: Arc::default(),
            forgot: Arc::default(),
        };
        let (seen, at, after, to) = (
            cut.seen.clone(),
            cut.at.clone(),
            cut.after.clone(),
            server.http,
        );
        let pause = cut.pause.clone();
        let (import, forgot) = (cut.import.clone(), cut.forgot.clone());
        std::thread::spawn(move || {
            for client in listener.incoming().flatten() {
                let (seen, at, after) = (seen.clone(), at.clone(), after.clone());
                let pause = pause.clone();
                let (import, forgot) = (import.clone(), forgot.clone());
                std::thread::spawn(move || {
                    let special = Special {
                        pause: &pause,
                        import: &import,
                        forgot: &forgot,
                    };
                    let _ = pass(client, to, &seen, &at, &after, &special);
                });
            }
        });
        cut
    }

    fn plan(&self, at: usize, after: bool) {
        self.seen.store(0, Ordering::SeqCst);
        self.at.store(at, Ordering::SeqCst);
        self.after.store(after, Ordering::SeqCst);
    }
}

struct Special<'a> {
    pause: &'a AtomicUsize,
    import: &'a AtomicBool,
    forgot: &'a AtomicBool,
}

fn holds(body: &[u8], word: &str) -> bool {
    body.windows(word.len()).any(|w| w == word.as_bytes())
}

/// One request and its answer; the connection ends after it.
fn pass(
    client: TcpStream,
    to: u16,
    seen: &AtomicUsize,
    at: &AtomicUsize,
    after: &AtomicBool,
    special: &Special,
) -> std::io::Result<()> {
    let mut r = BufReader::new(client.try_clone()?);
    let mut head = Vec::new();
    let mut length = 0;
    loop {
        let mut line = String::new();
        if r.read_line(&mut line)? == 0 {
            return Ok(());
        }
        if line == "\r\n" {
            break;
        }
        let lower = line.to_ascii_lowercase();
        if let Some(n) = lower.strip_prefix("content-length:") {
            length = n.trim().parse().unwrap_or(0);
        }
        if !lower.starts_with("connection:") {
            head.extend_from_slice(line.as_bytes());
        }
    }
    head.extend_from_slice(b"Connection: close\r\n\r\n");
    let mut body = vec![0; length];
    r.read_exact(&mut body)?;
    let n = seen.fetch_add(1, Ordering::SeqCst) + 1;
    let at_cell = at;
    let at = at.load(Ordering::SeqCst);
    let mut out = client;
    let refuse = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    if n > at || (n == at && !after.load(Ordering::SeqCst)) {
        return out.write_all(refuse);
    }
    // An upload is asked to wait: once for a short while, always for a long one.
    let pause = special.pause;
    let wait = pause.load(Ordering::SeqCst);
    if wait > 0 && head.starts_with(b"POST /jmap/upload/") {
        if wait < 60 {
            pause.store(0, Ordering::SeqCst);
        }
        let busy = format!(
            "HTTP/1.1 429 Too Many Requests\r\nRetry-After: {wait}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        return out.write_all(busy.as_bytes());
    }
    if holds(&body, "\"Email/changes\"") && special.forgot.swap(false, Ordering::SeqCst) {
        let request: Value = serde_json::from_slice(&body)?;
        let answer = json!({"methodResponses": [["error", {"type": "cannotCalculateChanges"}, request["methodCalls"][0][2]]], "sessionState": "s"}).to_string();
        return write!(
            out,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
            answer.len()
        );
    }
    let lost = holds(&body, "\"Email/import\"") && special.import.swap(false, Ordering::SeqCst);
    let mut server = TcpStream::connect(("127.0.0.1", to))?;
    server.write_all(&head)?;
    server.write_all(&body)?;
    let mut answer = Vec::new();
    server.read_to_end(&mut answer)?;
    if lost {
        // Everything after it is refused too.
        at_cell.store(0, Ordering::SeqCst);
        return out.write_all(refuse);
    }
    if n == at {
        return out.write_all(refuse);
    }
    out.write_all(&answer)
}

struct World {
    server: Server,
    dir: TempDir,
    specs: Vec<Spec>,
}

impl World {
    fn new(server: Server, specs: Vec<Spec>) -> World {
        let mut imap = Imap::open(&server);
        for folder in &SOURCE_FOLDERS[1..] {
            imap.command(format!("CREATE \"{folder}\"").as_bytes(), false);
        }
        for (n, s) in specs.iter().enumerate() {
            // The server ends a session that has sent very much.
            if n % 500 == 499 {
                imap = Imap::open(&server);
            }
            imap.append(s);
        }
        let dir = TempDir::new("direct");
        dir.write("old.pw", server.old().password);
        dir.write("new.pw", server.new_account().password);
        World { server, dir, specs }
    }

    fn job(&self, target: &str) -> Job {
        let (old, new) = (self.server.old(), self.server.new_account());
        let dir = self.dir.path().display();
        Job::parse(
            &format!(
                "[source]\nkind = \"imap\"\nurl = \"{}\"\nuser = \"{}\"\npassword = \"file:{dir}/old.pw\"\nallow_cleartext = true\n\n[target]\nurl = \"{target}\"\nuser = \"{}\"\npassword = \"file:{dir}/new.pw\"\naccount = \"{}\"\n\n[inventory]\npath = \"{dir}/inventory\"\n",
                self.server.imap_url(),
                old.user,
                new.user,
                new.user,
            ),
            "test",
        )
        .unwrap()
    }

    fn run(
        &self,
        target: &str,
        inventory: &str,
        work: &Work,
    ) -> (Summary, cmli::error::Result<()>) {
        let mut store = Store::open(Some(&self.dir.path().join(inventory)), "test").unwrap();
        let mut summary = Summary::default();
        let opts = Options {
            allow_cleartext: true,
            ..Options::default()
        };
        let mut out = Vec::new();
        let done = direct::run(
            &self.job(target),
            &mut store,
            work,
            opts,
            None,
            &mut out,
            &mut summary,
        );
        (summary, done)
    }

    fn proof(&self, inventory: &str, work: &Work) -> direct::Proof {
        let store = Store::open(Some(&self.dir.path().join(inventory)), "test").unwrap();
        direct::verify(&self.job(&self.server.http_url()), &store, work).unwrap()
    }
}

#[test]
fn a_run_stopped_at_any_request_goes_on_and_every_message_arrives_once() {
    let Some(tools) = stalwart::server_tools("direct_stopped") else {
        return;
    };
    let accounts = 3;
    let world = World::new(
        Server::start_with_teams(&tools, accounts - 1),
        specs(12, accounts, 0),
    );
    let before = read_source(&world.server);
    let work = work(&world.specs, &before, accounts);
    let jmap = Jmap::open(&world.server);
    let want = expected(&world.specs);
    let cut = Cut::new(&world.server);
    let through = format!("http://127.0.0.1:{}", cut.port);

    // The first run makes the folders, which stay; later ones ask less.
    let (_, done) = world.run(&world.server.http_url(), "first", &work);
    done.unwrap();
    assert_eq!(jmap.everything(accounts), want);
    jmap.empty(accounts);
    cut.plan(usize::MAX, false);
    let (_, done) = world.run(&through, "count", &work);
    done.unwrap();
    let requests = cut.seen.load(Ordering::SeqCst);
    assert_eq!(jmap.everything(accounts), want);
    assert!(requests > 20, "{requests}");

    for at in 1..=requests {
        for after in [false, true] {
            jmap.empty(accounts);
            let inventory = format!("cut-{at}-{after}");
            cut.plan(at, after);
            let (_, first) = world.run(&through, &inventory, &work);
            cut.plan(usize::MAX, false);
            let (summary, second) = world.run(&through, &inventory, &work);
            second.unwrap_or_else(|e| panic!("request {at}, after {after}: {e}"));
            assert_eq!(
                jmap.everything(accounts),
                want,
                "stopped at request {at} of {requests}, after {after} ({first:?}); then {summary:?}"
            );
            assert_eq!(summary.arrived, work.messages.len() as u64, "{summary:?}");
        }
    }
    let inventory = format!("cut-{requests}-true");
    let proof = world.proof(&inventory, &work);
    assert!(proof.ok() && proof.verified == proof.expected, "{proof:?}");
    // A server that asks for a short pause gets it; one that asks for a long one ends the run for later.
    jmap.empty(accounts);
    cut.pause.store(1, Ordering::SeqCst);
    let (summary, done) = world.run(&through, "short", &work);
    done.unwrap();
    assert_eq!(summary.imported, work.messages.len() as u64);
    jmap.empty(accounts);
    cut.pause.store(3600, Ordering::SeqCst);
    let (summary, done) = world.run(&through, "long", &work);
    assert!(matches!(done, Err(cmli::error::Error::Wall(_))), "{done:?}");
    assert_eq!(summary.left_to_do, work.messages.len() as u64);
    cut.pause.store(0, Ordering::SeqCst);
    let (_, done) = world.run(&through, "long", &work);
    done.unwrap();
    assert_eq!(jmap.everything(accounts), want);

    // A plan reads nothing and names what a run would make.
    jmap.empty(accounts);
    let store = Store::open(Some(&world.dir.path().join("plan")), "test").unwrap();
    let plan = direct::plan(&world.job(&world.server.http_url()), &store, &work, None).unwrap();
    assert_eq!(plan.accounts.iter().map(|a| a.messages).sum::<u64>(), 12);
    assert!(
        plan.accounts
            .iter()
            .all(|a| a.too_large == 0 && a.folders_new.is_empty()),
        "{plan:?}"
    );
    let mut other = work.clone();
    other.accounts[1].name = format!("nobody@{DOMAIN}");
    assert!(direct::plan(&world.job(&world.server.http_url()), &store, &other, None).is_err());

    assert!(
        read_source(&world.server) == before,
        "the source was changed"
    );
}

#[test]
fn two_thousand_messages_for_ten_accounts_arrive_exactly_once() {
    let Some(tools) = stalwart::server_tools("direct_two_thousand") else {
        return;
    };
    let accounts = 10;
    let world = World::new(
        Server::start_with_teams(&tools, accounts - 1),
        specs(2000, accounts, 45 << 20),
    );
    let reading = Instant::now();
    let before = read_source(&world.server);
    let reading = reading.elapsed();
    let work = work(&world.specs, &before, accounts);
    assert_eq!(work.messages.len(), 2000);
    let jmap = Jmap::open(&world.server);
    let cut = Cut::new(&world.server);
    let through = format!("http://127.0.0.1:{}", cut.port);

    // Stopped twice on the way, then finished.
    cut.plan(300, true);
    let (first, done) = world.run(&through, "inventory", &work);
    assert!(done.is_err());
    cut.plan(700, false);
    let (second, done) = world.run(&through, "inventory", &work);
    assert!(done.is_err());
    let started = Instant::now();
    let (summary, done) = world.run(&world.server.http_url(), "inventory", &work);
    done.unwrap();
    let import = started.elapsed();
    println!(
        "source read {reading:?}; stopped runs {first:?} {second:?}; last run {import:?} {summary:?}"
    );
    assert_eq!(summary.arrived, 2000, "{summary:?}");
    assert_eq!(
        summary.left_to_do + summary.refused + summary.bad + summary.vanished,
        0
    );

    let proving = Instant::now();
    let proof = world.proof("inventory", &work);
    println!("proof {:?}", proving.elapsed());
    assert!(proof.ok() && proof.verified == proof.expected, "{proof:?}");
    assert_eq!((proof.verified, proof.misplaced), (2000, 0));
    assert_eq!(jmap.everything(accounts), expected(&world.specs));
    assert!(
        read_source(&world.server) == before,
        "the source was changed"
    );

    // Nothing is left: a third start brings nothing and changes nothing.
    let (again, done) = world.run(&world.server.http_url(), "inventory", &work);
    done.unwrap();
    assert_eq!((again.imported, again.adopted, again.arrived), (0, 0, 2000));

    // A fresh import's times.
    jmap.empty(accounts);
    let started = Instant::now();
    let (summary, done) = world.run(&world.server.http_url(), "timed", &work);
    done.unwrap();
    println!(
        "per 1000 messages: read {:?}, upload {:?}, import with reading back {:?}",
        summary.read_time / 2,
        summary.upload_time / 2,
        summary.import_time / 2
    );
    println!(
        "fresh import of {} messages, {} bytes: {:?}",
        summary.imported,
        summary.bytes,
        started.elapsed()
    );
}

/// Stores or removes a flag on every message of a source folder.
fn flag_at_source(server: &Server, folder: &str, how: &str, flag: &str) {
    let mut imap = Imap::open(server);
    imap.command(format!("SELECT \"{folder}\"").as_bytes(), true);
    imap.command(format!("STORE 1:* {how} ({flag})").as_bytes(), true);
}

#[test]
fn what_an_interruption_and_a_later_change_leave_is_put_right() {
    let Some(tools) = stalwart::server_tools("direct_later") else {
        return;
    };
    let accounts = 2;
    let world = World::new(
        Server::start_with_teams(&tools, accounts - 1),
        specs(14, accounts, 0),
    );
    let before = read_source(&world.server);
    let w = work(&world.specs, &before, accounts);
    let mut unnamed = w.clone();
    unnamed.accounts[0].name = String::new();
    let jmap = Jmap::open(&world.server);
    let want = expected(&world.specs);
    let cut = Cut::new(&world.server);
    let through = format!("http://127.0.0.1:{}", cut.port);

    // The answer of the first import is lost, the server can no longer say what changed since, and what had
    // arrived is moved before the run goes on.
    cut.import.store(true, Ordering::SeqCst);
    let (_, first) = world.run(&through, "lost", &unnamed);
    assert!(first.is_err());
    let mut moved = 0;
    for n in 0..accounts {
        let account = jmap.account(n);
        let ids = jmap.emails(&account);
        if ids.is_empty() {
            continue;
        }
        let made = jmap.call(
            "Mailbox/set",
            json!({"accountId": account, "create": {"m": {"name": "Moved"}}}),
        );
        let folder = made["created"]["m"]["id"].as_str().unwrap().to_owned();
        for id in &ids {
            jmap.call("Email/set", json!({"accountId": account, "update": {id: {"mailboxIds": {folder.as_str(): true}}}}));
            moved += 1;
        }
    }
    assert!(moved > 0);
    cut.plan(usize::MAX, false);
    cut.forgot.store(true, Ordering::SeqCst);
    let (summary, second) = world.run(&through, "lost", &unnamed);
    second.unwrap();
    assert_eq!(summary.adopted, moved, "{summary:?}");
    assert_eq!(summary.arrived, 14, "{summary:?}");
    assert_eq!(jmap.everything(accounts).values().sum::<usize>(), 14);
    let proof = world.proof("lost", &unnamed);
    assert!(proof.ok() && proof.verified == proof.expected, "{proof:?}");
    assert_eq!(proof.misplaced, moved);

    // A source that numbers its messages anew brings nothing twice.
    // What the inventory holds is as if written under an older numbering.
    rusqlite::Connection::open(world.dir.path().join("lost"))
        .unwrap()
        .execute("UPDATE arrived SET uidvalidity = uidvalidity + 1", [])
        .unwrap();
    let (summary, done) = world.run(&through, "lost", &unnamed);
    done.unwrap();
    assert_eq!((summary.imported, summary.adopted), (0, 14), "{summary:?}");
    assert_eq!(jmap.everything(accounts).values().sum::<usize>(), 14);

    // Flags that change at the source are carried over; what the owner did at the target stays.
    jmap.empty(accounts);
    let (_, done) = world.run(&through, "flags", &w);
    done.unwrap();
    assert_eq!(jmap.everything(accounts), want);
    let account = jmap.account(0);
    for id in jmap.emails(&account) {
        jmap.call(
            "Email/set",
            json!({"accountId": account, "update": {id: {"keywords/owners": true}}}),
        );
    }
    flag_at_source(&world.server, "INBOX", "+FLAGS", "\\Flagged");
    flag_at_source(&world.server, "INBOX", "-FLAGS", "\\Seen");
    let after = read_source(&world.server);
    let mut now = w.clone();
    for (item, m) in now.messages.iter_mut().zip(&after) {
        item.flags = m.flags.clone();
    }
    let proof = world.proof("flags", &now);
    assert!(proof.flags_differ > 0, "{proof:?}");
    assert_eq!(
        proof.proven.len() as u64 + proof.flags_differ,
        14,
        "{proof:?}"
    );
    let (summary, done) = world.run(&through, "flags", &now);
    done.unwrap();
    assert_eq!(summary.flags_carried, proof.flags_differ, "{summary:?}");
    assert_eq!(summary.imported, 0);
    let proof = world.proof("flags", &now);
    assert!(proof.ok() && proof.verified == proof.expected, "{proof:?}");
    let changed = now
        .messages
        .iter()
        .zip(&w.messages)
        .filter(|(a, b)| a.flags != b.flags);
    for (item, _) in changed {
        let flagged = item.flags.contains("\\Flagged");
        assert!(flagged, "{}", item.flags);
    }
    let lines = jmap.everything(accounts);
    let owners = lines
        .iter()
        .filter(|(l, _)| l.contains("owners"))
        .map(|(_, n)| n)
        .sum::<usize>();
    assert_eq!(owners, jmap.emails(&account).len());
}

#[test]
fn a_blob_id_stays_when_a_conversation_is_joined_and_between_identical_messages() {
    let Some(tools) = stalwart::server_tools("direct_blob") else {
        return;
    };
    let server = Server::start(&tools);
    let jmap = Jmap::open(&server);
    let account = jmap.account(0);
    let made = jmap.call(
        "Mailbox/set",
        json!({"accountId": account, "create": {"m": {"name": "Talk"}}}),
    );
    let folder = made["created"]["m"]["id"].as_str().unwrap().to_owned();
    let message = |id: &str, more: &str| {
        format!(
            "Message-ID: <{id}@example.org>\r\n{more}From: a@example.org\r\nSubject: talk\r\n\r\nbody {id}\r\n"
        )
    };
    let import = |raw: &str| -> String {
        let url = format!("{}/jmap/upload/{account}/", jmap.url);
        let up: Value = ureq::post(url)
            .header("Authorization", &jmap.auth)
            .header("Content-Type", "message/rfc822")
            .send(raw.as_bytes())
            .unwrap()
            .body_mut()
            .read_json()
            .unwrap();
        let got = jmap.call("Email/import", json!({"accountId": account, "emails": {"e": {"blobId": up["blobId"], "mailboxIds": {folder.as_str(): true}}}}));
        got["created"]["e"]["blobId"]
            .as_str()
            .unwrap_or_else(|| panic!("{got}"))
            .to_owned()
    };
    let blobs = || -> Vec<String> {
        let got = jmap.call(
            "Email/get",
            json!({"accountId": account, "ids": jmap.emails(&account), "properties": ["blobId"]}),
        );
        let mut blobs: Vec<String> = got["list"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["blobId"].as_str().unwrap().to_owned())
            .collect();
        blobs.sort();
        blobs
    };
    let mut answered = vec![
        import(&message("one", "")),
        import(&message("two", "")),
        import(&message("twin", "")),
        import(&message("twin", "")),
        import(&message("twin", "")),
    ];
    answered.push(import(&message(
        "joins",
        "References: <one@example.org> <two@example.org>\r\n",
    )));
    answered.sort();
    let mut distinct = answered.clone();
    distinct.dedup();
    assert_eq!(distinct.len(), 6, "identical messages share a blob id");
    // The server regroups after the import.
    std::thread::sleep(Duration::from_secs(4));
    assert_eq!(blobs(), answered);
}
