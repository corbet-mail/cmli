// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! A throwaway Stalwart mail server for the tests that use the real engine.
//!
//! It needs no privilege: its own data directory, loopback ports above 1024, no mail leaves the
//! machine. The test programs are named in the environment; without them the tests that need them
//! say so and pass without running.
//!
//! * `CMLI_TEST_VANDELAY`: the Vandelay program
//! * `CMLI_TEST_STALWART`: the Stalwart server
//! * `CMLI_TEST_STALWART_CLI`: the Stalwart command line tool (sets the server up)

use crate::support::TempDir;
use base64::Engine as _;
use cmli::imap::client::{Connection, Msg, Options};
use cmli::secret::SecretRef;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

pub const DOMAIN: &str = "example.test";
const ADMIN: &str = "admin:throwaway-admin-pw";
/// The team accounts `new` is a member of.
pub const TEAMS: [&str; 2] = ["shops", "social"];

pub struct Tools {
    pub vandelay: PathBuf,
    pub stalwart: PathBuf,
    pub cli: PathBuf,
}

impl Tools {
    /// Whether the server rewrites a bare LF to CRLF in what it is given: 1.4 does, 1.2 stores the bytes sent.
    /// A test says what each does, and another version has to be looked at before it is believed either way.
    pub fn rewrites_line_ends(&self) -> bool {
        let said = std::process::Command::new(&self.stalwart)
            .arg("--version")
            .output()
            .expect("the server's version");
        let said = String::from_utf8_lossy(&said.stdout).into_owned();
        match said.trim() {
            v if v.starts_with("1.2.") => false,
            v if v.starts_with("1.4.") => true,
            other => panic!("what does version {other} do with a bare LF?"),
        }
    }
}

/// Says that a test did not run. Written past the test harness, which keeps what `eprintln!` says of a test
/// that passes.
fn skipped(test: &str, set: &str) {
    use std::io::Write as _;
    let _ = writeln!(
        std::io::stderr(),
        "{test}: skipped, NOT run (set {set} to run it)"
    );
}

#[test]
fn a_test_that_does_not_run_says_so() {
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "real::skip_probe"])
        .env_remove("CMLI_TEST_VANDELAY")
        .env_remove("CMLI_TEST_STALWART")
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("skipped, NOT run"), "{said}");
}

/// The mail server and its command line tool, for the tests that do not need the importer.
pub fn server_tools(test: &str) -> Option<Tools> {
    let get = |name: &str| {
        std::env::var_os(name)
            .map(PathBuf::from)
            .filter(|p| p.is_file())
    };
    let (Some(stalwart), Some(cli)) = (get("CMLI_TEST_STALWART"), get("CMLI_TEST_STALWART_CLI"))
    else {
        skipped(test, "CMLI_TEST_STALWART and CMLI_TEST_STALWART_CLI");
        return None;
    };
    Some(Tools {
        vandelay: PathBuf::new(),
        stalwart,
        cli,
    })
}

/// The test programs, or `None` after saying why the test does not run.
pub fn tools(test: &str) -> Option<Tools> {
    let get = |name: &str| {
        std::env::var_os(name)
            .map(PathBuf::from)
            .filter(|p| p.is_file())
    };
    let found = (
        get("CMLI_TEST_VANDELAY"),
        get("CMLI_TEST_STALWART"),
        get("CMLI_TEST_STALWART_CLI"),
    );
    match found {
        (Some(vandelay), Some(stalwart), Some(cli)) => Some(Tools {
            vandelay,
            stalwart,
            cli,
        }),
        _ => {
            skipped(
                test,
                "CMLI_TEST_VANDELAY, CMLI_TEST_STALWART and CMLI_TEST_STALWART_CLI",
            );
            None
        }
    }
}

pub struct Account {
    pub user: String,
    pub password: String,
}

pub struct Server {
    child: Option<Child>,
    _dir: TempDir,
    pub http: u16,
    pub imap: u16,
    pub smtp: u16,
    pub sieve: u16,
    log: PathBuf,
    program: PathBuf,
}

/// The lowest port this process takes for its servers.
const FIRST_PORT: u32 = 12_000;

/// A port for a server that is about to be started. Ports come from below the range the kernel hands out on
/// its own (`ip_local_port_range`), so that no other test's `:0` listener or outgoing connection can get the
/// port between this check and the server's own bind. One counter serves the whole test process, and where it
/// starts depends on the process id, so that two test processes rarely meet.
fn free_port() -> u16 {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let ephemeral: u32 = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .ok()
        .and_then(|range| range.split_whitespace().next()?.parse().ok())
        .unwrap_or(32_768);
    let span = ephemeral
        .checked_sub(FIRST_PORT)
        .filter(|n| *n > 100)
        .expect("room for test ports below the ephemeral range");
    let start = std::process::id().wrapping_mul(241);
    for _ in 0..span {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let port = u16::try_from(FIRST_PORT + start.wrapping_add(n) % span).expect("a port number");
        if TcpListener::bind(("0.0.0.0", port)).is_ok() {
            return port;
        }
    }
    panic!("no free port below {ephemeral}");
}

#[derive(Clone, Copy)]
enum Speaks {
    Http,
    Imap,
}

/// Whether what listens on the port answers like the server that was started there.
fn answers(port: u16, speaks: Speaks) -> bool {
    let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) else {
        return false;
    };
    if stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .is_err()
    {
        return false;
    }
    if matches!(speaks, Speaks::Http)
        && stream
            .write_all(b"GET /.well-known/jmap HTTP/1.0\r\nHost: localhost\r\n\r\n")
            .is_err()
    {
        return false;
    }
    let mut first = String::new();
    if BufReader::new(stream).read_line(&mut first).is_err() {
        return false;
    }
    match speaks {
        Speaks::Http => first.starts_with("HTTP/"),
        Speaks::Imap => first.starts_with("* OK") && first.contains("Stalwart"),
    }
}

fn wait_for_port(port: u16, speaks: Speaks, what: &str, log: &Path) {
    let end = Instant::now() + Duration::from_secs(90);
    while Instant::now() < end {
        if answers(port, speaks) {
            return;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    let tail = std::fs::read_to_string(log).unwrap_or_default();
    panic!(
        "{what} did not come up on port {port}; its log ends:\n{}",
        &tail[tail.len().saturating_sub(1500)..]
    );
}

/// The next line of a conversation. A server that hangs up fails the test instead of being read for ever.
fn next_line(reader: &mut impl BufRead, line: &mut String) {
    line.clear();
    let read = reader.read_line(line).expect("read from the server");
    assert!(read > 0, "the server closed the connection");
}

impl Server {
    /// Starts a server with the accounts `old` (a source) and `new` (a target) on `example.test`.
    pub fn start(tools: &Tools) -> Server {
        Server::start_groups(tools, &TEAMS.map(str::to_owned), None)
    }

    /// The same with the group accounts `team1`.. of which `new` is a member.
    pub fn start_with_teams(tools: &Tools, teams: usize) -> Server {
        let teams: Vec<String> = (1..=teams).map(|n| format!("team{n}")).collect();
        Server::start_groups(tools, &teams, None)
    }

    /// As `start`, with a limit on the size of one upload, which is what a message is to the target.
    pub fn with_upload_limit(tools: &Tools, upload: Option<u64>) -> Server {
        Server::start_groups(tools, &TEAMS.map(str::to_owned), upload)
    }

    fn start_groups(tools: &Tools, teams: &[String], upload: Option<u64>) -> Server {
        let dir = TempDir::new("stalwart");
        let log = dir.path().join("server.log");
        let (recovery, http, imap, smtp, sieve) = (
            free_port(),
            free_port(),
            free_port(),
            free_port(),
            free_port(),
        );
        let config = dir.write(
            "config.json",
            format!(
                "{{\"@type\":\"Sqlite\",\"path\":\"{}\"}}",
                dir.path().join("db.sqlite").display()
            ),
        );
        let spawn = |extra: &[(&str, String)]| -> Child {
            let out = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&log)
                .expect("server log");
            let mut cmd = Command::new(&tools.stalwart);
            cmd.arg(format!("--config={}", config.display()))
                .env("STALWART_RECOVERY_ADMIN", ADMIN)
                .stdin(Stdio::null())
                .stdout(out.try_clone().expect("log handle"))
                .stderr(out);
            for (k, v) in extra {
                cmd.env(k, v);
            }
            cmd.spawn().expect("start the throwaway server")
        };

        // First start, in recovery mode: it lets the registry be written before the real listeners exist.
        let mut first = spawn(&[
            ("STALWART_RECOVERY_MODE", "true".into()),
            ("STALWART_RECOVERY_MODE_PORT", recovery.to_string()),
        ]);
        wait_for_port(recovery, Speaks::Http, "the server (recovery mode)", &log);
        let mut text = plan(http, imap, smtp, sieve, teams);
        if let Some(n) = upload {
            text += &format!(
                "{{\"@type\":\"update\",\"object\":\"Jmap\",\"value\":{{\"maxUploadSize\":{n}}}}}\n"
            );
        }
        let plan = dir.write("plan.ndjson", text);
        let out = Command::new(&tools.cli)
            .args(["apply", "--file"])
            .arg(&plan)
            .env("STALWART_URL", format!("http://127.0.0.1:{recovery}"))
            .env("STALWART_USER", "admin")
            .env(
                "STALWART_PASSWORD",
                ADMIN.split_once(':').map_or("", |x| x.1),
            )
            .output()
            .expect("run the Stalwart command line tool");
        assert!(
            out.status.success(),
            "the server could not be set up:\n{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        first.kill().expect("stop the setup server");
        first.wait().expect("setup server stopped");

        let second = spawn(&[("STALWART_PUBLIC_URL", format!("http://127.0.0.1:{http}"))]);
        wait_for_port(http, Speaks::Http, "the server", &log);
        wait_for_port(imap, Speaks::Imap, "the server's IMAP listener", &log);
        Server {
            child: Some(second),
            _dir: dir,
            http,
            imap,
            smtp,
            sieve,
            log,
            program: tools.stalwart.clone(),
        }
    }

    /// Kills the server and starts it on the same data.
    pub fn restart(&mut self) {
        if let Some(mut child) = self.child.take() {
            child.kill().unwrap();
            child.wait().unwrap();
        }
        let out = std::fs::OpenOptions::new()
            .append(true)
            .open(&self.log)
            .unwrap();
        self.child = Some(
            Command::new(&self.program)
                .arg(format!(
                    "--config={}",
                    self._dir.path().join("config.json").display()
                ))
                .env("STALWART_RECOVERY_ADMIN", ADMIN)
                .env(
                    "STALWART_PUBLIC_URL",
                    format!("http://127.0.0.1:{}", self.http),
                )
                .stdin(Stdio::null())
                .stdout(out.try_clone().unwrap())
                .stderr(out)
                .spawn()
                .unwrap(),
        );
        wait_for_port(self.http, Speaks::Http, "the server", &self.log);
        wait_for_port(
            self.imap,
            Speaks::Imap,
            "the server's IMAP listener",
            &self.log,
        );
    }

    pub fn old(&self) -> Account {
        Account {
            user: format!("old@{DOMAIN}"),
            password: "old-pw-0123456".into(),
        }
    }

    pub fn new_account(&self) -> Account {
        Account {
            user: format!("new@{DOMAIN}"),
            password: "new-pw-0123456".into(),
        }
    }

    pub fn imap_url(&self) -> String {
        format!("imap://127.0.0.1:{}", self.imap)
    }

    pub fn http_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.http)
    }

    pub fn log_tail(&self) -> String {
        let t = std::fs::read_to_string(&self.log).unwrap_or_default();
        t[t.len().saturating_sub(2000)..].to_owned()
    }

    /// Puts a message into a folder of an account, with flags and an internal date, by IMAP `APPEND`.
    pub fn append(&self, who: &Account, folder: &str, flags: &str, date: &str, raw: &[u8]) {
        let stream = TcpStream::connect(("127.0.0.1", self.imap)).expect("connect to IMAP");
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let mut w = stream.try_clone().unwrap();
        let mut r = BufReader::new(stream);
        let mut line = String::new();
        next_line(&mut r, &mut line);
        let mut command = |tag: &str, text: &[u8], expect_ok: bool| {
            w.write_all(tag.as_bytes()).unwrap();
            w.write_all(b" ").unwrap();
            w.write_all(text).unwrap();
            w.flush().unwrap();
            loop {
                next_line(&mut r, &mut line);
                if let Some(rest) = line.strip_prefix(&format!("{tag} ")) {
                    assert!(
                        !expect_ok || rest.starts_with("OK"),
                        "IMAP {tag} refused: {line}"
                    );
                    return;
                }
            }
        };
        command(
            "a1",
            format!("LOGIN \"{}\" \"{}\"\r\n", who.user, who.password).as_bytes(),
            true,
        );
        if folder != "INBOX" {
            command("a2", format!("CREATE \"{folder}\"\r\n").as_bytes(), false);
        }
        let mut cmd = format!(
            "APPEND \"{folder}\" ({flags}) \"{date}\" {{{}+}}\r\n",
            raw.len()
        )
        .into_bytes();
        cmd.extend_from_slice(raw);
        cmd.extend_from_slice(b"\r\n");
        command("a3", &cmd, true);
        command("a4", b"LOGOUT\r\n", false);
    }

    /// Puts many messages into folders of an account on one IMAP session: `(folder, flags, date, message)`.
    pub fn append_all(&self, who: &Account, messages: &[(String, String, String, Vec<u8>)]) {
        let stream = TcpStream::connect(("127.0.0.1", self.imap)).expect("connect to IMAP");
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let mut w = stream.try_clone().unwrap();
        let mut r = BufReader::new(stream);
        let mut line = String::new();
        next_line(&mut r, &mut line);
        let mut command = |tag: String, text: &[u8], must: bool| {
            w.write_all(tag.as_bytes()).unwrap();
            w.write_all(b" ").unwrap();
            w.write_all(text).unwrap();
            w.flush().unwrap();
            loop {
                next_line(&mut r, &mut line);
                if let Some(rest) = line.strip_prefix(&format!("{tag} ")) {
                    assert!(
                        !must || rest.starts_with("OK"),
                        "IMAP {tag} refused: {line}"
                    );
                    return;
                }
            }
        };
        command(
            "l".into(),
            format!("LOGIN \"{}\" \"{}\"\r\n", who.user, who.password).as_bytes(),
            true,
        );
        let mut made = std::collections::BTreeSet::new();
        for (i, (folder, flags, date, raw)) in messages.iter().enumerate() {
            if made.insert(folder) {
                command(
                    format!("c{i}"),
                    format!("CREATE \"{folder}\"\r\n").as_bytes(),
                    false,
                );
            }
            let mut text = format!(
                "APPEND \"{folder}\" ({flags}) \"{date}\" {{{}+}}\r\n",
                raw.len()
            )
            .into_bytes();
            text.extend_from_slice(raw);
            text.extend_from_slice(b"\r\n");
            command(format!("a{i}"), &text, true);
        }
        command("z".into(), b"LOGOUT\r\n", false);
    }

    /// Moves everything in each folder into `to`, which is made.
    pub fn move_all(&self, who: &Account, from: &[&str], to: &str) {
        let mut commands = vec![format!("CREATE \"{to}\"\r\n")];
        for folder in from {
            commands.push(format!("SELECT \"{folder}\"\r\n"));
            commands.push(format!("MOVE 1:* \"{to}\"\r\n"));
        }
        self.imap_session(who, &commands);
    }

    /// Deletes the first message of a folder, to make the target lack something the source has.
    pub fn delete_first(&self, who: &Account, folder: &str) {
        self.imap_session(
            who,
            &[
                format!("SELECT \"{folder}\"\r\n"),
                "STORE 1 +FLAGS (\\Deleted)\r\n".to_owned(),
                "EXPUNGE\r\n".to_owned(),
            ],
        );
    }

    /// Destroys one email of an account by its JMAP id.
    pub fn destroy(&self, who: &Account, account_id: &str, email: &str) {
        let auth = base64::engine::general_purpose::STANDARD
            .encode(format!("{}:{}", who.user, who.password));
        let answer: serde_json::Value = ureq::post(format!("{}/jmap/", self.http_url()))
            .header("Authorization", format!("Basic {auth}"))
            .send_json(serde_json::json!({
                "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
                "methodCalls": [["Email/set", {"accountId": account_id, "destroy": [email]}, "d"]]
            }))
            .expect("a JMAP request")
            .body_mut()
            .read_json()
            .expect("a JMAP answer");
        assert_eq!(
            answer["methodResponses"][0][1]["destroyed"],
            serde_json::json!([email]),
            "{answer}"
        );
    }

    /// Adds flags to the first message of a folder.
    pub fn flag_first(&self, who: &Account, folder: &str, flags: &str) {
        self.imap_session(
            who,
            &[
                format!("SELECT \"{folder}\"\r\n"),
                format!("STORE 1 +FLAGS ({flags})\r\n"),
            ],
        );
    }

    /// Adds flags to every message of a folder.
    pub fn flag_all(&self, who: &Account, folder: &str, flags: &str) {
        self.imap_session(
            who,
            &[
                format!("SELECT \"{folder}\"\r\n"),
                format!("STORE 1:* +FLAGS ({flags})\r\n"),
            ],
        );
    }

    /// Removes the first message of a folder for good.
    pub fn expunge_first(&self, who: &Account, folder: &str) {
        self.imap_session(
            who,
            &[
                format!("SELECT \"{folder}\"\r\n"),
                "STORE 1 +FLAGS (\\Deleted)\r\n".to_owned(),
                "EXPUNGE\r\n".to_owned(),
            ],
        );
    }

    /// Moves the first message of a folder into another one.
    pub fn move_first(&self, who: &Account, from: &str, to: &str) {
        self.imap_session(
            who,
            &[
                format!("SELECT \"{from}\"\r\n"),
                format!("MOVE 1 \"{to}\"\r\n"),
            ],
        );
    }

    /// Sends commands on one session and checks that each is answered `OK`.
    fn imap_session(&self, who: &Account, commands: &[String]) {
        let stream = TcpStream::connect(("127.0.0.1", self.imap)).expect("connect to IMAP");
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let mut w = stream.try_clone().unwrap();
        let mut r = BufReader::new(stream);
        let mut line = String::new();
        next_line(&mut r, &mut line);
        let login = format!("LOGIN \"{}\" \"{}\"\r\n", who.user, who.password);
        for (i, command) in std::iter::once(&login).chain(commands).enumerate() {
            let tag = format!("s{i}");
            w.write_all(format!("{tag} {command}").as_bytes()).unwrap();
            loop {
                next_line(&mut r, &mut line);
                if let Some(rest) = line.strip_prefix(&format!("{tag} ")) {
                    assert!(rest.starts_with("OK"), "IMAP {command:?} refused: {line}");
                    break;
                }
            }
        }
        w.write_all(b"z LOGOUT\r\n").unwrap();
    }

    /// Delivers a message by SMTP, as mail from outside arrives (delivery runs the account's filing rules).
    pub fn deliver(&self, from: &str, to: &str, raw: &[u8]) {
        let stream = TcpStream::connect(("127.0.0.1", self.smtp)).expect("connect to SMTP");
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let mut w = stream.try_clone().unwrap();
        let mut r = BufReader::new(stream);
        let mut read = |want: &str| {
            loop {
                let mut line = String::new();
                next_line(&mut r, &mut line);
                if line.len() < 4 || line.as_bytes()[3] == b' ' {
                    assert!(line.starts_with(want), "SMTP: wanted {want}, got {line}");
                    return;
                }
            }
        };
        read("220");
        for (command, want) in [
            ("EHLO test.example\r\n".to_owned(), "250"),
            (format!("MAIL FROM:<{from}>\r\n"), "250"),
            (format!("RCPT TO:<{to}>\r\n"), "250"),
            ("DATA\r\n".to_owned(), "354"),
        ] {
            w.write_all(command.as_bytes()).unwrap();
            read(want);
        }
        w.write_all(raw).unwrap();
        w.write_all(b"\r\n.\r\n").unwrap();
        read("250");
        w.write_all(b"QUIT\r\n").unwrap();
    }

    /// Installs and activates a Sieve script for an account (ManageSieve).
    pub fn install_sieve(&self, who: &Account, name: &str, script: &str) {
        let stream = TcpStream::connect(("127.0.0.1", self.sieve)).expect("connect to ManageSieve");
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let mut w = stream.try_clone().unwrap();
        let mut r = BufReader::new(stream);
        let mut read_ok = |what: &str| loop {
            let mut line = String::new();
            next_line(&mut r, &mut line);
            if line.starts_with("OK") {
                return;
            }
            assert!(
                !line.starts_with("NO") && !line.starts_with("BYE"),
                "ManageSieve {what}: {line}"
            );
        };
        read_ok("greeting");
        let auth = base64::engine::general_purpose::STANDARD
            .encode(format!("\0{}\0{}", who.user, who.password));
        w.write_all(format!("AUTHENTICATE \"PLAIN\" \"{auth}\"\r\n").as_bytes())
            .unwrap();
        read_ok("login");
        w.write_all(
            format!("PUTSCRIPT \"{name}\" {{{}+}}\r\n{script}\r\n", script.len()).as_bytes(),
        )
        .unwrap();
        read_ok("upload");
        w.write_all(format!("SETACTIVE \"{name}\"\r\n").as_bytes())
            .unwrap();
        read_ok("activation");
        w.write_all(b"LOGOUT\r\n").unwrap();
    }

    /// Waits until a folder of an account holds `count` messages (mail from SMTP is delivered a moment after it is accepted).
    pub fn wait_for(
        &self,
        who: &Account,
        folder: &str,
        count: usize,
    ) -> BTreeMap<String, Vec<Msg>> {
        let end = Instant::now() + Duration::from_secs(30);
        loop {
            let all = self.read(who);
            if all.get(folder).map_or(0, Vec::len) == count || Instant::now() > end {
                return all;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// Everything in an account, folder by folder, read with the tool's own IMAP reader.
    pub fn read(&self, who: &Account) -> BTreeMap<String, Vec<Msg>> {
        let mut conn = Connection::connect(
            &self.imap_url(),
            Options {
                allow_cleartext: true,
                ..Options::default()
            },
        )
        .expect("connect to IMAP");
        let dir = TempDir::new("read-secret");
        let secret = dir.write("pw", &who.password);
        conn.login(&who.user, None, &SecretRef::File(secret).resolve().unwrap())
            .expect("log in");
        let mut all = BTreeMap::new();
        for folder in conn.list().expect("list folders") {
            if !folder.selectable() {
                continue;
            }
            let sel = conn.examine(&folder.name).expect("open a folder");
            let mut msgs = Vec::new();
            if sel.exists > 0 {
                conn.listing(sel.exists, &mut |m| msgs.push(m))
                    .expect("list a folder");
            }
            all.insert(folder.name.clone(), msgs);
        }
        conn.logout();
        all
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn plan(http: u16, imap: u16, smtp: u16, sieve: u16, teams: &[String]) -> String {
    let listener = |key: &str, name: &str, protocol: &str, port: u16| {
        format!(
            "{{\"@type\":\"create\",\"object\":\"NetworkListener\",\"value\":{{\"{key}\":{{\"name\":\"{name}\",\"protocol\":\"{protocol}\",\"bind\":{{\"127.0.0.1:{port}\":true}},\"implicitTls\":false}}}}}}\n"
        )
    };
    // every account is made in one call, so that a user can name the teams it belongs to
    let team = |key: &str| {
        format!("\"{key}\":{{\"@type\":\"Group\",\"name\":\"{key}\",\"domainId\":\"#dom\"}}")
    };
    let user = |key: &str, pw: &str, teams: &str| {
        format!(
            "\"{key}\":{{\"@type\":\"User\",\"name\":\"{key}\",\"domainId\":\"#dom\",\"memberGroupIds\":{{{teams}}},\"credentials\":{{\"0\":{{\"@type\":\"Password\",\"secret\":\"{pw}\"}}}}}}"
        )
    };
    let mut p = format!(
        "{{\"@type\":\"create\",\"object\":\"Domain\",\"value\":{{\"dom\":{{\"name\":\"{DOMAIN}\"}}}}}}\n"
    );
    p += &listener("http1", "http", "http", http);
    p += &listener("imap1", "imap", "imap", imap);
    p += &listener("smtp1", "smtp", "smtp", smtp);
    p += &listener("sieve1", "sieve", "manageSieve", sieve);
    let mut accounts: Vec<String> = teams.iter().map(|t| team(t)).collect();
    accounts.push(user("old", "old-pw-0123456", ""));
    let member: Vec<String> = teams.iter().map(|t| format!("\"#{t}\":true")).collect();
    accounts.push(user("new", "new-pw-0123456", &member.join(",")));
    p += &format!(
        "{{\"@type\":\"create\",\"object\":\"Account\",\"value\":{{{}}}}}\n",
        accounts.join(",")
    );
    p += "{\"@type\":\"update\",\"object\":\"Imap\",\"value\":{\"allowPlainTextAuth\":true,\"rateLimit\":{\"count\":1000000,\"period\":60000}}}\n";
    // Requests are not limited; what cmli does when they are is tested with a stand-in in front.
    p += "{\"@type\":\"update\",\"object\":\"Http\",\"value\":{\"rateLimitAuthenticated\":{\"count\":1000000,\"period\":60000}}}\n";
    // Uploads as the production server has them (the default is 50 MB and 1000 files an hour).
    p += "{\"@type\":\"update\",\"object\":\"Jmap\",\"value\":{\"uploadQuota\":1099511627776,\"maxUploadCount\":1000000,\"maxUploadSize\":54525952}}\n";
    p += "{\"@type\":\"update\",\"object\":\"Email\",\"value\":{\"maxMessageSize\":52428800}}\n";
    // Mail from outside is accepted without a login on this listener, as on a real inbound port.
    p += "{\"@type\":\"update\",\"object\":\"MtaStageAuth\",\"value\":{\"require\":{\"else\":\"false\",\"match\":{}}}}\n";
    p
}
