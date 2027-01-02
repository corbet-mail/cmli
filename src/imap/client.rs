// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! The connection: TLS or STARTTLS, login, the commands we use, and how a server's refusal is told apart
//! (wait a moment, stop for now, or give up).

use super::wire::{self, Response, Status, Value, quote};
use crate::error::{Error, Result};
use crate::headers;
use crate::secret::Secret;
use base64::Engine as _;
use std::collections::{BTreeSet, HashSet};
use std::io::{self, BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

enum Stream {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Stream::Plain(s) => s.read(buf),
            Stream::Tls(s) => s.read(buf),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Stream::Plain(s) => s.write(buf),
            Stream::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Stream::Plain(s) => s.flush(),
            Stream::Tls(s) => s.flush(),
        }
    }
}

/// Bytes and commands that passed over one connection, counted where the protocol is spoken (inside TLS).
#[derive(Default)]
struct Counters {
    received: AtomicU64,
    sent: AtomicU64,
    commands: AtomicU64,
}

/// What a connection has cost so far.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct Traffic {
    pub received: u64,
    pub sent: u64,
    pub commands: u64,
}

struct Counted {
    inner: Stream,
    counters: Arc<Counters>,
}

impl Read for Counted {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.counters
            .received
            .fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}

impl Write for Counted {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.counters.sent.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[derive(Debug, Clone)]
pub struct Options {
    /// Allow credentials over an `imap://` connection that is not encrypted; no STARTTLS upgrade is attempted.
    pub allow_cleartext: bool,
    /// How long one read or write may take.
    pub io_timeout: Duration,
    /// The first wait after a transient refusal; it doubles with each repeat.
    pub retry_base: Duration,
    /// How many times a transient refusal is waited out before the run stops for later.
    pub retry_attempts: u32,
    /// How many messages one `UID SEARCH` answers for: the answer is one line, and a line has a limit.
    pub search_piece: u64,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            allow_cleartext: false,
            io_timeout: Duration::from_secs(300),
            retry_base: Duration::from_secs(2),
            retry_attempts: 6,
            search_piece: 50_000,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    pub implicit_tls: bool,
}

pub fn parse_url(url: &str) -> Result<Endpoint> {
    let (implicit_tls, rest) = if let Some(rest) = url.strip_prefix("imaps://") {
        (true, rest)
    } else if let Some(rest) = url.strip_prefix("imap://") {
        (false, rest)
    } else {
        return Err(Error::Config(
            "an IMAP address starts with imaps:// or imap://".into(),
        ));
    };
    let rest = rest.trim_end_matches('/');
    let default_port = if implicit_tls { 993 } else { 143 };
    let (host, port) = if let Some(inner) = rest.strip_prefix('[') {
        let (host, tail) = inner
            .split_once(']')
            .ok_or_else(|| Error::Config("an IPv6 address is not closed".into()))?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p
                .parse()
                .map_err(|_| Error::Config("the port is not a number".into()))?,
            None => default_port,
        };
        (host, port)
    } else if let Some((host, port)) = rest.rsplit_once(':') {
        (
            host,
            port.parse()
                .map_err(|_| Error::Config("the port is not a number".into()))?,
        )
    } else {
        (rest, default_port)
    };
    if host.is_empty() || host.contains('/') {
        return Err(Error::Config("the IMAP address has no usable host".into()));
    }
    Ok(Endpoint {
        host: host.to_owned(),
        port,
        implicit_tls,
    })
}

fn tls_config() -> Result<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    let loaded = rustls_native_certs::load_native_certs();
    for cert in loaded.certs {
        let _ = roots.add(cert);
    }
    if roots.is_empty() {
        return Err(Error::Source(
            "no trusted certificate authorities were found on this machine".into(),
        ));
    }
    // The ring provider is marked deprecated for lacking post-quantum key exchange; the alternative needs a C toolchain at build time.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::Source(format!("TLS setup failed: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

fn start_tls(host: &str, tcp: TcpStream) -> Result<Stream> {
    let name = rustls::pki_types::ServerName::try_from(host.to_owned())
        .map_err(|_| Error::Source(format!("{host} is not a valid server name for TLS")))?;
    let conn = rustls::ClientConnection::new(tls_config()?, name)
        .map_err(|e| Error::Source(format!("TLS setup failed: {e}")))?;
    Ok(Stream::Tls(Box::new(rustls::StreamOwned::new(conn, tcp))))
}

/// What a server's refusal asks of us.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// A moment's wait will help.
    Transient,
    /// A limit that lasts: stop and resume later.
    Wall,
    /// Waiting will not change the answer.
    Permanent,
}

pub fn classify(code: Option<&str>, text: &str) -> Refusal {
    let lower = format!("{} {}", code.unwrap_or(""), text).to_ascii_lowercase();
    if lower.contains("bandwidth") || lower.contains("daily") || lower.contains("download limit") {
        return Refusal::Wall;
    }
    const TRANSIENT: &[&str] = &[
        "temporar",
        "try again",
        "try later",
        "unavailable",
        "over quota",
        "overquota",
        "throttl",
        "rate limit",
        "too many",
        "exceeded",
        "busy",
    ];
    if TRANSIENT.iter().any(|m| lower.contains(m)) {
        return Refusal::Transient;
    }
    Refusal::Permanent
}

#[derive(Debug)]
pub struct Reply {
    pub status: Status,
    pub code: Option<String>,
    pub text: String,
    /// Untagged data responses (`* LIST ...`, `* 3 FETCH ...`).
    pub data: Vec<Vec<Value>>,
    /// Untagged conditions with a code (`* OK [UIDVALIDITY n]`).
    pub codes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Role {
    Inbox,
    All,
    Archive,
    Drafts,
    Flagged,
    Important,
    Junk,
    Sent,
    Trash,
}

impl Role {
    pub fn name(self) -> &'static str {
        match self {
            Role::Inbox => "inbox",
            Role::All => "all",
            Role::Archive => "archive",
            Role::Drafts => "drafts",
            Role::Flagged => "flagged",
            Role::Important => "important",
            Role::Junk => "junk",
            Role::Sent => "sent",
            Role::Trash => "trash",
        }
    }

    fn from_attribute(attr: &str) -> Option<Role> {
        match attr.to_ascii_lowercase().as_str() {
            "\\all" => Some(Role::All),
            "\\archive" => Some(Role::Archive),
            "\\drafts" => Some(Role::Drafts),
            "\\flagged" => Some(Role::Flagged),
            "\\important" => Some(Role::Important),
            "\\junk" => Some(Role::Junk),
            "\\sent" => Some(Role::Sent),
            "\\trash" => Some(Role::Trash),
            _ => None,
        }
    }

    /// The role a folder name suggests (`Sent Items`, `Deleted Messages`), for sources that do not declare roles.
    pub fn from_name(name: &str) -> Option<Role> {
        let leaf = name
            .rsplit(['/', '.'])
            .next()
            .unwrap_or(name)
            .to_ascii_lowercase();
        match leaf.as_str() {
            "sent" | "sent items" | "sent mail" | "sent messages" => Some(Role::Sent),
            "drafts" | "draft" => Some(Role::Drafts),
            "trash" | "deleted items" | "deleted messages" | "bin" => Some(Role::Trash),
            "junk" | "spam" | "junk e-mail" | "junk email" => Some(Role::Junk),
            "archive" | "archives" => Some(Role::Archive),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Folder {
    pub name: String,
    pub delimiter: Option<String>,
    pub attrs: Vec<String>,
    pub role: Option<Role>,
    /// True when the role was given by the server (special-use attribute), false when it was guessed from the name.
    pub role_declared: bool,
}

impl Folder {
    pub fn selectable(&self) -> bool {
        !self.attrs.iter().any(|a| {
            a.eq_ignore_ascii_case("\\Noselect") || a.eq_ignore_ascii_case("\\NonExistent")
        })
    }
}

/// Gives every folder its role: from the server's special-use attribute, else from its name when no other
/// folder already holds that role.
pub fn assign_roles(folders: &mut [Folder]) {
    for f in folders.iter_mut() {
        if f.name.eq_ignore_ascii_case("INBOX") {
            f.role = Some(Role::Inbox);
            f.role_declared = true;
            continue;
        }
        if let Some(role) = f.attrs.iter().find_map(|a| Role::from_attribute(a)) {
            f.role = Some(role);
            f.role_declared = true;
        }
    }
    let taken: BTreeSet<Role> = folders.iter().filter_map(|f| f.role).collect();
    let mut guessed: BTreeSet<Role> = BTreeSet::new();
    for f in folders.iter_mut().filter(|f| f.role.is_none()) {
        if let Some(role) = Role::from_name(&f.name)
            && !taken.contains(&role)
            && guessed.insert(role)
        {
            f.role = Some(role);
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Selected {
    pub exists: u64,
    pub uidvalidity: u64,
    pub uidnext: u64,
    /// The folder's highest change number (RFC 7162); 0 when the server keeps none.
    pub modseq: u64,
}

/// One message as the server lists it, without its body.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Msg {
    pub uid: u64,
    pub size: u64,
    /// How often `RFC822.SIZE` was said, and whether every time was a number: see [`Msg::sized`].
    sizes: (u32, bool),
    pub flags: Vec<String>,
    pub internal_date: Option<String>,
    pub message_id: Option<String>,
    /// Gmail's stable message id (`X-GM-MSGID`), when the server has the extension.
    pub gm_msgid: Option<String>,
    /// Gmail's conversation id (`X-GM-THRID`).
    pub thread: Option<String>,
    /// Gmail's labels (`X-GM-LABELS`) as the server writes them (modified UTF-7).
    pub labels: Vec<String>,
    /// The header lines that were asked for, raw.
    pub header: Vec<u8>,
    /// The whole message, when it was asked for.
    pub body: Option<Vec<u8>>,
}

impl Msg {
    /// Whether the server describes the message itself here, and does not only tell new flags of it, which it
    /// may do unasked in any answer.
    pub fn described(&self) -> bool {
        // one whose size is garbled is not described: it is asked for again
        (self.sizes.0 == 0 || self.sized()) && (self.size > 0 || self.internal_date.is_some())
    }

    /// The server said a size, once, and it is a number.
    pub fn sized(&self) -> bool {
        self.sizes == (1, true)
    }

    pub fn seen(&self) -> bool {
        self.flags.iter().any(|f| f.eq_ignore_ascii_case("\\Seen"))
    }
}

pub struct Connection {
    r: BufReader<Counted>,
    counters: Arc<Counters>,
    next_tag: u32,
    pub caps: BTreeSet<String>,
    opts: Options,
    /// The password in every form it went over the line. The server has seen them and may repeat them in any
    /// answer for as long as the connection lives, so no error leaves without being cleared of them.
    secrets: Vec<String>,
}

impl Connection {
    pub fn connect(url: &str, opts: Options) -> Result<Connection> {
        let ep = parse_url(url)?;
        let tcp = TcpStream::connect((ep.host.as_str(), ep.port)).map_err(|e| {
            Error::Source(format!("cannot connect to {}:{}: {e}", ep.host, ep.port))
        })?;
        tcp.set_read_timeout(Some(opts.io_timeout)).ok();
        tcp.set_write_timeout(Some(opts.io_timeout)).ok();
        let stream = if ep.implicit_tls {
            start_tls(&ep.host, tcp)?
        } else {
            Stream::Plain(tcp)
        };
        let counters = Arc::new(Counters::default());
        let mut conn = Connection {
            r: BufReader::new(Counted {
                inner: stream,
                counters: Arc::clone(&counters),
            }),
            counters,
            next_tag: 1,
            caps: BTreeSet::new(),
            opts,
            secrets: Vec::new(),
        };
        match wire::read_response(&mut conn.r).map_err(src)? {
            Response::Condition {
                status: Status::Ok | Status::Preauth,
                ..
            } => {}
            other => {
                return Err(Error::Source(format!(
                    "the server did not greet us: {}",
                    describe(&other)
                )));
            }
        }
        conn.refresh_capabilities()?;
        if !ep.implicit_tls {
            if conn.opts.allow_cleartext {
                // As the copy engine does with `imap://` and its own permission for the clear: no upgrade is attempted.
            } else if conn.caps.contains("STARTTLS") {
                conn.run_ok("STARTTLS")?;
                let Stream::Plain(tcp) = conn.r.into_inner().inner else {
                    unreachable!("STARTTLS starts from a plain stream")
                };
                conn.r = BufReader::new(Counted {
                    inner: start_tls(&ep.host, tcp)?,
                    counters: Arc::clone(&conn.counters),
                });
                conn.refresh_capabilities()?;
            } else {
                return Err(Error::Refused(format!(
                    "{} offers no STARTTLS and the job does not allow credentials in the clear (source.allow_cleartext)",
                    ep.host
                )));
            }
        }
        Ok(conn)
    }

    fn refresh_capabilities(&mut self) -> Result<()> {
        let reply = self.run_ok("CAPABILITY")?;
        self.caps = reply
            .data
            .iter()
            .filter(|d| d.first().is_some_and(|v| v.is_atom("CAPABILITY")))
            .flat_map(|d| {
                d.iter()
                    .skip(1)
                    .filter_map(|v| v.atom().map(|a| a.to_ascii_uppercase()))
            })
            .collect();
        Ok(())
    }

    /// What this connection has transferred so far.
    pub fn traffic(&self) -> Traffic {
        Traffic {
            received: self.counters.received.load(Ordering::Relaxed),
            sent: self.counters.sent.load(Ordering::Relaxed),
            commands: self.counters.commands.load(Ordering::Relaxed),
        }
    }

    pub fn is_gmail(&self) -> bool {
        self.caps.contains("X-GM-EXT-1")
    }

    pub fn has_uidplus(&self) -> bool {
        self.caps.contains("UIDPLUS")
    }

    /// Signs in. `act_as` is the SASL authorization identity of a master-user login.
    pub fn login(&mut self, user: &str, act_as: Option<&str>, password: &Secret) -> Result<()> {
        self.secrets = password.forms(user, act_as);
        self.sign_in(user, act_as, password)
            .and_then(|()| self.refresh_capabilities())
            .map_err(|e| e.without(&self.secrets))
    }

    fn sign_in(&mut self, user: &str, act_as: Option<&str>, password: &Secret) -> Result<()> {
        let plain = self.caps.contains("AUTH=PLAIN");
        let reply = if plain || act_as.is_some() {
            if !plain {
                return Err(Error::Source(
                    "the server does not offer AUTH=PLAIN, which a master-user login needs".into(),
                ));
            }
            let mut blob = Vec::new();
            blob.extend_from_slice(act_as.unwrap_or("").as_bytes());
            blob.push(0);
            blob.extend_from_slice(user.as_bytes());
            blob.push(0);
            blob.extend_from_slice(password.expose().as_bytes());
            let encoded = base64::engine::general_purpose::STANDARD.encode(&blob);
            if self.caps.contains("SASL-IR") {
                self.run(&format!("AUTHENTICATE PLAIN {encoded}"), None)?
            } else {
                self.run("AUTHENTICATE PLAIN", Some(&encoded))?
            }
        } else if self.caps.contains("LOGINDISABLED") {
            return Err(Error::Source(
                "the server disables LOGIN and offers no AUTH=PLAIN".into(),
            ));
        } else {
            let (Some(u), Some(p)) = (quote(user), quote(password.expose())) else {
                return Err(Error::Config(
                    "the user name or password holds a control character".into(),
                ));
            };
            self.run(&format!("LOGIN {u} {p}"), None)?
        };
        if reply.status != Status::Ok {
            return Err(match classify(reply.code.as_deref(), &reply.text) {
                Refusal::Wall => Error::Wall(reply.text),
                _ => Error::Source(format!("the login was refused: {}", reply.text)),
            });
        }
        Ok(())
    }

    /// One command, one attempt. `continuation` answers a `+` request (SASL without an initial response).
    fn run(&mut self, command: &str, continuation: Option<&str>) -> Result<Reply> {
        let tag = format!("c{}", self.next_tag);
        self.next_tag += 1;
        self.counters.commands.fetch_add(1, Ordering::Relaxed);
        let line = format!("{tag} {command}\r\n");
        self.r
            .get_mut()
            .write_all(line.as_bytes())
            .and_then(|()| self.r.get_mut().flush())
            .map_err(src)?;
        let mut data = Vec::new();
        let mut codes = Vec::new();
        let mut answered = false;
        loop {
            match wire::read_response(&mut self.r).map_err(src)? {
                Response::Tagged {
                    tag: t,
                    status,
                    code,
                    text,
                } => {
                    if t != tag {
                        return Err(Error::Source(format!(
                            "an answer for command {t} arrived while waiting for {tag}"
                        )));
                    }
                    return Ok(Reply {
                        status,
                        code,
                        text,
                        data,
                        codes,
                    });
                }
                Response::Data(d) => data.push(d),
                Response::Condition {
                    status: Status::Bye,
                    text,
                    ..
                } => {
                    return Err(match classify(None, &text) {
                        Refusal::Permanent => {
                            Error::Source(format!("the server ended the session: {text}"))
                        }
                        _ => Error::Wall(text),
                    });
                }
                Response::Condition {
                    code: Some(code), ..
                } => codes.push(code),
                Response::Condition { .. } => {}
                Response::Continuation(_) => match (continuation, answered) {
                    (Some(answer), false) => {
                        answered = true;
                        let line = format!("{answer}\r\n");
                        self.r
                            .get_mut()
                            .write_all(line.as_bytes())
                            .and_then(|()| self.r.get_mut().flush())
                            .map_err(src)?;
                    }
                    _ => {
                        return Err(Error::Source(
                            "the server asked for input that this command does not have".into(),
                        ));
                    }
                },
            }
        }
    }

    /// A command that must succeed. A moment's refusal is waited out with growing pauses; a lasting one
    /// ends the run for later; anything else is an error.
    pub fn run_ok(&mut self, command: &str) -> Result<Reply> {
        self.settle(command).map_err(|e| e.without(&self.secrets))
    }

    fn settle(&mut self, command: &str) -> Result<Reply> {
        let mut wait = self.opts.retry_base;
        for attempt in 0..=self.opts.retry_attempts {
            let reply = self.run(command, None)?;
            if reply.status == Status::Ok {
                return Ok(reply);
            }
            match classify(reply.code.as_deref(), &reply.text) {
                Refusal::Wall => return Err(Error::Wall(reply.text)),
                Refusal::Transient if attempt < self.opts.retry_attempts => {
                    std::thread::sleep(wait);
                    wait = wait.saturating_mul(2);
                }
                Refusal::Transient => {
                    return Err(Error::Wall(format!(
                        "still refused after {} waits: {}",
                        self.opts.retry_attempts, reply.text
                    )));
                }
                Refusal::Permanent => {
                    let name = command.split(' ').next().unwrap_or("command");
                    return Err(Error::Source(format!("{name} was refused: {}", reply.text)));
                }
            }
        }
        unreachable!("the loop returns on every path")
    }

    pub fn list(&mut self) -> Result<Vec<Folder>> {
        let command = if self.caps.contains("SPECIAL-USE") && self.caps.contains("LIST-EXTENDED") {
            "LIST \"\" \"*\" RETURN (SPECIAL-USE)"
        } else {
            "LIST \"\" \"*\""
        };
        let reply = self.run_ok(command)?;
        let mut folders = Vec::new();
        for d in &reply.data {
            if !d.first().is_some_and(|v| v.is_atom("LIST")) || d.len() < 4 {
                continue;
            }
            let attrs = d[1]
                .list()
                .map(|l| l.iter().filter_map(|v| v.string()).collect())
                .unwrap_or_default();
            let delimiter = d[2].string();
            let Some(name) = d[3].string() else { continue };
            folders.push(Folder {
                name,
                delimiter,
                attrs,
                role: None,
                role_declared: false,
            });
        }
        assign_roles(&mut folders);
        Ok(folders)
    }

    fn folder_command(&mut self, verb: &str, name: &str) -> Result<Selected> {
        let quoted = quote(name)
            .ok_or_else(|| Error::Source("a folder name holds a control character".into()))?;
        let changes = if self.caps.contains("CONDSTORE") || self.caps.contains("QRESYNC") {
            " (CONDSTORE)"
        } else {
            ""
        };
        let reply = self.run_ok(&format!("{verb} {quoted}{changes}"))?;
        let mut sel = Selected::default();
        for d in &reply.data {
            if d.len() == 2 && d[1].is_atom("EXISTS") {
                sel.exists = d[0].number().unwrap_or(0);
            }
        }
        for code in &reply.codes {
            let mut words = code.split(' ');
            match (
                words.next(),
                words.next().and_then(|n| n.parse::<u64>().ok()),
            ) {
                (Some(k), Some(n)) if k.eq_ignore_ascii_case("UIDVALIDITY") => sel.uidvalidity = n,
                (Some(k), Some(n)) if k.eq_ignore_ascii_case("UIDNEXT") => sel.uidnext = n,
                (Some(k), Some(n)) if k.eq_ignore_ascii_case("HIGHESTMODSEQ") => sel.modseq = n,
                _ => {}
            }
        }
        // without it a uid cannot be told from the same number after a renumbering
        if sel.uidvalidity == 0 {
            return Err(Error::Source(
                "the server names no UIDVALIDITY for a folder, so its UIDs cannot be relied on"
                    .into(),
            ));
        }
        Ok(sel)
    }

    /// Opens a folder read-only: nothing in it can change.
    pub fn examine(&mut self, name: &str) -> Result<Selected> {
        self.folder_command("EXAMINE", name)
    }

    pub fn select(&mut self, name: &str) -> Result<Selected> {
        self.folder_command("SELECT", name)
    }

    /// Lists every message of the open folder without its body: uid, size, flags, date and Message-ID.
    pub fn listing(&mut self, exists: u64, each: &mut dyn FnMut(Msg)) -> Result<()> {
        const CHUNK: u64 = 500;
        let gm = if self.is_gmail() { " X-GM-MSGID" } else { "" };
        let mut from = 1;
        while from <= exists {
            let to = (from + CHUNK - 1).min(exists);
            let reply =
                self.run_ok(&format!("FETCH {from}:{to} (UID FLAGS INTERNALDATE RFC822.SIZE{gm} BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)])"))?;
            for d in &reply.data {
                if d.len() == 3
                    && d[1].is_atom("FETCH")
                    && let Some(items) = d[2].list()
                {
                    let msg = parse_fetch(items);
                    if msg.described() {
                        each(msg);
                    }
                }
            }
            from = to + 1;
        }
        Ok(())
    }

    /// The uid of the message at a sequence number, one tiny command.
    fn uid_at(&mut self, seq: u64) -> Result<u64> {
        let reply = self.run_ok(&format!("FETCH {seq} (UID)"))?;
        reply
            .data
            .iter()
            .filter(|d| d.len() == 3 && d[1].is_atom("FETCH"))
            .filter_map(|d| d[2].list())
            .map(parse_fetch)
            .map(|m| m.uid)
            .find(|u| *u > 0)
            .ok_or_else(|| Error::Source(format!("the server gave no uid for message {seq}")))
    }

    /// The sequence number of the first message whose uid is above `uid`, or `exists + 1` when there is none.
    /// Uids rise with sequence numbers, so a bisection finds it in a few small commands wherever mail has
    /// been removed since the last visit.
    pub fn first_seq_after(&mut self, exists: u64, uid: u64) -> Result<u64> {
        if uid == 0 {
            return Ok(1);
        }
        let (mut lo, mut hi) = (1, exists + 1);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.uid_at(mid)? > uid {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        Ok(lo)
    }

    /// Reads, without opening any body, what an inventory needs of every message above `after_uid`: uid, size,
    /// flags, date, and the address and list headers, plus Gmail's ids and labels where the server has them.
    /// `each` gets the messages a command at a time and may refuse to go on.
    pub fn inventory(
        &mut self,
        exists: u64,
        after_uid: u64,
        each: &mut dyn FnMut(Vec<Msg>) -> Result<()>,
    ) -> Result<()> {
        const CHUNK: u64 = 500;
        let items = self.inventory_items();
        let mut from = self.first_seq_after(exists, after_uid)?;
        while from <= exists {
            let to = (from + CHUNK - 1).min(exists);
            let reply = self.run_ok(&format!("FETCH {from}:{to} ({items})"))?;
            let mut chunk: Vec<Msg> = reply
                .data
                .iter()
                .filter(|d| d.len() == 3 && d[1].is_atom("FETCH"))
                .filter_map(|d| d[2].list())
                .map(parse_fetch)
                .filter(|m| m.uid > after_uid && m.described())
                .collect();
            chunk.sort_by_key(|m| m.uid);
            each(chunk)?;
            from = to + 1;
        }
        Ok(())
    }

    fn inventory_items(&self) -> String {
        let gm = if self.is_gmail() {
            " X-GM-MSGID X-GM-THRID X-GM-LABELS"
        } else {
            ""
        };
        format!(
            "UID FLAGS INTERNALDATE RFC822.SIZE{gm} BODY.PEEK[HEADER.FIELDS (MESSAGE-ID IN-REPLY-TO DATE FROM TO CC BCC DELIVERED-TO X-ORIGINAL-TO ENVELOPE-TO LIST-ID LIST-UNSUBSCRIBE PRECEDENCE AUTO-SUBMITTED SUBJECT)]"
        )
    }

    /// What [`Connection::inventory`] reads, of the messages a uid set names. A server may leave one out.
    pub fn inventory_of(&mut self, uids: &str) -> Result<Vec<Msg>> {
        let items = self.inventory_items();
        let reply = self.run_ok(&format!("UID FETCH {uids} ({items})"))?;
        Ok(reply
            .data
            .iter()
            .filter(|d| d.len() == 3 && d[1].is_atom("FETCH"))
            .filter_map(|d| d[2].list())
            .map(parse_fetch)
            .collect())
    }

    /// Every uid the open folder of `exists` messages holds now (`UID SEARCH`): by uid, so that a removal
    /// meanwhile shifts nothing. A large folder is asked for in uid ranges. The caller compares the count
    /// with what the folder says it holds.
    pub fn search_all(&mut self, exists: u64) -> Result<HashSet<u64>> {
        let piece = self.opts.search_piece.max(1);
        let mut uids = HashSet::new();
        let (mut after, mut seq) = (0, piece);
        while seq < exists {
            let last = self.uid_at(seq)?;
            self.search(&format!("UID {}:{last}", after + 1), &mut uids)?;
            after = last;
            seq += piece;
        }
        let rest = if after == 0 {
            "ALL".into()
        } else {
            format!("UID {}:*", after + 1)
        };
        self.search(&rest, &mut uids)?;
        Ok(uids)
    }

    fn search(&mut self, what: &str, into: &mut HashSet<u64>) -> Result<()> {
        let reply = self.run_ok(&format!("UID SEARCH {what}"))?;
        into.extend(
            reply
                .data
                .iter()
                .filter(|d| d.first().is_some_and(|v| v.is_atom("SEARCH")))
                .flat_map(|d| d.iter().skip(1))
                .filter_map(|v| v.number()),
        );
        Ok(())
    }

    /// Reads flags and, where the server has them, labels of the messages up to `last_uid`: what changes about
    /// a message that was read before. With `since` only those that changed after that change number are
    /// asked for (CONDSTORE). `each` gets them a command at a time.
    pub fn states(
        &mut self,
        exists: u64,
        last_uid: u64,
        since: u64,
        each: &mut dyn FnMut(Vec<Msg>) -> Result<()>,
    ) -> Result<()> {
        const CHUNK: u64 = 2000;
        if last_uid == 0 || exists == 0 {
            return Ok(());
        }
        let labels = if self.is_gmail() { " X-GM-LABELS" } else { "" };
        let end = self.first_seq_after(exists, last_uid)? - 1;
        let mut from = 1;
        while from <= end {
            let to = (from + CHUNK - 1).min(end);
            let changed = if since > 0 {
                format!(" (CHANGEDSINCE {since})")
            } else {
                String::new()
            };
            let reply = self.run_ok(&format!("FETCH {from}:{to} (UID FLAGS{labels}){changed}"))?;
            each(
                reply
                    .data
                    .iter()
                    .filter(|d| d.len() == 3 && d[1].is_atom("FETCH"))
                    .filter_map(|d| d[2].list())
                    .map(parse_fetch)
                    .filter(|m| m.uid > 0 && m.uid <= last_uid)
                    .collect(),
            )?;
            from = to + 1;
        }
        Ok(())
    }

    /// Reads whole messages by uid from the open folder, without marking them read (`BODY.PEEK`). `uids` is a
    /// uid set as the protocol writes it (`4,9,12:15`). `each` gets the messages as they arrive.
    pub fn bodies(&mut self, uids: &str, each: &mut dyn FnMut(Msg) -> Result<()>) -> Result<()> {
        let reply = self.run_ok(&format!(
            "UID FETCH {uids} (UID FLAGS INTERNALDATE BODY.PEEK[])"
        ))?;
        for d in &reply.data {
            if d.len() == 3
                && d[1].is_atom("FETCH")
                && let Some(items) = d[2].list()
            {
                each(parse_fetch(items))?;
            }
        }
        Ok(())
    }

    /// [`Connection::bodies`] of many messages, each `(uid, size)`, in portions of a bounded number of bytes: a
    /// whole answer is held in memory.
    pub fn bodies_of(
        &mut self,
        wanted: &[(u64, u64)],
        each: &mut dyn FnMut(Msg) -> Result<()>,
    ) -> Result<()> {
        let mut rest = wanted;
        while !rest.is_empty() {
            let (mut n, mut bytes) = (0, 0);
            while n < rest.len().min(100) && (n == 0 || bytes + rest[n].1 <= 16 << 20) {
                bytes += rest[n].1;
                n += 1;
            }
            let uids: Vec<u64> = rest[..n].iter().map(|w| w.0).collect();
            self.bodies(&uid_set(&uids), each)?;
            rest = &rest[n..];
        }
        Ok(())
    }

    /// Marks messages `\Deleted` by uid. Only the uids given are touched.
    pub fn uid_store_deleted(&mut self, uids: &str) -> Result<()> {
        self.run_ok(&format!("UID STORE {uids} +FLAGS.SILENT (\\Deleted)"))
            .map(drop)
    }

    /// Removes exactly these uids (UIDPLUS). A plain EXPUNGE would also remove messages somebody else marked, so it is never used.
    pub fn uid_expunge(&mut self, uids: &str) -> Result<()> {
        if !self.has_uidplus() {
            return Err(Error::Refused("the server has no UIDPLUS, so it cannot expunge exact uids; a plain EXPUNGE is never used".into()));
        }
        self.run_ok(&format!("UID EXPUNGE {uids}")).map(drop)
    }

    pub fn uid_copy(&mut self, uids: &str, destination: &str) -> Result<()> {
        let dest = quote(destination)
            .ok_or_else(|| Error::Source("a folder name holds a control character".into()))?;
        self.run_ok(&format!("UID COPY {uids} {dest}")).map(drop)
    }

    /// Moves exactly these uids into another folder (RFC 6851).
    pub fn uid_move(&mut self, uids: &str, destination: &str) -> Result<()> {
        let dest = quote(destination)
            .ok_or_else(|| Error::Source("a folder name holds a control character".into()))?;
        self.run_ok(&format!("UID MOVE {uids} {dest}")).map(drop)
    }

    /// Uid, size and Gmail message id of the messages of the open folder that a uid set names. A uid that
    /// is not there is simply not answered. News of a changed flag, which nobody asked for, is left out.
    pub fn uid_identities(&mut self, uids: &str) -> Result<Vec<Msg>> {
        let gm = if self.is_gmail() { " X-GM-MSGID" } else { "" };
        let reply = self.run_ok(&format!("UID FETCH {uids} (UID RFC822.SIZE{gm})"))?;
        Ok(reply
            .data
            .iter()
            .filter(|d| d.len() == 3 && d[1].is_atom("FETCH"))
            .filter_map(|d| d[2].list())
            .map(parse_fetch)
            // Told by a size being said, not by which: a message can have no bytes, and no date was asked for
            // here. Dropped, it would count as gone and a whole unchanged portion would be refused. One that is
            // garbled is not said: read as 0 it would match a message of no bytes.
            .filter(|m| m.uid > 0 && m.sized())
            .collect())
    }

    pub fn has_move(&self) -> bool {
        self.caps.contains("MOVE")
    }

    pub fn logout(mut self) {
        let _ = self.run("LOGOUT", None);
    }
}

fn parse_fetch(items: &[Value]) -> Msg {
    let mut msg = Msg::default();
    for pair in items.chunks(2) {
        let [key, value] = pair else { continue };
        let Some(key) = key.atom() else { continue };
        let upper = key.to_ascii_uppercase();
        match upper.as_str() {
            "UID" => msg.uid = value.number().unwrap_or(0),
            "RFC822.SIZE" => {
                msg.sizes = (
                    msg.sizes.0 + 1,
                    value.number().is_some() && (msg.sizes.0 == 0 || msg.sizes.1),
                );
                msg.size = value.number().unwrap_or(0);
            }
            "FLAGS" => {
                msg.flags = value
                    .list()
                    .map(|l| l.iter().filter_map(|v| v.string()).collect())
                    .unwrap_or_default()
            }
            "INTERNALDATE" => msg.internal_date = value.string(),
            "X-GM-MSGID" => msg.gm_msgid = value.string(),
            "X-GM-THRID" => msg.thread = value.string(),
            "X-GM-LABELS" => {
                msg.labels = value
                    .list()
                    .map(|l| l.iter().filter_map(|v| v.string()).collect())
                    .unwrap_or_default()
            }
            "BODY[]" => msg.body = value.bytes().map(<[u8]>::to_vec),
            k if k.starts_with("BODY[HEADER.FIELDS") => {
                if let Some(bytes) = value.bytes() {
                    msg.message_id = headers::message_id(bytes);
                    msg.header = bytes.to_vec();
                }
            }
            _ => {}
        }
    }
    if !msg.sized() {
        msg.size = 0;
    }
    msg
}

fn src(e: io::Error) -> Error {
    Error::Source(e.to_string())
}

fn describe(r: &Response) -> String {
    match r {
        Response::Condition { status, text, .. } => format!("{status:?} {text}"),
        Response::Tagged { status, text, .. } => format!("{status:?} {text}"),
        Response::Continuation(t) => format!("+ {t}"),
        Response::Data(_) => "data".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_give_host_port_and_encryption() {
        assert_eq!(
            parse_url("imaps://imap.example.org").unwrap(),
            Endpoint {
                host: "imap.example.org".into(),
                port: 993,
                implicit_tls: true
            }
        );
        assert_eq!(
            parse_url("imap://127.0.0.1:1143/").unwrap(),
            Endpoint {
                host: "127.0.0.1".into(),
                port: 1143,
                implicit_tls: false
            }
        );
        assert_eq!(
            parse_url("imaps://[::1]:994").unwrap(),
            Endpoint {
                host: "::1".into(),
                port: 994,
                implicit_tls: true
            }
        );
        assert!(parse_url("https://example.org").is_err());
        assert!(parse_url("imaps://").is_err());
    }

    #[test]
    fn a_bandwidth_wall_stops_the_run_and_a_busy_server_is_waited_out() {
        assert_eq!(
            classify(
                Some("ALERT"),
                "Account exceeded command or bandwidth limits. (Failure)"
            ),
            Refusal::Wall
        );
        assert_eq!(
            classify(None, "Too many simultaneous connections. (Failure)"),
            Refusal::Transient
        );
        assert_eq!(
            classify(Some("UNAVAILABLE"), "Temporary system error"),
            Refusal::Transient
        );
        assert_eq!(
            classify(None, "Invalid credentials (Failure)"),
            Refusal::Permanent
        );
        assert_eq!(
            classify(None, "[AUTHENTICATIONFAILED] Invalid credentials"),
            Refusal::Permanent
        );
    }

    fn folder(name: &str, attrs: &[&str]) -> Folder {
        Folder {
            name: name.into(),
            delimiter: Some("/".into()),
            attrs: attrs.iter().map(|a| (*a).into()).collect(),
            role: None,
            role_declared: false,
        }
    }

    #[test]
    fn roles_come_from_the_server_first_and_from_names_only_where_it_is_silent() {
        let mut f = vec![
            folder("INBOX", &[]),
            folder("[Gmail]/All Mail", &["\\All"]),
            folder("[Gmail]/Spam", &["\\Junk"]),
            folder("Junk", &[]),
            folder("Sent Items", &[]),
            folder("Projects/Sent", &[]),
        ];
        assign_roles(&mut f);
        assert_eq!(f[0].role, Some(Role::Inbox));
        assert_eq!(f[1].role, Some(Role::All));
        assert_eq!(f[2].role, Some(Role::Junk));
        assert!(f[2].role_declared);
        assert_eq!(f[3].role, None, "the server already named its junk folder");
        assert_eq!(f[4].role, Some(Role::Sent));
        assert!(!f[4].role_declared);
        assert_eq!(f[5].role, None, "only one folder guesses a role");
    }

    #[test]
    fn a_fetch_becomes_a_message_record() {
        let items = vec![
            Value::Atom("UID".into()),
            Value::Atom("42".into()),
            Value::Atom("FLAGS".into()),
            Value::List(vec![Value::Atom("\\Seen".into())]),
            Value::Atom("RFC822.SIZE".into()),
            Value::Atom("1234".into()),
            Value::Atom("X-GM-MSGID".into()),
            Value::Atom("1278455344230334865".into()),
            Value::Atom("BODY[HEADER.FIELDS (MESSAGE-ID)]".into()),
            Value::Text(b"Message-ID: <x@example.org>\r\n\r\n".to_vec()),
        ];
        let m = parse_fetch(&items);
        assert_eq!((m.uid, m.size), (42, 1234));
        assert!(m.seen());
        assert_eq!(m.message_id.as_deref(), Some("x@example.org"));
        assert_eq!(m.gm_msgid.as_deref(), Some("1278455344230334865"));
    }
}

/// Uids as IMAP writes a set: `1:3,7`.
pub fn uid_set(uids: &[u64]) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i < uids.len() {
        let mut j = i;
        while j + 1 < uids.len() && uids[j + 1] == uids[j] + 1 {
            j += 1;
        }
        if !out.is_empty() {
            out.push(',');
        }
        if j > i {
            out.push_str(&format!("{}:{}", uids[i], uids[j]));
        } else {
            out.push_str(&uids[i].to_string());
        }
        i = j + 1;
    }
    out
}

#[cfg(test)]
mod uid_set_tests {
    use super::uid_set;

    #[test]
    fn uid_sets_collapse_neighbours_into_ranges() {
        assert_eq!(uid_set(&[]), "");
        assert_eq!(uid_set(&[7]), "7");
        assert_eq!(uid_set(&[1, 2, 3, 7, 9, 10]), "1:3,7,9:10");
    }
}

#[cfg(test)]
mod size_tests {
    use super::*;

    /// A size that is said twice, or is no number, is not known: taking the last word for it reads as 0, and a
    /// receipt entry of no bytes would match.
    #[test]
    fn a_size_counts_only_when_it_is_said_once_and_is_a_number() {
        let said = |values: &[&str]| {
            let mut items = vec![Value::Atom("UID".into()), Value::Atom("7".into())];
            for v in values {
                items.push(Value::Atom("RFC822.SIZE".into()));
                items.push(match *v {
                    "NIL" => Value::Nil,
                    v => Value::Atom(v.into()),
                });
            }
            let msg = parse_fetch(&items);
            (msg.size, msg.sized(), msg.described())
        };
        assert_eq!(said(&["123"]), (123, true, true));
        assert_eq!(said(&["0"]), (0, true, false));
        for bad in [&["123", "NIL"][..], &["123", "123"], &["NIL"], &["many"]] {
            assert_eq!(said(bad), (0, false, false), "{bad:?}");
        }
    }
}
