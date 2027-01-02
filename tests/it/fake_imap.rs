// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! A throwaway IMAP server on a loopback port: just enough of the protocol for the read, verify and empty
//! commands, with a Gmail-flavoured mode (the extension marker, `\All`, message ids) and refusals on demand.
//! It records every command verb it is sent, so a test can prove that a read-only command only read.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct FakeMsg {
    pub uid: u64,
    pub flags: Vec<String>,
    pub raw: Vec<u8>,
    pub gm_msgid: u64,
    /// Gmail's labels as the server writes them (`\\Inbox`, `Receipts`).
    pub labels: Vec<String>,
    /// Gmail's conversation id.
    pub thread: u64,
    /// `18-Mar-2024 12:00:00 +0000` unless set.
    pub internal_date: String,
    /// What `RFC822.SIZE` says, where that is not the length of `raw`.
    pub size_listed: Option<u64>,
}

impl FakeMsg {
    pub fn labels(mut self, labels: &[&str]) -> FakeMsg {
        self.labels = labels.iter().map(|l| (*l).into()).collect();
        self
    }

    pub fn thread(mut self, thread: u64) -> FakeMsg {
        self.thread = thread;
        self
    }

    pub fn dated(mut self, internal_date: &str) -> FakeMsg {
        self.internal_date = internal_date.into();
        self
    }
}

#[derive(Clone)]
pub struct FakeFolder {
    pub name: String,
    pub attrs: Vec<String>,
    pub uidvalidity: u64,
    pub messages: Vec<FakeMsg>,
}

/// How the server answers `UID FETCH` for one message.
#[derive(Clone, Copy, PartialEq)]
pub enum Odd {
    /// Not at all.
    Omit,
    /// With `BODY[] NIL`.
    Nil,
    /// With the body, and a flags line of its own as well.
    FlagsToo,
}

#[derive(Default)]
pub struct State {
    pub odd: BTreeMap<u64, Odd>,
    pub folders: Vec<FakeFolder>,
    pub gmail: bool,
    pub user: String,
    pub password: String,
    /// Answer FETCH with this refusal (code, text) from the n-th FETCH on.
    pub refuse_fetch_from: Option<(u32, String, String)>,
    /// Refuse the first n FETCH commands with a transient answer, then behave.
    pub transient_fetches: u32,
    pub fetches: u32,
    /// Renumber this folder once, before the n-th `FETCH` (by sequence number: the survey's) or before the
    /// n-th `UID FETCH`.
    pub renumber_at_fetch: Option<(u32, String)>,
    pub renumber_at_body: Option<(u32, String)>,
    /// Answer `UID FETCH` with this refusal (code, text) from the n-th one on.
    pub refuse_body_from: Option<(u32, String, String)>,
    /// A provider's daily allowance of message bytes: once it is used up, bodies are refused until a test
    /// sets `served_today` back to 0 (the next day).
    pub daily_budget: Option<u64>,
    pub served_today: u64,
    pub uid_fetches: u32,
    /// The text of every FETCH command, to prove what a run asked for.
    pub fetch_log: Vec<String>,
    /// Every command verb received, in order (`UID STORE` counts as `UID STORE`).
    pub verbs: Vec<String>,
    pub next_uid: u64,
    /// Called with every command before it is carried out.
    pub tick: Option<Arc<dyn Fn() + Send + Sync>>,
    /// Answer `UID SEARCH` with this many uids too few (a listing that was cut).
    pub search_short: usize,
    /// Refuse `UID SEARCH` for good.
    pub refuse_search: bool,
    /// Leave this uid out of every answer to `FETCH` and `UID FETCH`.
    pub fetch_omits: Option<u64>,
    /// The same for `FETCH` alone, so that only asking for the uid itself brings it.
    pub listing_omits: Option<u64>,
    /// End the session at this command with a `BYE` that repeats what the sign-in sent.
    pub bye_at: Option<String>,
    /// In its place tell new flags of it, which nobody asked for.
    pub fetch_flags_instead: bool,
    /// So many times a new message has just arrived when a folder is opened.
    pub mail_on_open: u32,
    /// Never answer for this uid where headers are asked for, by number or by uid.
    pub fetch_never: Option<u64>,
    /// Offer no UIDPLUS.
    pub no_uidplus: bool,
    /// Refuse `UID COPY` for good (not a transient answer).
    pub refuse_copy: bool,
    /// Offer MOVE on a server that is not Gmail (a Gmail-flavoured one always does, unless `no_move`).
    pub offer_move: bool,
    pub no_move: bool,
    /// Where a Gmail-flavoured server departs from what is expected of it.
    pub hostile: Option<Hostile>,
    /// Drop the connection instead of answering the n-th `UID MOVE`, after doing it or without doing it.
    pub cut_after_move: Option<u32>,
    pub cut_before_move: Option<u32>,
    /// A new message arrives in All Mail: while a move is done, or just before the new arrivals are asked for.
    pub mail_on_move: bool,
    pub mail_on_listing: bool,
    /// Name no UIDNEXT.
    pub no_uidnext: bool,
    pub moves: u32,
    /// `verb folder uid-set` of every command that changes something.
    pub changes: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hostile {
    /// MOVE answers OK and leaves the message in All Mail (only a label changed).
    MoveKeepsInAll,
    /// The same, and another message of All Mail is gone instead.
    MoveKeepsAndTakesAnother,
    /// MOVE takes the message out of All Mail and it never shows up in Trash.
    MoveLoses,
    /// MOVE drags another message of All Mail along.
    MoveTakesMore,
    /// Another message of All Mail is gone after a MOVE.
    MoveDropsAnother,
    /// The moved message is in Trash and back in All Mail as well.
    MoveCopiesBack,
    /// What arrives in Trash has another size.
    MoveAlters,
    /// Another message arrives in Trash instead of the moved one.
    MoveSwaps,
    /// A message the Trash folder held is gone after a MOVE.
    TrashLosesOther,
    /// The same, and yet another one has arrived in its place.
    TrashTradesOther,
    /// The first message of All Mail is another one once the folder is opened for writing.
    ChangesBeforeMove,
    /// All Mail is renumbered once it is opened for writing.
    RenumbersAll,
    /// The Trash folder is renumbered by a MOVE.
    RenumbersTrash,
}

/// What a server does that lost its numbers: the same messages under another `UIDVALIDITY`.
pub fn renumber(state: &mut State, folder: &str) {
    for f in state.folders.iter_mut().filter(|f| f.name == folder) {
        f.uidvalidity += 1000;
        for m in &mut f.messages {
            m.uid += 100;
        }
    }
}

pub struct Fake {
    pub addr: SocketAddr,
    pub state: Arc<Mutex<State>>,
    gone: Arc<AtomicBool>,
}

/// The listener goes with its server: a test program with hundreds of them runs out of open files otherwise.
impl Drop for Fake {
    fn drop(&mut self) {
        self.gone.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
    }
}

impl Fake {
    pub fn start(state: State) -> Fake {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
        let addr = listener.local_addr().expect("local address");
        let state = Arc::new(Mutex::new(state));
        let shared = Arc::clone(&state);
        let gone = Arc::new(AtomicBool::new(false));
        let ended = gone.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                if ended.load(Ordering::SeqCst) {
                    return;
                }
                let shared = Arc::clone(&shared);
                std::thread::spawn(move || serve(stream, shared));
            }
        });
        Fake { addr, state, gone }
    }

    pub fn url(&self) -> String {
        format!("imap://127.0.0.1:{}", self.addr.port())
    }

    pub fn verbs(&self) -> Vec<String> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .verbs
            .clone()
    }

    /// The text of every FETCH the server received.
    #[allow(dead_code)]
    pub fn fetch_log(&self) -> Vec<String> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .fetch_log
            .clone()
    }

    #[allow(dead_code)]
    pub fn folder(&self, name: &str) -> FakeFolder {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .folders
            .iter()
            .find(|f| f.name == name)
            .cloned()
            .unwrap_or_else(|| panic!("no folder {name}"))
    }
}

pub fn folder(name: &str, attrs: &[&str], messages: Vec<FakeMsg>) -> FakeFolder {
    FakeFolder {
        name: name.into(),
        attrs: attrs.iter().map(|a| (*a).into()).collect(),
        uidvalidity: 1000,
        messages,
    }
}

pub fn msg(uid: u64, flags: &[&str], raw: Vec<u8>) -> FakeMsg {
    FakeMsg {
        uid,
        flags: flags.iter().map(|f| (*f).into()).collect(),
        raw,
        gm_msgid: 9_000_000 + uid,
        labels: Vec::new(),
        thread: 7_000_000 + uid,
        internal_date: "18-Mar-2024 12:00:00 +0000".into(),
        size_listed: None,
    }
}

fn header_block(raw: &[u8]) -> Vec<u8> {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .unwrap_or(raw.len());
    raw[..end].to_vec()
}

/// The header lines named in `fields` (lowercase), folded lines kept whole, closed by the blank line.
fn wanted_headers(raw: &[u8], fields: &[String]) -> Vec<u8> {
    let text = String::from_utf8_lossy(&header_block(raw)).into_owned();
    let mut out = String::new();
    let mut keep = false;
    for line in text.split("\r\n") {
        if line.is_empty() {
            break;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if keep {
                out.push_str(line);
                out.push_str("\r\n");
            }
            continue;
        }
        let name = line.split(':').next().unwrap_or("").to_ascii_lowercase();
        keep = fields.contains(&name);
        if keep {
            out.push_str(line);
            out.push_str("\r\n");
        }
    }
    out.push_str("\r\n");
    out.into_bytes()
}

/// `1,3:5,9:*` against the uids present.
fn uid_set(spec: &str, present: &[u64]) -> Vec<u64> {
    let max = present.iter().copied().max().unwrap_or(0);
    let mut out = Vec::new();
    for part in spec.split(',') {
        let (a, b) = match part.split_once(':') {
            Some((a, b)) => (a, b),
            None => (part, part),
        };
        let num = |s: &str| {
            if s == "*" {
                max
            } else {
                s.parse::<u64>().unwrap_or(0)
            }
        };
        let (lo, hi) = (num(a).min(num(b)), num(a).max(num(b)));
        out.extend(present.iter().copied().filter(|u| *u >= lo && *u <= hi));
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// A write to a client that has gone away ends the connection quietly.
macro_rules! say {
    ($out:expr, $($arg:tt)*) => {
        if write!($out, $($arg)*).is_err() {
            return;
        }
    };
}

/// One `FETCH` answer with the asked header fields.
fn header_answer(
    out: &mut impl Write,
    seq: usize,
    m: &FakeMsg,
    asked: &str,
    gm: bool,
) -> std::io::Result<()> {
    let list = asked
        .split_once("HEADER.FIELDS (")
        .and_then(|(_, tail)| tail.split_once(')'))
        .map_or("MESSAGE-ID", |(list, _)| list);
    let fields: Vec<String> = list.split(' ').map(|f| f.to_ascii_lowercase()).collect();
    let hdr = wanted_headers(&m.raw, &fields);
    let gm_part = if gm && m.gm_msgid != 0 {
        let labels = m
            .labels
            .iter()
            .map(|l| {
                if l.starts_with('\\') {
                    l.clone()
                } else {
                    format!("\"{l}\"")
                }
            })
            .collect::<Vec<_>>()
            .join(" ");
        format!(
            " X-GM-MSGID {} X-GM-THRID {} X-GM-LABELS ({labels})",
            m.gm_msgid, m.thread
        )
    } else {
        String::new()
    };
    write!(
        out,
        "* {seq} FETCH (UID {} FLAGS ({}) INTERNALDATE \"{}\" RFC822.SIZE {}{gm_part} BODY[HEADER.FIELDS ({list})] {{{}}}\r\n",
        m.uid,
        m.flags.join(" "),
        m.internal_date,
        m.size_listed.unwrap_or(m.raw.len() as u64),
        hdr.len()
    )?;
    out.write_all(&hdr)?;
    write!(out, ")\r\n")
}

fn folder_at<'a>(st: &'a mut State, name: &str) -> Option<&'a mut FakeFolder> {
    st.folders.iter_mut().find(|f| f.name == name)
}

fn with_attr(st: &State, attr: &str) -> String {
    st.folders
        .iter()
        .find(|f| f.attrs.iter().any(|a| a == attr))
        .map(|f| f.name.clone())
        .unwrap_or_default()
}

fn arrive(st: &mut State, dest: &str, mut m: FakeMsg) {
    st.next_uid = st.next_uid.max(5000) + 1;
    m.uid = st.next_uid;
    m.flags.retain(|f| f != "\\Deleted");
    if let Some(d) = folder_at(st, dest) {
        d.messages.push(m);
    }
}

/// MOVE. On Gmail a move into Trash takes the message out of every label too (matched by its id).
fn move_messages(st: &mut State, from: &str, dest: &str, set: &str) {
    let hostile = st.hostile;
    let Some(src) = folder_at(st, from) else {
        return;
    };
    let present: Vec<u64> = src.messages.iter().map(|m| m.uid).collect();
    let mut wanted = uid_set(set, &present);
    let other = present.iter().rev().copied().find(|u| !wanted.contains(u));
    let moved: Vec<FakeMsg> = src
        .messages
        .iter()
        .filter(|m| wanted.contains(&m.uid))
        .cloned()
        .collect();
    let keeps = matches!(
        hostile,
        Some(Hostile::MoveKeepsInAll | Hostile::MoveKeepsAndTakesAnother)
    );
    if keeps {
        wanted.clear();
    }
    let mut dragged = None;
    if let Some(other) = other {
        match hostile {
            Some(Hostile::MoveTakesMore) => {
                dragged = src.messages.iter().find(|m| m.uid == other).cloned();
                wanted.push(other);
            }
            Some(Hostile::MoveKeepsAndTakesAnother | Hostile::MoveDropsAnother) => {
                wanted.push(other)
            }
            _ => {}
        }
    }
    src.messages.retain(|m| !wanted.contains(&m.uid));
    if st.gmail && !keeps {
        let trash = with_attr(st, "\\Trash");
        let all = with_attr(st, "\\All");
        for f in st
            .folders
            .iter_mut()
            .filter(|f| f.name != trash && f.name != all)
        {
            f.messages
                .retain(|m| !moved.iter().any(|x| x.gm_msgid == m.gm_msgid));
        }
    }
    if matches!(
        hostile,
        Some(Hostile::TrashLosesOther | Hostile::TrashTradesOther)
    ) && let Some(t) = folder_at(st, dest)
    {
        t.messages.remove(0);
    }
    if hostile == Some(Hostile::RenumbersTrash)
        && let Some(t) = folder_at(st, dest)
    {
        t.uidvalidity += 1;
    }
    if matches!(
        hostile,
        Some(Hostile::MoveSwaps | Hostile::TrashTradesOther)
    ) {
        let stranger = msg(503, &[], b"Subject: stranger\r\n\r\nx".to_vec());
        arrive(st, dest, stranger);
    }
    if hostile == Some(Hostile::MoveKeepsInAll) {
        return;
    }
    for mut m in moved.into_iter().chain(dragged) {
        match hostile {
            Some(Hostile::MoveLoses | Hostile::MoveSwaps) => continue,
            Some(Hostile::MoveAlters) => m.raw.push(b'x'),
            Some(Hostile::MoveCopiesBack) => arrive(st, from, m.clone()),
            _ => {}
        }
        arrive(st, dest, m);
    }
}

fn expunge(st: &mut State, name: &str, wanted: &[u64]) {
    if let Some(f) = folder_at(st, name) {
        f.messages
            .retain(|m| !(wanted.contains(&m.uid) && m.flags.iter().any(|x| x == "\\Deleted")));
    }
}

fn serve(stream: TcpStream, shared: Arc<Mutex<State>>) {
    // Answers are written in small pieces; without this each waits for the client's delayed acknowledgement.
    let _ = stream.set_nodelay(true);
    let Ok(mut out) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(stream);
    let mut selected: Option<String> = None;
    let mut sent = String::new();
    let mut authenticated = false;
    say!(out, "* OK ready\r\n");
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        let line = line.trim_end().to_owned();
        let mut parts = line.splitn(3, ' ');
        let (tag, verb, rest) = (
            parts.next().unwrap_or(""),
            parts.next().unwrap_or("").to_ascii_uppercase(),
            parts.next().unwrap_or("").to_owned(),
        );
        let mut st = shared.lock().unwrap_or_else(|e| e.into_inner());
        let verb_logged = if verb == "UID" {
            format!(
                "UID {}",
                rest.split(' ').next().unwrap_or("").to_ascii_uppercase()
            )
        } else {
            verb.clone()
        };
        st.verbs.push(verb_logged);
        if let Some(tick) = st.tick.clone() {
            tick();
        }
        if matches!(verb.as_str(), "LOGIN" | "AUTHENTICATE") {
            sent = rest.clone();
        }
        if !sent.is_empty() && st.bye_at.as_deref() == Some(verb.as_str()) {
            say!(out, "* BYE not welcome: {sent}\r\n");
            return;
        }
        match verb.as_str() {
            "CAPABILITY" => {
                let gm = if st.gmail { " X-GM-EXT-1" } else { "" };
                let plus = if st.no_uidplus { "" } else { " UIDPLUS" };
                let mv = if (st.gmail && !st.no_move) || st.offer_move {
                    " MOVE"
                } else {
                    ""
                };
                say!(
                    out,
                    "* CAPABILITY IMAP4rev1 AUTH=PLAIN SASL-IR{plus}{gm}{mv}\r\n{tag} OK done\r\n"
                );
            }
            "LOGIN" => {
                let words: Vec<&str> = rest.split(' ').collect();
                let unq = |s: &str| s.trim_matches('"').to_owned();
                if words.len() == 2 && unq(words[0]) == st.user && unq(words[1]) == st.password {
                    authenticated = true;
                    say!(out, "{tag} OK logged in\r\n");
                } else {
                    say!(
                        out,
                        "{tag} NO [AUTHENTICATIONFAILED] Invalid credentials (Failure)\r\n"
                    );
                }
            }
            "AUTHENTICATE" => {
                use base64::Engine as _;
                let blob = rest.strip_prefix("PLAIN ").unwrap_or("");
                let raw = base64::engine::general_purpose::STANDARD
                    .decode(blob)
                    .unwrap_or_default();
                let fields: Vec<&[u8]> = raw.split(|b| *b == 0).collect();
                if fields.len() == 3
                    && fields[1] == st.user.as_bytes()
                    && fields[2] == st.password.as_bytes()
                {
                    authenticated = true;
                    say!(out, "{tag} OK authenticated\r\n");
                } else {
                    say!(
                        out,
                        "{tag} NO [AUTHENTICATIONFAILED] Invalid credentials (Failure) for {blob} {}\r\n",
                        String::from_utf8_lossy(fields.last().unwrap_or(&&b""[..]))
                    );
                }
            }
            "LOGOUT" => {
                say!(out, "* BYE bye\r\n{tag} OK done\r\n");
                return;
            }
            _ if !authenticated => say!(out, "{tag} NO login first\r\n"),
            "LIST" => {
                for f in &st.folders {
                    let attrs = f.attrs.join(" ");
                    say!(out, "* LIST ({attrs}) \"/\" \"{}\"\r\n", f.name);
                }
                say!(out, "{tag} OK done\r\n");
            }
            "EXAMINE" | "SELECT" => {
                let name = rest.trim().trim_matches('"').to_owned();
                if verb == "SELECT" && name == with_attr(&st, "\\All") {
                    let hostile = st.hostile;
                    if let Some(f) = folder_at(&mut st, &name) {
                        match hostile {
                            Some(Hostile::RenumbersAll) => f.uidvalidity += 1,
                            Some(Hostile::ChangesBeforeMove) => f.messages[0].gm_msgid += 500,
                            _ => {}
                        }
                    }
                }
                if st.mail_on_open > 0 {
                    st.mail_on_open -= 1;
                    let f = folder_at(&mut st, &name).unwrap();
                    let mut new = f.messages.last().unwrap().clone();
                    new.uid += 1;
                    f.messages.push(new);
                }
                match st.folders.iter().find(|f| f.name == name) {
                    Some(f) => {
                        say!(
                            out,
                            "* {} EXISTS\r\n* OK [UIDVALIDITY {}] valid\r\n* OK [{} {}] next\r\n{tag} OK [{}] done\r\n",
                            f.messages.len(),
                            f.uidvalidity,
                            if st.no_uidnext { "UIDFREE" } else { "UIDNEXT" },
                            f.messages
                                .iter()
                                .map(|m| m.uid)
                                .max()
                                .unwrap_or(0)
                                .max(st.next_uid.max(4999))
                                + 1,
                            if verb == "EXAMINE" {
                                "READ-ONLY"
                            } else {
                                "READ-WRITE"
                            }
                        );
                        selected = Some(name);
                    }
                    None => say!(out, "{tag} NO [NONEXISTENT] no such folder\r\n"),
                }
            }
            "FETCH" => {
                st.fetches += 1;
                let n = st.fetches;
                if st
                    .renumber_at_fetch
                    .as_ref()
                    .is_some_and(|(at, _)| n >= *at)
                {
                    let (_, which) = st.renumber_at_fetch.take().unwrap();
                    renumber(&mut st, &which);
                }
                if let Some((from, code, text)) = st.refuse_fetch_from.clone()
                    && n >= from
                {
                    say!(out, "{tag} NO [{code}] {text}\r\n");
                    continue;
                }
                if st.transient_fetches > 0 {
                    st.transient_fetches -= 1;
                    say!(out, "{tag} NO [UNAVAILABLE] Temporary system error\r\n");
                    continue;
                }
                let gm = st.gmail;
                st.fetch_log.push(rest.clone());
                let range = rest.split(' ').next().unwrap_or("1:1");
                let (a, b) = range.split_once(':').unwrap_or((range, range));
                let (a, b): (usize, usize) = (a.parse().unwrap_or(1), b.parse().unwrap_or(1));
                let name = selected.clone().unwrap_or_default();
                let folder = st.folders.iter().find(|f| f.name == name).cloned();
                if let Some(f) = folder {
                    for (i, m) in f.messages.iter().enumerate() {
                        let seq = i + 1;
                        if seq < a
                            || seq > b
                            || (a < b && st.fetch_omits == Some(m.uid))
                            || st.listing_omits == Some(m.uid)
                        {
                            if (a..=b).contains(&seq) && st.fetch_flags_instead {
                                say!(out, "* {seq} FETCH (UID {} FLAGS (\\Seen))\r\n", m.uid);
                            }
                            continue;
                        }
                        if st.fetch_never == Some(m.uid) && rest.contains("BODY") {
                            continue;
                        }
                        if header_answer(&mut out, seq, m, &rest, gm).is_err() {
                            return;
                        }
                    }
                }
                say!(out, "{tag} OK done\r\n");
            }
            "UID" => {
                let mut w = rest.splitn(3, ' ');
                let sub = w.next().unwrap_or("").to_ascii_uppercase();
                let set = w.next().unwrap_or("").to_owned();
                let args = w.next().unwrap_or("").to_owned();
                let name = selected.clone().unwrap_or_default();
                match sub.as_str() {
                    "SEARCH" => {
                        if st.refuse_search {
                            say!(out, "{tag} NO search refused\r\n");
                            continue;
                        }
                        if let Some(f) = st.folders.iter().find(|f| f.name == name) {
                            let uids: Vec<String> =
                                f.messages.iter().map(|m| m.uid.to_string()).collect();
                            let uids = match args.split_once(':') {
                                Some((from, to)) if set.eq_ignore_ascii_case("UID") => {
                                    let present: Vec<u64> =
                                        f.messages.iter().map(|m| m.uid).collect();
                                    uid_set(&format!("{from}:{to}"), &present)
                                        .iter()
                                        .map(u64::to_string)
                                        .collect()
                                }
                                _ => uids,
                            };
                            let n = uids.len().saturating_sub(st.search_short);
                            say!(out, "* SEARCH {}\r\n", uids[..n].join(" "));
                        }
                        say!(out, "{tag} OK done\r\n");
                    }
                    "FETCH" => {
                        st.uid_fetches += 1;
                        let n = st.uid_fetches;
                        if st.renumber_at_body.as_ref().is_some_and(|(at, _)| n >= *at) {
                            let (_, which) = st.renumber_at_body.take().unwrap();
                            renumber(&mut st, &which);
                        }
                        st.fetch_log.push(format!("UID FETCH {set} {args}"));
                        if let Some((from, code, text)) = st.refuse_body_from.clone()
                            && n >= from
                        {
                            say!(out, "{tag} NO [{code}] {text}\r\n");
                            continue;
                        }
                        if st.daily_budget.is_some_and(|b| st.served_today >= b)
                            && args.contains("BODY")
                        {
                            say!(
                                out,
                                "{tag} NO [OVERQUOTA] Account exceeded command or bandwidth limits. (Failure)\r\n"
                            );
                            continue;
                        }
                        if st.mail_on_listing
                            && set.ends_with(":*")
                            && name == with_attr(&st, "\\All")
                        {
                            st.mail_on_listing = false;
                            let late = msg(502, &[], b"Subject: late\r\n\r\nx".to_vec());
                            arrive(&mut st, &name, late);
                        }
                        let folder = st.folders.iter().find(|f| f.name == name).cloned();
                        let gm = st.gmail;
                        if let Some(ref f) = folder
                            && args.contains("HEADER.FIELDS")
                        {
                            let present: Vec<u64> = f.messages.iter().map(|m| m.uid).collect();
                            let wanted = uid_set(&set, &present);
                            for (i, m) in f.messages.iter().enumerate() {
                                if wanted.contains(&m.uid)
                                    && st.fetch_never != Some(m.uid)
                                    && header_answer(&mut out, i + 1, m, &args, gm).is_err()
                                {
                                    return;
                                }
                            }
                            say!(out, "{tag} OK done\r\n");
                            continue;
                        }
                        if let Some(ref f) = folder
                            && !args.contains("BODY")
                        {
                            let present: Vec<u64> = f.messages.iter().map(|m| m.uid).collect();
                            let wanted = uid_set(&set, &present);
                            for (i, m) in f.messages.iter().enumerate() {
                                if wanted.contains(&m.uid) {
                                    let id = if gm && m.gm_msgid != 0 {
                                        format!(" X-GM-MSGID {}", m.gm_msgid)
                                    } else {
                                        String::new()
                                    };
                                    say!(
                                        out,
                                        "* {} FETCH (UID {} RFC822.SIZE {}{id})\r\n",
                                        i + 1,
                                        m.uid,
                                        m.size_listed.unwrap_or(m.raw.len() as u64)
                                    );
                                    // another program marks it at this moment: news nobody asked for
                                    say!(
                                        out,
                                        "* {} FETCH (UID {} FLAGS (\\Seen))\r\n",
                                        i + 1,
                                        m.uid
                                    );
                                }
                            }
                        } else if let Some(f) = folder {
                            let present: Vec<u64> = f.messages.iter().map(|m| m.uid).collect();
                            let wanted = uid_set(&set, &present);
                            for (i, m) in f.messages.iter().enumerate() {
                                if !wanted.contains(&m.uid) || st.fetch_omits == Some(m.uid) {
                                    continue;
                                }
                                match st.odd.get(&m.uid) {
                                    Some(Odd::Omit) => continue,
                                    Some(Odd::Nil) => {
                                        say!(
                                            out,
                                            "* {} FETCH (UID {} FLAGS () INTERNALDATE \"{}\" BODY[] NIL)\r\n",
                                            i + 1,
                                            m.uid,
                                            m.internal_date
                                        );
                                        continue;
                                    }
                                    Some(Odd::FlagsToo) => say!(
                                        out,
                                        "* {} FETCH (UID {} FLAGS (\\Seen))\r\n",
                                        i + 1,
                                        m.uid
                                    ),
                                    None => {}
                                }
                                say!(
                                    out,
                                    "* {} FETCH (UID {} FLAGS ({}) INTERNALDATE \"{}\" BODY[] {{{}}}\r\n",
                                    i + 1,
                                    m.uid,
                                    m.flags.join(" "),
                                    m.internal_date,
                                    m.raw.len()
                                );
                                st.served_today += m.raw.len() as u64;
                                if out.write_all(&m.raw).is_err() {
                                    return;
                                }
                                say!(out, ")\r\n");
                            }
                        }
                        say!(out, "{tag} OK done\r\n");
                    }
                    "STORE" => {
                        st.changes.push(format!("STORE {name} {set}"));
                        let present: Vec<u64> = st
                            .folders
                            .iter()
                            .find(|f| f.name == name)
                            .map(|f| f.messages.iter().map(|m| m.uid).collect())
                            .unwrap_or_default();
                        let wanted = uid_set(&set, &present);
                        if let Some(f) = st.folders.iter_mut().find(|f| f.name == name) {
                            for m in f.messages.iter_mut().filter(|m| wanted.contains(&m.uid)) {
                                if !m.flags.iter().any(|x| x == "\\Deleted") {
                                    m.flags.push("\\Deleted".into());
                                }
                            }
                        }
                        say!(out, "{tag} OK done\r\n");
                    }
                    "MOVE" => {
                        st.moves += 1;
                        st.changes.push(format!("MOVE {name} {set}"));
                        if st.cut_before_move == Some(st.moves) {
                            return;
                        }
                        let dest = args.trim().trim_matches('"').to_owned();
                        move_messages(&mut st, &name, &dest, &set);
                        if st.mail_on_move {
                            st.mail_on_move = false;
                            let new = msg(501, &[], b"Subject: new\r\n\r\nx".to_vec());
                            arrive(&mut st, &name, new);
                        }
                        if st.cut_after_move == Some(st.moves) {
                            return;
                        }
                        say!(out, "{tag} OK done\r\n");
                    }
                    "EXPUNGE" => {
                        st.changes.push(format!("EXPUNGE {name} {set}"));
                        let present: Vec<u64> = st
                            .folders
                            .iter()
                            .find(|f| f.name == name)
                            .map(|f| f.messages.iter().map(|m| m.uid).collect())
                            .unwrap_or_default();
                        let wanted = uid_set(&set, &present);
                        expunge(&mut st, &name, &wanted);
                        say!(out, "{tag} OK done\r\n");
                    }
                    "COPY" if st.refuse_copy => {
                        say!(out, "{tag} NO [CANNOT] the copy is refused\r\n");
                    }
                    "COPY" => {
                        let dest = args.trim().trim_matches('"').to_owned();
                        let src: Vec<FakeMsg> = st
                            .folders
                            .iter()
                            .find(|f| f.name == name)
                            .map(|f| f.messages.clone())
                            .unwrap_or_default();
                        let present: Vec<u64> = src.iter().map(|m| m.uid).collect();
                        let wanted = uid_set(&set, &present);
                        let mut next = st.next_uid.max(5000);
                        if let Some(d) = st.folders.iter_mut().find(|f| f.name == dest) {
                            for m in src.into_iter().filter(|m| wanted.contains(&m.uid)) {
                                next += 1;
                                d.messages.push(FakeMsg {
                                    size_listed: m.size_listed,
                                    uid: next,
                                    flags: m
                                        .flags
                                        .iter()
                                        .filter(|f| *f != "\\Deleted")
                                        .cloned()
                                        .collect(),
                                    ..m
                                });
                            }
                            st.next_uid = next;
                            say!(out, "{tag} OK done\r\n");
                        } else {
                            say!(out, "{tag} NO [TRYCREATE] no such folder\r\n");
                        }
                    }
                    _ => say!(out, "{tag} BAD unsupported\r\n"),
                }
            }
            _ => say!(out, "{tag} BAD unsupported {verb}\r\n"),
        }
        let _ = out.flush();
    }
}

#[allow(dead_code)]
pub fn counts(f: &Fake) -> BTreeMap<String, usize> {
    f.state
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .folders
        .iter()
        .map(|x| (x.name.clone(), x.messages.len()))
        .collect()
}
