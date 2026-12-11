// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! Reading what an IMAP server says: lines, quoted strings, literals, parenthesised lists and atoms,
//! without assuming which extension attributes a server adds (Gmail's `X-GM-LABELS` parses like any other).

use std::io::{self, BufRead};

/// The longest line and literal we accept from a server. A hostile or broken server must not make a
/// read-only listing exhaust memory.
pub const MAX_LINE: usize = 1 << 20;
pub const MAX_LITERAL: usize = 64 << 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Nil,
    /// An unquoted token. A bracketed section such as `BODY[HEADER.FIELDS (MESSAGE-ID)]` is part of the atom.
    Atom(String),
    /// A quoted string or a literal.
    Text(Vec<u8>),
    List(Vec<Value>),
}

impl Value {
    pub fn atom(&self) -> Option<&str> {
        match self {
            Value::Atom(a) => Some(a),
            _ => None,
        }
    }

    /// The bytes of a quoted string, a literal or an atom.
    pub fn bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Text(t) => Some(t),
            Value::Atom(a) => Some(a.as_bytes()),
            _ => None,
        }
    }

    pub fn string(&self) -> Option<String> {
        self.bytes()
            .map(|b| String::from_utf8_lossy(b).into_owned())
    }

    pub fn list(&self) -> Option<&[Value]> {
        match self {
            Value::List(l) => Some(l),
            _ => None,
        }
    }

    pub fn number(&self) -> Option<u64> {
        self.atom().and_then(|a| a.parse().ok())
    }

    /// True when the value is an atom equal to `word`, ignoring case.
    pub fn is_atom(&self, word: &str) -> bool {
        self.atom().is_some_and(|a| a.eq_ignore_ascii_case(word))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Ok,
    No,
    Bad,
    Bye,
    Preauth,
}

impl Status {
    fn parse(word: &str) -> Option<Status> {
        match word.to_ascii_uppercase().as_str() {
            "OK" => Some(Status::Ok),
            "NO" => Some(Status::No),
            "BAD" => Some(Status::Bad),
            "BYE" => Some(Status::Bye),
            "PREAUTH" => Some(Status::Preauth),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    /// `+ text`: the server waits for more input.
    Continuation(String),
    /// `tag OK|NO|BAD text`: the end of a command.
    Tagged {
        tag: String,
        status: Status,
        code: Option<String>,
        text: String,
    },
    /// `* OK|NO|BAD|BYE|PREAUTH [code] text`
    Condition {
        status: Status,
        code: Option<String>,
        text: String,
    },
    /// Any other untagged response, tokenised: `* 3 EXISTS`, `* LIST (...) "/" "INBOX"`, `* 1 FETCH (...)`.
    Data(Vec<Value>),
}

fn invalid(text: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, text.into())
}

fn read_line<R: BufRead>(r: &mut R) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    loop {
        // a signal that interrupts the read is not an error: ask again
        let available = match r.fill_buf() {
            Ok(a) => a,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if available.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the server closed the connection",
            ));
        }
        match available.iter().position(|b| *b == b'\n') {
            Some(i) => {
                line.extend_from_slice(&available[..=i]);
                r.consume(i + 1);
                break;
            }
            None => {
                let n = available.len();
                line.extend_from_slice(available);
                r.consume(n);
            }
        }
        if line.len() > MAX_LINE {
            return Err(invalid("a server line is longer than the limit"));
        }
    }
    if line.len() > MAX_LINE {
        return Err(invalid("a server line is longer than the limit"));
    }
    while matches!(line.last(), Some(b'\n' | b'\r')) {
        line.pop();
    }
    Ok(line)
}

/// Reads one complete response, including the literals it carries.
pub fn read_response<R: BufRead>(r: &mut R) -> io::Result<Response> {
    let line = read_line(r)?;
    match line.first() {
        Some(b'+') => Ok(Response::Continuation(
            String::from_utf8_lossy(&line[1..]).trim().to_owned(),
        )),
        Some(b'*') => {
            let rest = &line[1..];
            let rest = rest.strip_prefix(b" ").unwrap_or(rest);
            let word_end = rest.iter().position(|b| *b == b' ').unwrap_or(rest.len());
            let word = String::from_utf8_lossy(&rest[..word_end]).into_owned();
            if let Some(status) = Status::parse(&word) {
                let (code, text) = split_text(&rest[word_end..]);
                return Ok(Response::Condition { status, code, text });
            }
            let mut cursor = Cursor {
                r,
                line: rest.to_vec(),
                pos: 0,
            };
            Ok(Response::Data(cursor.values()?))
        }
        Some(_) => {
            let text = String::from_utf8_lossy(&line).into_owned();
            let mut parts = text.splitn(3, ' ');
            let tag = parts.next().unwrap_or_default().to_owned();
            let status = parts
                .next()
                .and_then(Status::parse)
                .ok_or_else(|| invalid(format!("an unreadable tagged response (tag {tag})")))?;
            let (code, text) = split_text(parts.next().unwrap_or_default().as_bytes());
            Ok(Response::Tagged {
                tag,
                status,
                code,
                text,
            })
        }
        None => Err(invalid("an empty line from the server")),
    }
}

/// `[CODE data] human text` into the code (without brackets) and the text.
fn split_text(raw: &[u8]) -> (Option<String>, String) {
    let text = String::from_utf8_lossy(raw);
    let text = text.trim_start();
    if let Some(rest) = text.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        return (
            Some(rest[..end].to_owned()),
            rest[end + 1..].trim().to_owned(),
        );
    }
    (None, text.trim().to_owned())
}

struct Cursor<'a, R: BufRead> {
    r: &'a mut R,
    line: Vec<u8>,
    pos: usize,
}

impl<R: BufRead> Cursor<'_, R> {
    fn skip_spaces(&mut self) {
        while self.line.get(self.pos) == Some(&b' ') {
            self.pos += 1;
        }
    }

    /// All values up to the end of the (last) line.
    fn values(&mut self) -> io::Result<Vec<Value>> {
        let mut out = Vec::new();
        loop {
            self.skip_spaces();
            if self.pos >= self.line.len() {
                return Ok(out);
            }
            out.push(self.value()?);
        }
    }

    fn value(&mut self) -> io::Result<Value> {
        self.skip_spaces();
        match self.line.get(self.pos).copied() {
            None => Err(invalid("a value was expected at the end of a line")),
            Some(b'(') => {
                self.pos += 1;
                let mut items = Vec::new();
                loop {
                    self.skip_spaces();
                    match self.line.get(self.pos).copied() {
                        Some(b')') => {
                            self.pos += 1;
                            return Ok(Value::List(items));
                        }
                        None => return Err(invalid("a list is not closed")),
                        Some(_) => items.push(self.value()?),
                    }
                }
            }
            Some(b'"') => self.quoted(),
            Some(b'{') => self.literal(),
            Some(_) => Ok(self.atom()),
        }
    }

    fn quoted(&mut self) -> io::Result<Value> {
        self.pos += 1;
        let mut out = Vec::new();
        loop {
            match self.line.get(self.pos).copied() {
                None => return Err(invalid("a quoted string is not closed")),
                Some(b'\\') => {
                    let next = self
                        .line
                        .get(self.pos + 1)
                        .copied()
                        .ok_or_else(|| invalid("a dangling backslash"))?;
                    out.push(next);
                    self.pos += 2;
                }
                Some(b'"') => {
                    self.pos += 1;
                    return Ok(Value::Text(out));
                }
                Some(b) => {
                    out.push(b);
                    self.pos += 1;
                }
            }
        }
    }

    fn literal(&mut self) -> io::Result<Value> {
        let close = self.line[self.pos..]
            .iter()
            .position(|b| *b == b'}')
            .ok_or_else(|| invalid("a literal marker is not closed"))?
            + self.pos;
        let digits = std::str::from_utf8(&self.line[self.pos + 1..close])
            .map_err(|_| invalid("a literal size is not text"))?;
        let digits = digits.strip_suffix('+').unwrap_or(digits);
        let size: usize = digits
            .parse()
            .map_err(|_| invalid("a literal size is not a number"))?;
        if close + 1 != self.line.len() {
            return Err(invalid("a literal marker is not at the end of its line"));
        }
        if size > MAX_LITERAL {
            return Err(invalid("a literal is larger than the limit"));
        }
        let mut data = vec![0u8; size];
        self.r.read_exact(&mut data)?;
        // The rest of the response continues on the next line.
        self.line = read_line(self.r)?;
        self.pos = 0;
        Ok(Value::Text(data))
    }

    fn atom(&mut self) -> Value {
        let start = self.pos;
        while let Some(&b) = self.line.get(self.pos) {
            match b {
                b' ' | b'(' | b')' => break,
                b'[' => {
                    // A bracketed section may hold spaces, parentheses and quoted strings.
                    self.pos += 1;
                    let mut quoted = false;
                    while let Some(&c) = self.line.get(self.pos) {
                        self.pos += 1;
                        match c {
                            b'"' => quoted = !quoted,
                            b']' if !quoted => break,
                            _ => {}
                        }
                    }
                }
                _ => self.pos += 1,
            }
        }
        let text = String::from_utf8_lossy(&self.line[start..self.pos]).into_owned();
        if text.eq_ignore_ascii_case("NIL") {
            Value::Nil
        } else {
            Value::Atom(text)
        }
    }
}

/// Quotes a string for use in a command. Control characters cannot be quoted and are refused.
pub fn quote(text: &str) -> Option<String> {
    if text.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return None;
    }
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(bytes: &[u8]) -> Response {
        read_response(&mut io::BufReader::new(bytes)).unwrap()
    }

    #[test]
    fn a_read_that_a_signal_interrupted_is_asked_again() {
        use std::io::{BufRead, Read};
        struct Flaky<'a> {
            data: &'a [u8],
            interruptions: u32,
        }
        impl Read for Flaky<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let n = self.data.len().min(buf.len());
                buf[..n].copy_from_slice(&self.data[..n]);
                self.data = &self.data[n..];
                Ok(n)
            }
        }
        impl BufRead for Flaky<'_> {
            fn fill_buf(&mut self) -> io::Result<&[u8]> {
                if self.interruptions > 0 {
                    self.interruptions -= 1;
                    return Err(io::ErrorKind::Interrupted.into());
                }
                Ok(self.data)
            }
            fn consume(&mut self, n: usize) {
                self.data = &self.data[n..];
            }
        }
        let mut r = Flaky {
            data: b"* 3 EXISTS\r\nrest",
            interruptions: 3,
        };
        assert_eq!(read_line(&mut r).unwrap(), b"* 3 EXISTS");
    }

    #[test]
    fn a_tagged_status_carries_code_and_text() {
        assert_eq!(
            parse(b"a1 NO [ALERT] Account exceeded command or bandwidth limits. (Failure)\r\n"),
            Response::Tagged {
                tag: "a1".into(),
                status: Status::No,
                code: Some("ALERT".into()),
                text: "Account exceeded command or bandwidth limits. (Failure)".into(),
            }
        );
    }

    #[test]
    fn an_untagged_condition_keeps_its_code() {
        assert_eq!(
            parse(b"* OK [UIDVALIDITY 3857529045] UIDs valid\r\n"),
            Response::Condition {
                status: Status::Ok,
                code: Some("UIDVALIDITY 3857529045".into()),
                text: "UIDs valid".into()
            }
        );
    }

    #[test]
    fn a_list_response_is_tokenised() {
        let r = parse(b"* LIST (\\HasNoChildren \\All) \"/\" \"[Gmail]/All Mail\"\r\n");
        let Response::Data(v) = r else {
            panic!("{r:?}")
        };
        assert_eq!(v[0], Value::Atom("LIST".into()));
        assert_eq!(
            v[1],
            Value::List(vec![
                Value::Atom("\\HasNoChildren".into()),
                Value::Atom("\\All".into())
            ])
        );
        assert_eq!(v[2], Value::Text(b"/".to_vec()));
        assert_eq!(v[3], Value::Text(b"[Gmail]/All Mail".to_vec()));
    }

    #[test]
    fn nil_is_not_a_string() {
        let Response::Data(v) = parse(b"* LIST () NIL INBOX\r\n") else {
            panic!()
        };
        assert_eq!(v[2], Value::Nil);
        assert_eq!(v[3], Value::Atom("INBOX".into()));
    }

    #[test]
    fn a_fetch_with_a_literal_continues_after_the_literal() {
        let header = "Message-ID: <a@example>\r\n\r\n";
        let raw = format!(
            "* 7 FETCH (UID 42 RFC822.SIZE 1234 BODY[HEADER.FIELDS (MESSAGE-ID)] {{{}}}\r\n{header} FLAGS (\\Seen))\r\n",
            header.len()
        );
        let Response::Data(v) = parse(raw.as_bytes()) else {
            panic!()
        };
        let items = v[2].list().unwrap();
        assert_eq!(items[0], Value::Atom("UID".into()));
        assert_eq!(items[1].number(), Some(42));
        assert_eq!(
            items[4],
            Value::Atom("BODY[HEADER.FIELDS (MESSAGE-ID)]".into())
        );
        assert_eq!(
            items[5],
            Value::Text(b"Message-ID: <a@example>\r\n\r\n".to_vec())
        );
        assert_eq!(items[6], Value::Atom("FLAGS".into()));
        assert_eq!(items[7], Value::List(vec![Value::Atom("\\Seen".into())]));
    }

    #[test]
    fn gmail_label_lists_with_quoted_and_system_labels_parse() {
        let Response::Data(v) = parse(b"* 1 FETCH (X-GM-MSGID 1278455344230334865 X-GM-LABELS (\\Inbox \"Family Photos\" \"a \\\"b\\\"\"))\r\n") else {
            panic!()
        };
        let items = v[2].list().unwrap();
        let labels = items[3].list().unwrap();
        assert_eq!(labels[0], Value::Atom("\\Inbox".into()));
        assert_eq!(labels[1], Value::Text(b"Family Photos".to_vec()));
        assert_eq!(labels[2], Value::Text(b"a \"b\"".to_vec()));
    }

    #[test]
    fn a_continuation_is_recognised() {
        assert_eq!(parse(b"+ \r\n"), Response::Continuation(String::new()));
        assert_eq!(
            parse(b"+ go ahead\r\n"),
            Response::Continuation("go ahead".into())
        );
    }

    #[test]
    fn a_literal_larger_than_the_limit_is_refused_before_it_is_read() {
        let raw = format!("* 1 FETCH (BODY[] {{{}}}\r\n", MAX_LITERAL + 1);
        assert!(read_response(&mut io::BufReader::new(raw.as_bytes())).is_err());
    }

    #[test]
    fn a_truncated_response_is_an_error_not_a_hang() {
        assert!(read_response(&mut io::BufReader::new(&b"* 1 FETCH (UID 1"[..])).is_err());
        assert!(read_response(&mut io::BufReader::new(&b"* 1 FETCH (UID 1\r\n"[..])).is_err());
    }

    #[test]
    fn quoting_escapes_and_refuses_control_characters() {
        assert_eq!(quote("a\"b\\c").unwrap(), "\"a\\\"b\\\\c\"");
        assert!(quote("a\r\nb").is_none());
    }
}
