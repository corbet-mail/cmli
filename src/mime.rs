// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! The parts of a message and their numbers, counted as IMAP does (RFC 3501, `BODY[1.2]`): the children of the
//! outermost multipart are 1, 2, ..., those of a multipart that is part 2 are 2.1, 2.2, ... Nothing is decoded.

use crate::headers;
use std::collections::BTreeMap;

/// Multiparts nested deeper than this are not opened.
const MAX_DEPTH: usize = 64;

/// One part. A multipart comes before its children; the outermost one is number `0`.
#[derive(Debug, PartialEq, Eq)]
pub struct Part {
    pub number: String,
    /// The media type in lower case; when none is given, `text/plain`, or `message/rfc822` in a digest.
    pub media_type: String,
    /// The part's own header block.
    pub header: Vec<u8>,
    /// Nothing but white space; never said of a multipart.
    pub empty: bool,
    pub multipart: bool,
}

#[derive(Debug, Default)]
pub struct Parts {
    pub parts: Vec<Part>,
    /// Every multipart names its boundary and is closed by it.
    pub closed: bool,
}

pub fn parts(message: &[u8]) -> Parts {
    let mut out = Parts {
        parts: Vec::new(),
        closed: true,
    };
    visit(message, "", TEXT, 0, &mut out);
    out
}

const TEXT: &str = "text/plain";
const MESSAGE: &str = "message/rfc822";

/// `default` is the media type of an entity that names none: a message in a `multipart/digest`, else text.
fn visit(entity: &[u8], number: &str, default: &str, depth: usize, out: &mut Parts) {
    let (header, body) = split(entity);
    let content_type = content_type_of(header);
    let kind = media_type(&content_type).unwrap_or_else(|| default.to_owned());
    let below = |n: usize| {
        if number.is_empty() {
            n.to_string()
        } else {
            format!("{number}.{n}")
        }
    };
    if kind.starts_with("multipart/") {
        out.parts.push(Part {
            number: if number.is_empty() { "0" } else { number }.to_owned(),
            media_type: kind.clone(),
            header: header.to_vec(),
            empty: false,
            multipart: true,
        });
        let Some(boundary) = boundary(&content_type).filter(|_| depth < MAX_DEPTH) else {
            out.closed = false;
            return;
        };
        let (children, closed) = children(body, boundary.as_bytes());
        out.closed &= closed;
        let default = if kind == "multipart/digest" {
            MESSAGE
        } else {
            TEXT
        };
        for (i, child) in children.into_iter().enumerate() {
            visit(child, &below(i + 1), default, depth + 1, out);
        }
        return;
    }
    let own = if number.is_empty() { "1" } else { number };
    let empty = body.iter().all(u8::is_ascii_whitespace);
    out.parts.push(Part {
        number: own.to_owned(),
        media_type: kind.clone(),
        header: header.to_vec(),
        empty,
        multipart: false,
    });
    // An encoded message is not opened: its text would have to be decoded first.
    let plain = first_value(header, "Content-Transfer-Encoding").is_none_or(|e| {
        matches!(
            e.trim().to_ascii_lowercase().as_str(),
            "" | "7bit" | "8bit" | "binary"
        )
    });
    if (kind == MESSAGE || kind == "message/global") && !empty && plain {
        // The parts of a message inside a message are numbered below it.
        let (inner, _) = split(body);
        let is_multipart =
            media_type(&content_type_of(inner)).is_some_and(|t| t.starts_with("multipart/"));
        if depth >= MAX_DEPTH {
            out.closed = false;
        } else if is_multipart {
            visit(body, own, TEXT, depth + 1, out);
        } else {
            visit(body, &format!("{own}.1"), TEXT, depth + 1, out);
        }
    }
}

/// The first Content-Type value of a header block, without its comments; empty when there is none.
fn content_type_of(header: &[u8]) -> String {
    first_value(header, "Content-Type").unwrap_or_default()
}

/// The first value of a header, without its comments.
pub fn first_value(header: &[u8], name: &str) -> Option<String> {
    let value = headers::values(header, name).into_iter().next()?;
    let (mut out, mut depth, mut quoted, mut escaped) = (String::new(), 0_usize, false, false);
    for c in value.chars() {
        let keep = depth == 0;
        match c {
            _ if escaped => escaped = false,
            '\\' if quoted || depth > 0 => escaped = true,
            '"' if depth == 0 => quoted = !quoted,
            '(' if !quoted => {
                depth += 1;
                continue;
            }
            ')' if depth > 0 => {
                depth -= 1;
                continue;
            }
            _ => {}
        }
        if keep {
            out.push(c);
        }
    }
    Some(out)
}

/// The media type of such a value in lower case, without white space; `None` when it names none.
fn media_type(content_type: &str) -> Option<String> {
    let name = content_type.split(';').next().unwrap_or_default();
    let name: String = name.chars().filter(|c| !c.is_whitespace()).collect();
    (!name.is_empty()).then(|| name.to_ascii_lowercase())
}

/// The header block and the body, without the empty line between them.
fn split(entity: &[u8]) -> (&[u8], &[u8]) {
    let mut at = 0;
    for line in entity.split_inclusive(|b| *b == b'\n') {
        if line == b"\n" || line == b"\r\n" {
            return (&entity[..at], &entity[at + line.len()..]);
        }
        at += line.len();
    }
    (entity, &[])
}

/// The children between the boundary lines, and whether the closing one is there.
fn children<'a>(body: &'a [u8], boundary: &[u8]) -> (Vec<&'a [u8]>, bool) {
    let mut out = Vec::new();
    let (mut start, mut at) = (None, 0);
    for line in body.split_inclusive(|b| *b == b'\n') {
        let rest = line
            .strip_prefix(b"--")
            .and_then(|l| l.strip_prefix(boundary))
            .map(|l| {
                // Only blanks may follow a boundary.
                let end = l.iter().rposition(|b| !b" \t\r\n".contains(b));
                &l[..end.map_or(0, |e| e + 1)]
            });
        if matches!(rest, Some(b"" | b"--")) {
            let begun = start.is_some();
            if let Some(from) = start {
                out.push(&body[from..at]);
            }
            if rest == Some(b"--") {
                // An end without a beginning closes nothing.
                return (out, begun);
            }
            start = Some(at + line.len());
        }
        at += line.len();
    }
    if let Some(from) = start {
        out.push(&body[from..]);
    }
    (out, false)
}

/// The `boundary` parameter of a Content-Type value, also in the pieces and with the encoding of RFC 2231
/// (`boundary*0=`, `boundary*1*=`).
fn boundary(content_type: &str) -> Option<String> {
    let mut rest = content_type.split_once(';')?.1;
    let mut pieces: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    loop {
        rest = rest.trim_start_matches([' ', '\t', '\r', '\n', ';']);
        let Some((name, after)) = rest.split_once('=') else {
            break;
        };
        let (value, next) = parameter_value(after.trim_start());
        rest = next;
        // A parameter without a value may stand before it.
        let name = name.rsplit(';').next().unwrap_or_default();
        let name = name.trim().to_ascii_lowercase();
        if name == "boundary" {
            return (!value.is_empty()).then_some(value);
        }
        let Some(piece) = name.strip_prefix("boundary*") else {
            continue;
        };
        let (number, encoded) = match piece.strip_suffix('*') {
            Some(number) => (number, true),
            None => (piece, piece.is_empty()),
        };
        let number = if number.is_empty() {
            0
        } else if let Ok(number) = number.parse() {
            number
        } else {
            continue;
        };
        let bytes = if encoded {
            // The first piece begins with the character set and the language: us-ascii'en'text.
            let text = match value.splitn(3, '\'').collect::<Vec<_>>()[..] {
                [_, _, text] if number == 0 => text,
                _ => &value,
            };
            percent_decoded(text)
        } else {
            value.into_bytes()
        };
        pieces.insert(number, bytes);
    }
    let whole: Vec<u8> = pieces.into_values().flatten().collect();
    String::from_utf8(whole).ok().filter(|b| !b.is_empty())
}

/// A parameter's value, quoted or not, and what follows it.
fn parameter_value(after: &str) -> (String, &str) {
    let Some(quoted) = after.strip_prefix('"') else {
        let end = after.find(';').unwrap_or(after.len());
        return (after[..end].trim().to_owned(), &after[end..]);
    };
    let (mut value, mut escaped) = (String::new(), false);
    for (i, c) in quoted.char_indices() {
        match c {
            _ if escaped => {
                value.push(c);
                escaped = false;
            }
            '\\' => escaped = true,
            '"' => return (value, &quoted[i + 1..]),
            _ => value.push(c),
        }
    }
    (value, "")
}

fn percent_decoded(text: &str) -> Vec<u8> {
    let (bytes, mut out, mut i) = (text.as_bytes(), Vec::new(), 0);
    while i < bytes.len() {
        let hex = |at: usize| bytes.get(at).and_then(|b| char::from(*b).to_digit(16));
        match (bytes[i], hex(i + 1), hex(i + 2)) {
            (b'%', Some(high), Some(low)) => {
                out.push((high * 16 + low) as u8);
                i += 3;
            }
            (other, _, _) => {
                out.push(other);
                i += 1;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn numbers(message: &str) -> (Vec<(String, String)>, bool) {
        let p = parts(message.as_bytes());
        let list = p.parts.into_iter().filter(|p| !p.multipart);
        let list = list.map(|p| (p.number, p.media_type));
        (list.collect(), p.closed)
    }

    fn want(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
            .collect()
    }

    #[test]
    fn parts_are_numbered_as_imap_does() {
        let m = "Content-Type: multipart/mixed;\r\n charset=x; boundary=\"a b\"\r\n\r\npreamble\r\n--a b\r\n\
                 Content-Type: Multipart/Alternative; boundary=in\r\n\r\n--in\r\n\r\nplain\r\n--in\r\n\
                 Content-Type: text/html\r\n\r\n<p>\r\n--in--\r\n--a b \r\nContent-Type: application/pdf\r\n\r\n\r\n\
                 --a b\r\nContent-Type: message/rfc822\r\n\r\nSubject: s\r\n\r\ninner\r\n--a b--\r\nepilogue\r\n";
        let (list, closed) = numbers(m);
        assert!(closed);
        assert_eq!(
            list,
            want(&[
                ("1.1", "text/plain"),
                ("1.2", "text/html"),
                ("2", "application/pdf"),
                ("3", "message/rfc822"),
                ("3.1", "text/plain"),
            ])
        );
    }

    #[test]
    fn comments_and_spaces_in_a_media_type_do_not_count() {
        let m = "Content-Type: Multipart (a; (b)) / mixed; boundary=\"b(1)\" (c)\n\n--b(1)\nContent-Type: application/pdf (x)\n\n\n--b(1)--\n";
        assert_eq!(numbers(m), (want(&[("1", "application/pdf")]), true));
    }

    #[test]
    fn a_part_of_a_digest_is_a_message() {
        let m = "Content-Type: multipart/digest; boundary=b\n\n--b\n\n\
                 Content-Type: multipart/mixed; boundary=c\n\n--c\nContent-Type: application/pdf\n\n\n--c--\n--b--\n";
        let expected = want(&[("1", "message/rfc822"), ("1.1", "application/pdf")]);
        assert_eq!(numbers(m), (expected, true));
    }

    #[test]
    fn a_boundary_may_come_in_pieces() {
        for value in [
            "boundary*0=ab; boundary*1=\"c d\"",
            "odd; boundary=\"abc d\"",
            "boundary*1*=%63%20d; charset=x; boundary*0*=us-ascii''ab",
            "boundary*=us-ascii'en'abc%20d",
        ] {
            let m = format!("Content-Type: multipart/mixed; {value}\n\n--abc d\n\nx\n--abc d--\n");
            assert_eq!(numbers(&m), (want(&[("1", "text/plain")]), true), "{value}");
        }
    }

    #[test]
    fn an_international_message_is_opened() {
        let m = "Content-Type: message/global\n\nContent-Type: multipart/mixed; boundary=b\n\n--b\n\nx\n--b\n\ny\n--b--\n";
        let expected = want(&[
            ("1", "message/global"),
            ("1.1", "text/plain"),
            ("1.2", "text/plain"),
        ]);
        assert_eq!(numbers(m), (expected, true));
    }

    #[test]
    fn an_encoded_message_is_not_opened() {
        let m = "Content-Type: message/rfc822\nContent-Transfer-Encoding: base64\n\nRnJvbTogYUBiCgp4Cg==\n";
        assert_eq!(numbers(m), (want(&[("1", "message/rfc822")]), true));
    }

    #[test]
    fn a_message_without_parts_is_part_one() {
        assert_eq!(
            numbers("Subject: s\n\nwords\n"),
            (want(&[("1", "text/plain")]), true)
        );
    }

    #[test]
    fn a_missing_end_or_boundary_is_not_closed() {
        assert!(!numbers("Content-Type: multipart/mixed; boundary=b\n\n--b\n\nwords\n").1);
        assert!(!numbers("Content-Type: multipart/mixed\n\n--b\n\nwords\n--b--\n").1);
        // an end alone
        assert!(!numbers("Content-Type: multipart/mixed; boundary=b\n\n--b--\n").1);
        assert!(!numbers("Content-Type: multipart/mixed; boundary=b\n\n--b\n\nx\n--b--\x0c\n").1);
        // a longer boundary is another one
        let (list, closed) =
            numbers("Content-Type: multipart/mixed; boundary=b\n\n--b\n\nx\n--bc\ny\n--b--\n");
        assert_eq!((list.len(), closed), (1, true));
    }
}
