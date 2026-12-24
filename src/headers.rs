// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! The few header facts the tool needs from a raw message: the Message-ID and, for Takeout files, the Gmail labels.

/// The most characters of a subject that are kept.
pub const SUBJECT_MAX_CHARS: usize = 500;

/// All values of the header `name` in a header block, unfolded, in order of appearance.
pub fn values(block: &[u8], name: &str) -> Vec<String> {
    raw_values(block, name)
        .iter()
        .map(|v| String::from_utf8_lossy(v).trim().to_owned())
        .collect()
}

/// The same as [`values`], with the bytes as they stand in the header.
fn raw_values(block: &[u8], name: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut current: Option<Vec<u8>> = None;
    for raw in block.split(|b| *b == b'\n') {
        let line = raw.strip_suffix(b"\r").unwrap_or(raw);
        if line.is_empty() {
            break; // the end of the header block
        }
        if matches!(line[0], b' ' | b'\t') {
            if let Some(value) = current.as_mut() {
                value.push(b' ');
                value.extend_from_slice(line.trim_ascii());
            }
            continue;
        }
        if let Some(value) = current.take() {
            out.push(value);
        }
        if let Some(colon) = line.iter().position(|b| *b == b':')
            && line[..colon].eq_ignore_ascii_case(name.as_bytes())
        {
            current = Some(line[colon + 1..].trim_ascii().to_vec());
        }
    }
    if let Some(value) = current.take() {
        out.push(value);
    }
    out
}

/// The subject of a header block as text: folded lines joined, encoded words (RFC 2047) decoded, control
/// characters written as spaces, at most [`SUBJECT_MAX_CHARS`] characters. A message without a subject gives
/// an empty text.
pub fn subject(block: &[u8]) -> String {
    let Some(raw) = raw_values(block, "subject").into_iter().next() else {
        return String::new();
    };
    decode_words(&raw)
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(SUBJECT_MAX_CHARS)
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Header bytes outside encoded words: UTF-8 when they are, otherwise read as Windows-1252, which is what
/// old mail programs wrote without saying so.
fn plain_text(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text) => text.to_owned(),
        Err(_) => encoding_rs::WINDOWS_1252.decode(bytes).0.into_owned(),
    }
}

/// One encoded word at the start of `text`: its character set, its bytes and its length in the header.
fn encoded_word(text: &[u8]) -> Option<(&'static encoding_rs::Encoding, Vec<u8>, usize)> {
    let rest = text.strip_prefix(b"=?")?;
    let charset_end = rest.iter().position(|b| *b == b'?')?;
    let label = &rest[..charset_end];
    // RFC 2231 allows a language after a `*`
    let label = label.split(|b| *b == b'*').next()?;
    let charset = encoding_rs::Encoding::for_label(label)?;
    let kind = rest.get(charset_end + 1)?.to_ascii_uppercase();
    if rest.get(charset_end + 2) != Some(&b'?') {
        return None;
    }
    let body = &rest[charset_end + 3..];
    let body_end = body.windows(2).position(|w| w == b"?=")?;
    let payload = &body[..body_end];
    let bytes = match kind {
        b'B' => {
            use base64::Engine as _;
            use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
            let lenient = GeneralPurpose::new(
                &base64::alphabet::STANDARD,
                GeneralPurposeConfig::new()
                    .with_decode_padding_mode(DecodePaddingMode::Indifferent)
                    .with_decode_allow_trailing_bits(true),
            );
            lenient.decode(payload).ok()?
        }
        b'Q' => quoted(payload),
        _ => return None,
    };
    Some((charset, bytes, 2 + charset_end + 3 + body_end + 2))
}

fn quoted(payload: &[u8]) -> Vec<u8> {
    let hex = |b: u8| (b as char).to_digit(16);
    let mut out = Vec::with_capacity(payload.len());
    let mut i = 0;
    while i < payload.len() {
        match payload[i] {
            b'_' => out.push(b' '),
            b'=' => match (
                payload.get(i + 1).copied().and_then(hex),
                payload.get(i + 2).copied().and_then(hex),
            ) {
                (Some(a), Some(b)) => {
                    out.push((a * 16 + b) as u8);
                    i += 2;
                }
                _ => out.push(b'='),
            },
            b => out.push(b),
        }
        i += 1;
    }
    out
}

/// Decodes the encoded words of a header value. White space between two encoded words is not part of the
/// text, and neighbours of one character set are decoded together, since old programs split characters.
fn decode_words(value: &[u8]) -> String {
    let mut out = String::new();
    let mut pending: Option<(&'static encoding_rs::Encoding, Vec<u8>)> = None;
    let mut plain = Vec::new();
    let flush_words = |pending: &mut Option<(&'static encoding_rs::Encoding, Vec<u8>)>,
                       out: &mut String| {
        if let Some((charset, bytes)) = pending.take() {
            out.push_str(&charset.decode_without_bom_handling(&bytes).0);
        }
    };
    let mut i = 0;
    while i < value.len() {
        if let Some((charset, bytes, length)) = encoded_word(&value[i..]) {
            if pending.is_none() || !plain.iter().all(u8::is_ascii_whitespace) {
                flush_words(&mut pending, &mut out);
                out.push_str(&plain_text(&plain));
            }
            plain.clear();
            match pending.as_mut() {
                Some((c, all)) if *c == charset => all.extend_from_slice(&bytes),
                _ => {
                    flush_words(&mut pending, &mut out);
                    pending = Some((charset, bytes));
                }
            }
            i += length;
        } else {
            plain.push(value[i]);
            i += 1;
        }
    }
    flush_words(&mut pending, &mut out);
    out.push_str(&plain_text(&plain));
    out
}

/// The first Message-ID of a header block: the text between `<` and `>` when there is one.
pub fn message_id(block: &[u8]) -> Option<String> {
    let value = values(block, "message-id").into_iter().next()?;
    if let (Some(open), Some(close)) = (value.find('<'), value.rfind('>'))
        && open < close
    {
        return Some(value[open + 1..close].trim().to_owned());
    }
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// The addresses of an address header (`To`, `Cc`, `From`, `Delivered-To` ...), lowercased, in order, without
/// repeats: display names, comments, quoting and `group: a, b;` syntax are understood; an entry without an
/// `@` is not an address and is dropped.
pub fn addresses(value: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |candidate: &str| {
        let a = candidate.trim().trim_matches(['<', '>']).trim();
        let a: String = a.chars().filter(|c| !c.is_whitespace()).collect();
        let a = a.to_ascii_lowercase();
        if let Some(at) = a.rfind('@')
            && at > 0
            && at + 1 < a.len()
            && !out.contains(&a)
        {
            out.push(a);
        }
    };
    let mut bare = String::new();
    let mut angle: Option<String> = None;
    let mut found_in_angle = false;
    let mut quoted = false;
    let mut comment = 0u32;
    let mut escaped = false;
    for c in value.chars() {
        if escaped {
            escaped = false;
            if comment == 0
                && let Some(a) = angle.as_mut()
            {
                a.push(c);
            }
            continue;
        }
        if c == '\\' && (quoted || comment > 0) {
            escaped = true;
            continue;
        }
        if comment > 0 {
            match c {
                '(' => comment += 1,
                ')' => comment -= 1,
                _ => {}
            }
            continue;
        }
        if quoted {
            if c == '"' {
                quoted = false;
            } else if let Some(a) = angle.as_mut() {
                a.push(c);
            }
            continue;
        }
        match c {
            '"' => quoted = true,
            '(' => comment = 1,
            '<' => angle = Some(String::new()),
            '>' => {
                if let Some(a) = angle.take() {
                    push(&a);
                    found_in_angle = true;
                }
            }
            ',' | ';' if angle.is_none() => {
                if !found_in_angle {
                    push(&bare);
                }
                bare.clear();
                found_in_angle = false;
            }
            ':' if angle.is_none() => {
                // A group name: what came before it names no mailbox.
                bare.clear();
                found_in_angle = false;
            }
            _ => match angle.as_mut() {
                Some(a) => a.push(c),
                None => bare.push(c),
            },
        }
    }
    if !found_in_angle {
        push(&bare);
    }
    out
}

/// `(base, tag)` of a plus address: `name+tag@example.org` gives `name@example.org` and `tag`.
/// An address without a plus part gives itself and `None`.
pub fn split_plus(address: &str) -> (String, Option<String>) {
    let Some((local, domain)) = address.rsplit_once('@') else {
        return (address.to_owned(), None);
    };
    match local.split_once('+') {
        Some((base, tag)) if !base.is_empty() && !tag.is_empty() => {
            (format!("{base}@{domain}"), Some(tag.to_owned()))
        }
        _ => (address.to_owned(), None),
    }
}

/// The domain of an address.
pub fn domain(address: &str) -> &str {
    address.rsplit_once('@').map_or("", |(_, d)| d)
}

/// The registrable domain (one label above the public suffix): `news.example.co.uk` gives `example.co.uk`.
/// A domain the public suffix list does not know comes back as it is.
pub fn registrable(domain: &str) -> String {
    psl::domain_str(domain).unwrap_or(domain).to_owned()
}

/// Splits a Takeout `X-Gmail-Labels` value into labels. Labels containing a comma are quoted.
pub fn gmail_labels(value: &str) -> Vec<String> {
    let mut labels = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                current.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            ',' if !quoted => {
                let label = current.trim().to_owned();
                if !label.is_empty() {
                    labels.push(label);
                }
                current.clear();
            }
            _ => current.push(c),
        }
    }
    let label = current.trim().to_owned();
    if !label.is_empty() {
        labels.push(label);
    }
    labels
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_message_id_is_the_text_between_the_angle_brackets() {
        assert_eq!(
            message_id(b"Subject: x\r\nMessage-ID: <abc@example.org>\r\n\r\nbody").as_deref(),
            Some("abc@example.org")
        );
        assert_eq!(
            message_id(b"message-id:\r\n <folded@example.org>\r\n").as_deref(),
            Some("folded@example.org")
        );
    }

    #[test]
    fn a_message_without_an_id_has_none_and_the_body_is_never_read() {
        assert_eq!(
            message_id(b"Subject: x\r\n\r\nMessage-ID: <in-body@example.org>\r\n"),
            None
        );
    }

    #[test]
    fn a_bare_id_without_brackets_is_kept() {
        assert_eq!(
            message_id(b"Message-Id: plain-id\r\n").as_deref(),
            Some("plain-id")
        );
    }

    fn subject_of(value: &[u8]) -> String {
        let mut block = b"Subject: ".to_vec();
        block.extend_from_slice(value);
        block.extend_from_slice(b"\r\n\r\n");
        subject(&block)
    }

    #[test]
    fn a_subject_is_decoded_from_encoded_words_and_folded_lines() {
        assert_eq!(subject_of(b"Your order 12"), "Your order 12");
        assert_eq!(subject_of(b"=?UTF-8?B?R3LDvMOfZQ==?="), "Gr\u{fc}\u{df}e");
        assert_eq!(
            subject_of(b"=?iso-8859-1?Q?Gr=FC=DFe_aus?= Bern"),
            "Gr\u{fc}\u{df}e aus Bern"
        );
        assert_eq!(
            subject_of(b"Re: =?utf-8?q?a?=\r\n =?utf-8?q?b?= end"),
            "Re: ab end"
        );
        // one character split over two words
        assert_eq!(subject_of(b"=?utf-8?B?ww==?= =?utf-8?B?vA==?="), "\u{fc}");
        assert_eq!(
            subject_of(b"=?utf-8*en?Q?x?= =?iso-8859-1?Q?=E9?="),
            "x\u{e9}"
        );
        assert_eq!(subject_of(b"a long\r\n\tfolded line"), "a long folded line");
        assert_eq!(subject_of(b"raw \xfc byte"), "raw \u{fc} byte");
        assert_eq!(
            subject_of("raw \u{fc} utf-8".as_bytes()),
            "raw \u{fc} utf-8"
        );
        // what cannot be decoded stays as written
        assert_eq!(subject_of(b"=?no-such-set?Q?x?="), "=?no-such-set?Q?x?=");
        assert_eq!(subject_of(b"=?utf-8?Q?open"), "=?utf-8?Q?open");
        assert_eq!(subject_of(b"=?utf-8?Q?a=00=0Ab?="), "a  b");
        assert_eq!(
            subject(b"From: a@example.org\r\n\r\nSubject: in the body\r\n"),
            ""
        );
        assert_eq!(
            subject_of("\u{e9}".repeat(900).as_bytes()).chars().count(),
            SUBJECT_MAX_CHARS
        );
    }

    #[test]
    fn address_lists_survive_names_quotes_comments_and_groups() {
        assert_eq!(
            addresses(
                "Ann Example <Ann@Example.ORG>, \"Doe, John\" <john@example.net>, plain@example.com"
            ),
            ["ann@example.org", "john@example.net", "plain@example.com"]
        );
        assert_eq!(
            addresses(
                "friends: a@x.example, \"b, b\" <b@x.example>; c@y.example (Carl <not@an.address>)"
            ),
            ["a@x.example", "b@x.example", "c@y.example"]
        );
        assert_eq!(
            addresses("=?UTF-8?B?w4TDtg==?= <enc@example.org>"),
            ["enc@example.org"]
        );
        assert_eq!(addresses("undisclosed-recipients:;"), Vec::<String>::new());
        assert_eq!(addresses("a@x.example, A@X.example"), ["a@x.example"]);
        assert_eq!(addresses("no address here"), Vec::<String>::new());
        assert_eq!(addresses(""), Vec::<String>::new());
    }

    #[test]
    fn a_plus_address_splits_into_base_and_tag() {
        assert_eq!(
            split_plus("name+shop@example.org"),
            ("name@example.org".into(), Some("shop".into()))
        );
        assert_eq!(
            split_plus("name@example.org"),
            ("name@example.org".into(), None)
        );
        assert_eq!(
            split_plus("a+b+c@example.org"),
            ("a@example.org".into(), Some("b+c".into()))
        );
        assert_eq!(
            split_plus("+x@example.org"),
            ("+x@example.org".into(), None)
        );
    }

    #[test]
    fn the_registrable_domain_is_one_label_above_the_public_suffix() {
        assert_eq!(registrable("news.example.co.uk"), "example.co.uk");
        assert_eq!(registrable("mail.example.com"), "example.com");
        assert_eq!(domain("a@b.example"), "b.example");
    }

    #[test]
    fn gmail_labels_split_on_commas_outside_quotes() {
        assert_eq!(
            gmail_labels("Inbox,Important,\"Receipts, 2021\",Unread"),
            ["Inbox", "Important", "Receipts, 2021", "Unread"]
        );
        assert!(gmail_labels("").is_empty());
    }
}
