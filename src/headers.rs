// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! The few header facts the tool needs from a raw message: the Message-ID and, for Takeout files, the Gmail labels.

/// All values of the header `name` in a header block, unfolded, in order of appearance.
pub fn values(block: &[u8], name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current: Option<String> = None;
    for raw in block.split(|b| *b == b'\n') {
        let line = raw.strip_suffix(b"\r").unwrap_or(raw);
        if line.is_empty() {
            break; // the end of the header block
        }
        if matches!(line[0], b' ' | b'\t') {
            if let Some(value) = current.as_mut() {
                value.push(' ');
                value.push_str(String::from_utf8_lossy(line).trim());
            }
            continue;
        }
        if let Some(value) = current.take() {
            out.push(value);
        }
        if let Some(colon) = line.iter().position(|b| *b == b':')
            && line[..colon].eq_ignore_ascii_case(name.as_bytes())
        {
            current = Some(
                String::from_utf8_lossy(&line[colon + 1..])
                    .trim()
                    .to_owned(),
            );
        }
    }
    if let Some(value) = current.take() {
        out.push(value);
    }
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
