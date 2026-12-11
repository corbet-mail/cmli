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
    fn gmail_labels_split_on_commas_outside_quotes() {
        assert_eq!(
            gmail_labels("Inbox,Important,\"Receipts, 2021\",Unread"),
            ["Inbox", "Important", "Receipts, 2021", "Unread"]
        );
        assert!(gmail_labels("").is_empty());
    }
}
