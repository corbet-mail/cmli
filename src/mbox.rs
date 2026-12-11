// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! Reading the shape of an mbox file (a Google Takeout export or any other) without keeping the messages:
//! how many there are, how big, their Message-IDs and, for Takeout, their Gmail labels.

use crate::headers;
use std::io::{self, BufRead};

/// The most header bytes kept per message (enough for the headers we read; a body is never kept).
const MAX_HEADER: usize = 256 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MboxMsg {
    /// Bytes of the message itself: the lines after the `From ` line, without the separating blank line.
    pub size: u64,
    pub message_id: Option<String>,
    /// Takeout's `X-Gmail-Labels`, split.
    pub labels: Vec<String>,
    /// The raw header lines (up to a generous bound); the body is never kept.
    pub header: Vec<u8>,
}

/// A `From ` separator line: `From <sender> <weekday> <month> <day> <hh:mm:ss> ...`.
fn is_separator(line: &[u8]) -> bool {
    if !line.starts_with(b"From ") || line.len() < 14 {
        return false;
    }
    // A time of day somewhere after the sender.
    line.windows(5).any(|w| {
        w[0].is_ascii_digit()
            && w[1].is_ascii_digit()
            && w[2] == b':'
            && w[3].is_ascii_digit()
            && w[4].is_ascii_digit()
    })
}

/// Calls `each` for every message of the file, in order.
pub fn scan<R: BufRead>(mut r: R, each: &mut dyn FnMut(MboxMsg)) -> io::Result<u64> {
    let mut count = 0;
    let mut current: Option<(MboxMsg, Vec<u8>, bool)> = None; // message, header bytes, still in the header block
    let mut previous_blank = true;
    let mut pending_blank: u64 = 0;
    let mut line = Vec::new();
    loop {
        line.clear();
        if r.read_until(b'\n', &mut line)? == 0 {
            break;
        }
        let blank = line == b"\n" || line == b"\r\n";
        if previous_blank && is_separator(&line) {
            if let Some(done) = finish(current.take()) {
                count += 1;
                each(done);
            }
            current = Some((MboxMsg::default(), Vec::new(), true));
            pending_blank = 0;
            previous_blank = false;
            continue;
        }
        previous_blank = blank;
        let Some((msg, header, in_header)) = current.as_mut() else {
            continue;
        };
        if blank {
            pending_blank += line.len() as u64;
            *in_header = false;
            continue;
        }
        msg.size += pending_blank + line.len() as u64;
        pending_blank = 0;
        if *in_header && header.len() < MAX_HEADER {
            header.extend_from_slice(&line);
        }
    }
    if let Some(done) = finish(current.take()) {
        count += 1;
        each(done);
    }
    Ok(count)
}

fn finish(current: Option<(MboxMsg, Vec<u8>, bool)>) -> Option<MboxMsg> {
    let (mut msg, header, _) = current?;
    msg.message_id = headers::message_id(&header);
    msg.labels = headers::values(&header, "x-gmail-labels")
        .first()
        .map(|v| headers::gmail_labels(v))
        .unwrap_or_default();
    msg.header = header;
    Some(msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan_all(text: &str) -> Vec<MboxMsg> {
        let mut out = Vec::new();
        scan(text.as_bytes(), &mut |m| out.push(m)).unwrap();
        out
    }

    const TWO: &str = "From 111@xxx Mon Mar 18 12:00:00 +0000 2024\nMessage-ID: <a@x>\nX-Gmail-Labels: Inbox,Unread\nSubject: one\n\nbody one\n\nFrom 222@xxx Tue Mar 19 12:00:00 +0000 2024\nMessage-ID: <b@x>\nSubject: two\n\nbody two\n";

    #[test]
    fn two_messages_are_counted_with_their_ids_and_labels() {
        let m = scan_all(TWO);
        assert_eq!(m.len(), 2);
        assert_eq!(m[0].message_id.as_deref(), Some("a@x"));
        assert_eq!(m[0].labels, ["Inbox", "Unread"]);
        assert_eq!(m[1].message_id.as_deref(), Some("b@x"));
        assert!(m[1].labels.is_empty());
    }

    #[test]
    fn the_separating_blank_line_is_not_part_of_the_message() {
        let m = scan_all(TWO);
        let first = "Message-ID: <a@x>\nX-Gmail-Labels: Inbox,Unread\nSubject: one\n\nbody one\n";
        assert_eq!(m[0].size, first.len() as u64);
    }

    #[test]
    fn a_from_line_inside_a_body_without_a_blank_line_before_it_is_not_a_separator() {
        let text = "From 1@x Mon Mar 18 12:00:00 2024\nMessage-ID: <a@x>\n\nhello\nFrom 2@x Mon Mar 18 12:00:00 2024\nmore\n";
        assert_eq!(scan_all(text).len(), 1);
    }

    #[test]
    fn text_before_the_first_separator_and_empty_files_give_nothing() {
        assert!(scan_all("").is_empty());
        assert!(scan_all("just some text\n").is_empty());
    }

    #[test]
    fn crlf_files_work() {
        let text = TWO.replace('\n', "\r\n");
        let m = scan_all(&text);
        assert_eq!(m.len(), 2);
        assert_eq!(m[1].message_id.as_deref(), Some("b@x"));
    }
}
