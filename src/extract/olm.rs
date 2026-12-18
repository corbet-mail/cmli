// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! An Outlook for Mac `.olm` archive: a ZIP file with one XML file per message below a `Messages` directory of
//! an account (`Accounts/<account>/.../Messages/message_NNN.xml`). When the XML carries the complete RFC 822
//! text, that text is taken as it is. Otherwise a message is rebuilt from the fields of the XML (subject,
//! sender, recipients, date, body): the rebuilt message is marked by `X-Cmli-Rebuilt: olm` so it is never taken
//! for the original.
//!
//! The field names are those the earlier script looked for plus the attribute form of an address list; they
//! have not been checked against a real archive.

use super::{Item, Sink};
use crate::dates;
use crate::error::{Error, Result};
use base64::Engine as _;
use roxmltree::{Document, Node};
use std::fs::File;
use std::io::Read;
use std::path::Path;

/// The largest message XML read from an archive, so that a damaged or hostile archive cannot fill the memory.
const MAX_ENTRY: u64 = 256 * 1024 * 1024;

pub fn run(archive: &Path, sink: &mut Sink) -> Result<()> {
    let file = File::open(archive).map_err(|e| Error::Io(format!("{}: {e}", archive.display())))?;
    let mut zip = zip::ZipArchive::new(file)
        .map_err(|e| Error::Io(format!("{} is not a ZIP archive: {e}", archive.display())))?;
    for i in 0..zip.len() {
        let Ok(mut entry) = zip.by_index(i) else {
            sink.unreadable(format!("entry {i}"));
            continue;
        };
        let name = entry
            .name()
            .map(|n| n.into_owned())
            .unwrap_or_else(|_| String::from_utf8_lossy(entry.name_raw()).into_owned());
        if entry.is_dir() || !is_message_path(&name) {
            continue;
        }
        if entry.size() > MAX_ENTRY {
            sink.unreadable(name);
            continue;
        }
        let mut xml = Vec::new();
        if entry.read_to_end(&mut xml).is_err() {
            sink.unreadable(name);
            continue;
        }
        let Some(raw) = message_from_xml(&xml) else {
            sink.unreadable(name);
            continue;
        };
        let parts: Vec<&str> = name.split('/').collect();
        // `Accounts/<account>/<rest>`: the account is the folder, the rest names the message
        let (account, rest) = if parts.len() > 2 && parts[0] == "Accounts" {
            (parts[1], parts[2..].join("/"))
        } else {
            ("unknown", name.clone())
        };
        sink.offer(Item {
            folder: account.to_owned(),
            name: rest
                .strip_suffix(".xml")
                .or_else(|| rest.strip_suffix(".XML"))
                .unwrap_or(&rest)
                .to_owned(),
            raw,
        })?;
    }
    Ok(())
}

/// A message file: an `.xml` entry below a directory whose name ends in `Messages`.
fn is_message_path(name: &str) -> bool {
    let mut parts: Vec<&str> = name.split('/').collect();
    let Some(file) = parts.pop() else {
        return false;
    };
    file.to_ascii_lowercase().ends_with(".xml") && parts.iter().any(|p| p.ends_with("Messages"))
}

/// The message in one `message_NNN.xml`.
pub fn message_from_xml(xml: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(xml).ok()?;
    let doc = Document::parse(text).ok()?;
    // The complete text, when the archive kept it.
    for tag in [
        "OPFMessageCopyMimeBlob",
        "OPFMessageCopySourceFormat",
        "OPFMessageCopySourceString",
    ] {
        for el in doc.descendants().filter(|n| n.has_tag_name(tag)) {
            let t = text_of(el);
            if t.contains("From:") || t.contains("Subject:") {
                return Some(t.into_bytes());
            }
        }
    }
    let first = |tags: &[&str]| -> String {
        tags.iter()
            .map(|t| field(&doc, t))
            .find(|v| !v.is_empty())
            .unwrap_or_default()
    };
    let subject = first(&["OPFMessageCopySubject", "OPFMessageCopyThreadTopic"]);
    let sender = first(&["OPFMessageCopySenderAddress", "OPFMessageCopyFromAddresses"]);
    let to = first(&["OPFMessageCopyToAddresses"]);
    let cc = first(&["OPFMessageCopyCCAddresses"]);
    let date = first(&["OPFMessageCopySentTime", "OPFMessageCopyReceivedTime"]);
    let body = first(&["OPFMessageCopyHTMLBody", "OPFMessageCopyBody"]);
    Some(rebuild(&subject, &sender, &to, &cc, &date, &body))
}

fn text_of(el: Node) -> String {
    el.descendants()
        .filter(Node::is_text)
        .filter_map(|n| n.text())
        .collect()
}

/// The value of the first element of that name: its text, or, for an address list kept as child elements with
/// attributes, the addresses written as `Name <address>`, separated by commas.
fn field(doc: &Document, tag: &str) -> String {
    let Some(el) = doc.descendants().find(|n| n.has_tag_name(tag)) else {
        return String::new();
    };
    let text = text_of(el);
    if !text.trim().is_empty() {
        return text.trim().to_owned();
    }
    let mut list = Vec::new();
    for child in el.descendants().filter(Node::is_element) {
        if let Some(addr) = child.attribute("OPFContactEmailAddressAddress") {
            match child.attribute("OPFContactEmailAddressName") {
                Some(name) if !name.is_empty() && name != addr => {
                    list.push(format!("{} <{addr}>", name.replace(['"', '\\'], "")));
                }
                _ => list.push(addr.to_owned()),
            }
        }
    }
    list.join(", ")
}

fn rebuild(subject: &str, sender: &str, to: &str, cc: &str, date: &str, body: &str) -> Vec<u8> {
    let mut out = String::new();
    let mut header = |name: &str, value: &str, address: bool| {
        if !value.is_empty() {
            out.push_str(&format!("{name}: {}\n", header_value(value, address)));
        }
    };
    header("Subject", subject, false);
    header("From", sender, true);
    header("To", to, true);
    header("Cc", cc, true);
    header("Date", &date_value(date), false);
    out.push_str("X-Cmli-Rebuilt: olm\nMIME-Version: 1.0\n");
    let html = body.contains('<');
    if body.is_empty() {
        out.push_str(
            "Content-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: 8bit\n\n(body unavailable)\n",
        );
    } else if html {
        let boundary = format!("cmli-{}", &crate::stage::sha256(body.as_bytes())[..16]);
        let plain = strip_tags(body);
        out.push_str(&format!(
            "Content-Type: multipart/alternative; boundary=\"{boundary}\"\n\n--{boundary}\nContent-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: 8bit\n\n{}\n--{boundary}\nContent-Type: text/html; charset=utf-8\nContent-Transfer-Encoding: 8bit\n\n{body}\n--{boundary}--\n",
            if plain.trim().is_empty() {
                "(body unavailable)"
            } else {
                &plain
            }
        ));
    } else {
        out.push_str(&format!(
            "Content-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: 8bit\n\n{body}\n"
        ));
    }
    out.into_bytes()
}

/// A header value on one line; non-ASCII text becomes an encoded word (RFC 2047). In an address list only the
/// display part is encoded, never the `<address>`.
fn header_value(value: &str, address: bool) -> String {
    let one: String = value
        .chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .collect();
    if one.is_ascii() {
        return one;
    }
    if address && let Some(at) = one.rfind('<') {
        let (display, addr) = one.split_at(at);
        let display = display.trim().trim_matches('"');
        if display.is_ascii() {
            return format!("{display} {addr}");
        }
        return format!("{} {addr}", encoded_word(display));
    }
    encoded_word(&one)
}

fn encoded_word(text: &str) -> String {
    format!(
        "=?UTF-8?B?{}?=",
        base64::engine::general_purpose::STANDARD.encode(text.as_bytes())
    )
}

/// A `Date:` value: an ISO time (`2024-03-18T12:00:00`, taken as UTC) becomes the mail notation; anything else is
/// passed through unchanged.
fn date_value(text: &str) -> String {
    let t = text.trim();
    let b = t.as_bytes();
    let iso = b.len() >= 19
        && b[4] == b'-'
        && b[7] == b'-'
        && (b[10] == b'T' || b[10] == b' ')
        && b[13] == b':'
        && b[16] == b':';
    if iso
        && let (Ok(y), Ok(m), Ok(d), Ok(h), Ok(mi), Ok(s)) = (
            t[0..4].parse::<i64>(),
            t[5..7].parse::<i64>(),
            t[8..10].parse::<i64>(),
            t[11..13].parse::<i64>(),
            t[14..16].parse::<i64>(),
            t[17..19].parse::<i64>(),
        )
        && (1..=12).contains(&m)
        && (1..=31).contains(&d)
        && h < 24
        && mi < 60
        && s < 61
    {
        return dates::rfc2822(dates::days_from_civil(y, m, d) * 86_400 + h * 3600 + mi * 60 + s);
    }
    t.to_owned()
}

fn strip_tags(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut in_tag = false;
    for c in html.chars() {
        match c {
            '<' => in_tag = true,
            '>' if in_tag => in_tag = false,
            c if !in_tag => out.push(c),
            _ => {}
        }
    }
    unescape(&out)
}

/// The common HTML entities and numeric references.
fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        rest = &rest[amp..];
        let decoded = rest.find(';').filter(|e| *e <= 10).and_then(|end| {
            let name = &rest[1..end];
            let c = match name {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "nbsp" => Some('\u{a0}'),
                _ => name
                    .strip_prefix("#x")
                    .or_else(|| name.strip_prefix("#X"))
                    .and_then(|h| u32::from_str_radix(h, 16).ok())
                    .or_else(|| name.strip_prefix('#').and_then(|d| d.parse().ok()))
                    .and_then(char::from_u32),
            }?;
            Some((c, end + 1))
        });
        match decoded {
            Some((c, used)) => {
                out.push(c);
                rest = &rest[used..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(raw: Vec<u8>) -> String {
        String::from_utf8(raw).unwrap()
    }

    #[test]
    fn a_complete_message_in_the_xml_is_taken_as_it_is() {
        let xml = "<emailMessage><OPFMessageCopyMimeBlob>From: a@example.org\nSubject: kept\n\nbody &amp; more\n</OPFMessageCopyMimeBlob></emailMessage>";
        let m = text(message_from_xml(xml.as_bytes()).unwrap());
        assert_eq!(m, "From: a@example.org\nSubject: kept\n\nbody & more\n");
    }

    #[test]
    fn without_one_the_message_is_rebuilt_from_its_fields_and_marked() {
        let xml = "<emailMessage><OPFMessageCopySubject>Hello</OPFMessageCopySubject>\
            <OPFMessageCopySenderAddress>a@example.org</OPFMessageCopySenderAddress>\
            <OPFMessageCopyToAddresses>b@example.org</OPFMessageCopyToAddresses>\
            <OPFMessageCopySentTime>2024-03-18T12:00:00</OPFMessageCopySentTime>\
            <OPFMessageCopyBody>plain words</OPFMessageCopyBody></emailMessage>";
        let m = text(message_from_xml(xml.as_bytes()).unwrap());
        assert!(m.contains("Subject: Hello\n"));
        assert!(m.contains("From: a@example.org\n"));
        assert!(m.contains("To: b@example.org\n"));
        assert!(m.contains("Date: Mon, 18 Mar 2024 12:00:00 +0000\n"));
        assert!(m.contains("X-Cmli-Rebuilt: olm\n"));
        assert!(m.ends_with("\n\nplain words\n"));
        assert!(super::super::looks_like_message(m.as_bytes()));
    }

    #[test]
    fn html_gets_a_plain_alternative_and_addresses_may_be_attributes() {
        let xml = "<emailMessage><OPFMessageCopyToAddresses>\
            <emailAddress OPFContactEmailAddressAddress=\"b@example.org\" OPFContactEmailAddressName=\"B Person\"/>\
            <emailAddress OPFContactEmailAddressAddress=\"c@example.org\"/>\
            </OPFMessageCopyToAddresses>\
            <OPFMessageCopyHTMLBody>&lt;p&gt;Fish &amp;amp; chips&lt;/p&gt;</OPFMessageCopyHTMLBody></emailMessage>";
        let m = text(message_from_xml(xml.as_bytes()).unwrap());
        assert!(m.contains("To: B Person <b@example.org>, c@example.org\n"));
        assert!(m.contains("multipart/alternative"));
        // the parser has already turned the XML entities into the HTML text <p>Fish &amp; chips</p>
        assert!(m.contains("\nFish & chips\n"));
        assert!(m.contains("<p>Fish &amp; chips</p>"));
    }

    #[test]
    fn non_ascii_header_text_is_encoded_and_addresses_stay_plain() {
        let v = header_value("Jörg Beispiel <j@example.org>", true);
        assert!(v.starts_with("=?UTF-8?B?") && v.ends_with(" <j@example.org>"));
        assert!(header_value("Grüße", false).starts_with("=?UTF-8?B?"));
        assert_eq!(header_value("two\nlines", false), "two lines");
    }

    #[test]
    fn dates_are_converted_when_they_are_iso_and_kept_otherwise() {
        assert_eq!(
            date_value("2024-03-18 12:00:00"),
            "Mon, 18 Mar 2024 12:00:00 +0000"
        );
        assert_eq!(
            date_value("Mon, 18 Mar 2024 12:00:00 +0000"),
            "Mon, 18 Mar 2024 12:00:00 +0000"
        );
        assert_eq!(date_value("2024-13-40T99:00:00"), "2024-13-40T99:00:00");
    }

    #[test]
    fn only_xml_below_a_messages_directory_is_a_message() {
        assert!(is_message_path("Accounts/a/Inbox/Messages/message_1.xml"));
        assert!(is_message_path(
            "Accounts/a/com.example.__Messages/Inbox/m.xml"
        ));
        assert!(!is_message_path("Accounts/a/Inbox/Contacts/c.xml"));
        assert!(!is_message_path(
            "Accounts/a/Inbox/Messages/Attachments/m.pdf"
        ));
    }

    #[test]
    fn xml_that_does_not_parse_is_refused() {
        assert!(message_from_xml(b"<a><b></a>").is_none());
        assert!(message_from_xml(&[0xff, 0xfe]).is_none());
    }
}
