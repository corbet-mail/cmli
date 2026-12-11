// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! Folder and label names as IMAP writes them (RFC 3501 modified UTF-7). Reading turns a name into text for
//! people; writing makes the directory name of a folder in a Maildir++ tree, where a literal dot has to be
//! escaped because the dot separates the levels of the hierarchy.

fn value(b: u8) -> Option<u32> {
    match b {
        b'A'..=b'Z' => Some(u32::from(b - b'A')),
        b'a'..=b'z' => Some(u32::from(b - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(b - b'0') + 52),
        b'+' => Some(62),
        b',' => Some(63),
        _ => None,
    }
}

/// The text of a modified UTF-7 name. A name that is not valid modified UTF-7 comes back unchanged.
pub fn decode(name: &str) -> String {
    if !name.contains('&') {
        return name.to_owned();
    }
    let bytes = name.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'&' {
            let start = i;
            while i < bytes.len() && bytes[i] != b'&' {
                i += 1;
            }
            out.push_str(&name[start..i]);
            continue;
        }
        let Some(end) = name[i + 1..].find('-').map(|p| i + 1 + p) else {
            return name.to_owned();
        };
        let run = &bytes[i + 1..end];
        if run.is_empty() {
            out.push('&'); // `&-` is a literal ampersand
        } else {
            let mut bits: u32 = 0;
            let mut nbits = 0;
            let mut units: Vec<u16> = Vec::new();
            for b in run {
                let Some(v) = value(*b) else {
                    return name.to_owned();
                };
                bits = (bits << 6) | v;
                nbits += 6;
                if nbits >= 16 {
                    nbits -= 16;
                    units.push(((bits >> nbits) & 0xffff) as u16);
                    bits &= (1 << nbits) - 1;
                }
            }
            match String::from_utf16(&units) {
                Ok(text) => out.push_str(&text),
                Err(_) => return name.to_owned(),
            }
        }
        i = end + 1;
    }
    out
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,";

fn flush(out: &mut String, run: &mut Vec<u16>) {
    if run.is_empty() {
        return;
    }
    out.push('&');
    let bytes: Vec<u8> = run.iter().flat_map(|u| u.to_be_bytes()).collect();
    for chunk in bytes.chunks(3) {
        let mut group = [0u8; 3];
        group[..chunk.len()].copy_from_slice(chunk);
        let n = (u32::from(group[0]) << 16) | (u32::from(group[1]) << 8) | u32::from(group[2]);
        // a chunk of 1 byte gives 2 characters, of 2 bytes 3 characters, of 3 bytes 4 characters
        for i in 0..=chunk.len() {
            out.push(BASE64[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out.push('-');
    run.clear();
}

/// The modified UTF-7 form of a name for one level of a Maildir++ folder: printable ASCII stays as it is,
/// `&` becomes `&-`, everything else, and the dot (which separates levels), is written in base64 runs.
pub fn encode_level(text: &str) -> String {
    let mut out = String::new();
    let mut run: Vec<u16> = Vec::new();
    for c in text.chars() {
        match c {
            '&' => {
                flush(&mut out, &mut run);
                out.push_str("&-");
            }
            '.' => c
                .encode_utf16(&mut [0; 2])
                .iter()
                .for_each(|u| run.push(*u)),
            ' '..='~' => {
                flush(&mut out, &mut run);
                out.push(c);
            }
            _ => c
                .encode_utf16(&mut [0; 2])
                .iter()
                .for_each(|u| run.push(*u)),
        }
    }
    flush(&mut out, &mut run);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_level_name_is_written_so_that_a_dot_never_splits_it_and_reads_back_the_same() {
        assert_eq!(encode_level("shop"), "shop");
        assert_eq!(encode_level("acme.outlet"), "acme&AC4-outlet");
        assert_eq!(encode_level("Tom & Jerry"), "Tom &- Jerry");
        assert_eq!(encode_level("Entw\u{fc}rfe"), "Entw&APw-rfe");
        assert_eq!(encode_level("a.b.c"), "a&AC4-b&AC4-c");
        assert_eq!(encode_level(".."), "&AC4ALg-");
        for name in [
            "shop",
            "acme.outlet",
            "Tom & Jerry",
            "Entw\u{fc}rfe",
            "a.\u{e9}.b",
            "\u{1f4e7} mail",
            "x&.y",
            "\u{65e5}\u{672c}\u{8a9e}.\u{65e5}",
        ] {
            let level = encode_level(name);
            assert!(!level.contains('.'), "{level}");
            assert_eq!(decode(&level), name, "{level}");
        }
    }

    #[test]
    fn plain_names_pass_unchanged() {
        assert_eq!(decode("INBOX"), "INBOX");
        assert_eq!(decode("[Gmail]/All Mail"), "[Gmail]/All Mail");
    }

    #[test]
    fn escaped_runs_become_text_and_an_escaped_ampersand_stays() {
        assert_eq!(decode("Entw&APw-rfe"), "Entwürfe");
        assert_eq!(decode("Tom &- Jerry"), "Tom & Jerry");
        assert_eq!(decode("&AOQ-&APY-&APw-"), "äöü");
        assert_eq!(decode("&U,BTFw-"), "台北");
    }

    #[test]
    fn a_broken_name_is_left_alone() {
        assert_eq!(decode("&abc"), "&abc");
        assert_eq!(decode("&!!!-"), "&!!!-");
    }
}
