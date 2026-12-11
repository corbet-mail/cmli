// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! Folder and label names as IMAP writes them (RFC 3501 modified UTF-7) turned into text for people.
//! Only the reading direction exists: the tool always sends a name back exactly as the server gave it.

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

#[cfg(test)]
mod tests {
    use super::*;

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
