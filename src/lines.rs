// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! Some servers write a CR before every LF that has none (Stalwart 1.4 does, 1.2 does not). What they hold is
//! then not what was sent and never counts as arrived. This only tells that case apart, to name the reason.

use sha2::{Digest, Sha256};

/// The words `run` and `verify` give for it.
pub(crate) const REASON: &str = "the server changes its line ends";

/// Size and SHA-256 of what such a server makes of `raw`, or nothing when there is no LF for it to touch.
pub(crate) fn rewritten(raw: &[u8]) -> Option<(u64, [u8; 32])> {
    let mut out = Vec::with_capacity(raw.len());
    let mut before = 0;
    for &byte in raw {
        if byte == b'\n' && before != b'\r' {
            out.push(b'\r');
        }
        out.push(byte);
        before = byte;
    }
    (out.len() > raw.len()).then(|| (out.len() as u64, Sha256::digest(&out).into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_bare_line_feed_is_rewritten() {
        assert_eq!(rewritten(b"a\r\nb\r\n"), None);
        assert_eq!(rewritten(b"a\rb"), None);
        let sha: [u8; 32] = Sha256::digest(b"\r\na\r\nb\r\n").into();
        assert_eq!(rewritten(b"\na\r\nb\n"), Some((8, sha)));
    }
}
