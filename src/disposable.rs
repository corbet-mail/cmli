// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! The mailboxes a server empties by itself: trash, junk and everything below them. A copy there proves nothing,
//! since it goes without anybody doing anything.

use std::collections::HashSet;

/// The ids of those mailboxes among these.
pub(crate) fn disposable(list: &[cmll::mail::Folder]) -> HashSet<String> {
    let mut out: HashSet<String> = list
        .iter()
        .filter(|f| matches!(f.role.as_deref(), Some("trash" | "junk")))
        .map(|f| f.id.clone())
        .collect();
    loop {
        let below: Vec<String> = list
            .iter()
            .filter(|f| !out.contains(&f.id))
            .filter(|f| f.parent.as_ref().is_some_and(|p| out.contains(p)))
            .map(|f| f.id.clone())
            .collect();
        if below.is_empty() {
            return out;
        }
        out.extend(below);
    }
}
