// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! One integration test binary (one link of the dependency closure). Tests that need an external program
//! (the importer, a throwaway mail server) skip themselves, saying so, unless the program is named in the environment.

mod across;
mod backoff;
#[cfg(unix)]
mod direct;
#[cfg(unix)]
mod direct_odd;
mod direct_receipt;
mod empty;
#[cfg(unix)]
mod engine;
mod extract;
mod fake_imap;
mod fake_jmap;
mod gmail_empty;
mod held;
mod inventory;
#[cfg(unix)]
mod kills;
#[cfg(unix)]
mod real;
mod redact;
#[cfg(unix)]
mod repairs;
mod scale;
mod sorting;
mod stalwart;
mod support;
mod survey;
mod too_large;
