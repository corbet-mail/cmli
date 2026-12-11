// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! A small synchronous IMAP client: only what a read-mostly migration check needs.

pub mod client;
pub mod wire;

pub use client::{Connection, Folder, Msg, Options, Role, Selected, Traffic};
