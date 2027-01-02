// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! cmli: bring a person's old mail from another provider into a JMAP server, check that it arrived,
//! and only then, on an explicit command, empty the source.
//!
//! The copy itself is done by an existing importer (Vandelay, run as a separate program). This crate
//! reads the source without writing to it (`survey`), drives the importer from one declared job (`run`),
//! proves source, archive and target agree (`verify`), and holds the one command that deletes at the
//! source (`empty`), which refuses to act without a fresh verification receipt.

#![forbid(unsafe_code)]

pub mod account;
pub mod archive;
pub mod carve;
pub mod dates;
pub mod dedupe;
pub mod direct;
mod disposable;
pub mod empty;
pub mod engine;
pub mod error;
pub mod extract;
pub mod headers;
pub mod imap;
pub mod inventory;
pub mod jmap;
pub mod job;
pub mod journal;
pub mod limits;
mod lines;
pub mod maildir;
pub mod mbox;
pub mod mime;
pub mod place;
pub mod receipt;
pub mod report;
pub mod secret;
pub mod sorting;
pub mod stage;
pub mod survey;
mod transfer;
pub mod utf7;
pub mod verify;
