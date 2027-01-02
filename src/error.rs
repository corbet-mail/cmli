// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! One error type for the whole tool, with the exit status each kind maps to.

use std::fmt;

pub type Result<T> = std::result::Result<T, Error>;

/// Exit status of the process. Scripts and operators read these, so they are part of the interface.
pub mod exit {
    /// Everything went as asked.
    pub const OK: i32 = 0;
    /// A failure that a rerun will not cure (bad configuration, refused login, a protocol the server does not speak).
    pub const FAILED: i32 = 1;
    /// The command line or the job file is wrong.
    pub const USAGE: i32 = 2;
    /// Verification found a difference between source and target: nothing may be emptied.
    pub const MISMATCH: i32 = 3;
    /// The server asked us to stop for now (a bandwidth or rate wall). A rerun later continues where this one stopped.
    pub const RESUME_LATER: i32 = 75;
}

#[derive(Debug)]
pub enum Error {
    /// The job file or a command line value is unusable.
    Config(String),
    /// A local file or process could not be used.
    Io(String),
    /// The source server answered with something that ends the command.
    Source(String),
    /// The target server answered with something that ends the command.
    Target(String),
    /// The engine program failed.
    Engine(String),
    /// A server asked for a pause that is longer than we wait inside one run.
    Wall(String),
    /// The source and the target disagree.
    Mismatch(String),
    /// A guard refused an action (nothing was changed).
    Refused(String),
}

impl Error {
    pub fn status(&self) -> i32 {
        match self {
            Error::Config(_) => exit::USAGE,
            Error::Wall(_) => exit::RESUME_LATER,
            Error::Mismatch(_) => exit::MISMATCH,
            _ => exit::FAILED,
        }
    }

    /// The same error with each of these forms of a secret blanked out.
    pub fn without(mut self, forms: &[String]) -> Error {
        let text = self.text();
        *text = crate::secret::redact(std::mem::take(text), forms);
        self
    }

    /// The same error with something more to say.
    pub fn and(mut self, more: &str) -> Error {
        self.text().push_str(more);
        self
    }

    fn text(&mut self) -> &mut String {
        match self {
            Error::Config(t)
            | Error::Io(t)
            | Error::Source(t)
            | Error::Target(t)
            | Error::Engine(t)
            | Error::Wall(t)
            | Error::Mismatch(t)
            | Error::Refused(t) => t,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (kind, text) = match self {
            Error::Config(t) => ("configuration", t),
            Error::Io(t) => ("file", t),
            Error::Source(t) => ("source", t),
            Error::Target(t) => ("target", t),
            Error::Engine(t) => ("engine", t),
            Error::Wall(t) => ("paused by the server", t),
            Error::Mismatch(t) => ("mismatch", t),
            Error::Refused(t) => ("refused", t),
        };
        write!(f, "{kind}: {text}")
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Error {
        Error::Io(e.to_string())
    }
}
