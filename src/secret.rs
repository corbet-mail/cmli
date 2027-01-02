// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! Secrets enter the tool only by reference (`env:NAME` or `file:PATH`), never as a value in a job file,
//! and never leave it except to the one connection or child process that needs them.

use crate::error::{Error, Result};
use base64::Engine as _;
use serde::{Deserialize, Deserializer};
use std::fmt;
use std::path::PathBuf;

/// Where a secret is read from.
#[derive(Clone, PartialEq, Eq)]
pub enum SecretRef {
    Env(String),
    File(PathBuf),
}

impl SecretRef {
    pub fn parse(text: &str) -> Result<SecretRef> {
        if let Some(name) = text.strip_prefix("env:") {
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                // Not echoed: what stands here by mistake is most likely the secret itself.
                return Err(Error::Config(
                    "`env:` needs the name of an environment variable (env:NAME)".into(),
                ));
            }
            Ok(SecretRef::Env(name.to_owned()))
        } else if let Some(path) = text.strip_prefix("file:") {
            if path.is_empty() {
                return Err(Error::Config("`file:` needs a path".into()));
            }
            Ok(SecretRef::File(PathBuf::from(path)))
        } else {
            // A job file never carries a value; naming the offending field is the caller's job, the value is not echoed.
            Err(Error::Config(
                "a secret must be a reference: `env:NAME` or `file:PATH`".into(),
            ))
        }
    }

    pub fn resolve(&self) -> Result<Secret> {
        let raw = match self {
            SecretRef::Env(name) => std::env::var(name).map_err(|_| {
                Error::Config(format!("the environment variable {name} is not set"))
            })?,
            SecretRef::File(path) => std::fs::read_to_string(path).map_err(|e| {
                Error::Config(format!(
                    "cannot read the secret file {}: {e}",
                    path.display()
                ))
            })?,
        };
        // A file written with an editor or `echo` ends in a newline that is not part of the secret.
        let value = raw.strip_suffix('\n').unwrap_or(&raw);
        let value = value.strip_suffix('\r').unwrap_or(value);
        if value.is_empty() {
            return Err(Error::Config(format!("the secret behind {self} is empty")));
        }
        Ok(Secret(value.to_owned()))
    }
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SecretRef::Env(name) => write!(f, "env:{name}"),
            SecretRef::File(path) => write!(f, "file:{}", path.display()),
        }
    }
}

impl fmt::Debug for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretRef({self})")
    }
}

impl<'de> Deserialize<'de> for SecretRef {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<SecretRef, D::Error> {
        let text = String::deserialize(d)?;
        SecretRef::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// A resolved secret. It never prints itself.
pub struct Secret(String);

impl Secret {
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Every text that gives the password away, as one of our sign-ins puts it on the line: plain, escaped as
    /// in an IMAP quoted string, and in base64, alone, with the user and the one acted as (SASL PLAIN) and
    /// after `user:` (HTTP Basic). A server may repeat any of them. Longest first, so that blanking them out
    /// in this order leaves no half of one whose other half was a shorter one.
    pub fn forms(&self, user: &str, act_as: Option<&str>) -> Vec<String> {
        let b64 = |text: String| base64::engine::general_purpose::STANDARD.encode(text);
        let password = &self.0;
        let mut forms = vec![
            password.clone(),
            password.replace('\\', "\\\\").replace('"', "\\\""),
            b64(password.clone()),
            b64(format!("\0{user}\0{password}")),
            b64(format!("{user}:{password}")),
        ];
        if let Some(act_as) = act_as {
            forms.push(b64(format!("{act_as}\0{user}\0{password}")));
        }
        forms.sort_by_key(|f| std::cmp::Reverse(f.len()));
        forms
    }
}

/// `text` with each of these forms of a secret blanked out.
pub fn redact(mut text: String, forms: &[String]) -> String {
    for form in forms.iter().filter(|f| !f.is_empty()) {
        text = text.replace(form.as_str(), "<redacted>");
    }
    text
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reference_names_its_source() {
        assert_eq!(
            SecretRef::parse("env:SOURCE_PASSWORD").unwrap(),
            SecretRef::Env("SOURCE_PASSWORD".into())
        );
        assert_eq!(
            SecretRef::parse("file:/run/secrets/x").unwrap(),
            SecretRef::File("/run/secrets/x".into())
        );
    }

    #[test]
    fn a_plain_value_is_refused_without_being_echoed() {
        let err = SecretRef::parse("hunter2").unwrap_err().to_string();
        assert!(!err.contains("hunter2"), "{err}");
        assert!(err.contains("env:NAME"), "{err}");
    }

    #[test]
    fn an_environment_name_must_be_a_name() {
        assert!(SecretRef::parse("env:").is_err());
        let err = SecretRef::parse("env:hunter2!").unwrap_err().to_string();
        assert!(!err.contains("hunter2"), "{err}");
    }

    #[test]
    fn a_file_secret_loses_one_trailing_newline_only() {
        let dir = std::env::temp_dir().join(format!("cmli-secret-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s");
        std::fs::write(&path, "pass word\n").unwrap();
        let secret = SecretRef::File(path.clone()).resolve().unwrap();
        assert_eq!(secret.expose(), "pass word");
        std::fs::write(&path, "\n").unwrap();
        assert!(
            SecretRef::File(path.clone()).resolve().is_err(),
            "an empty secret must be refused"
        );
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn a_form_that_holds_another_is_blanked_out_whole() {
        // With `\0user\0` before it, six bytes, the base64 of the password is the tail of the SASL PLAIN one.
        let forms = Secret("pw".into()).forms("user", None);
        assert_eq!(redact("AHVzZXIAcHc=".into(), &forms), "<redacted>");
    }

    #[test]
    fn a_secret_never_prints() {
        let s = Secret("hunter2".into());
        assert!(!format!("{s:?}").contains("hunter2"));
    }
}
