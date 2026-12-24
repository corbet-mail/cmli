// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! How big a message the target accepts: the smaller of the job's declared `limits.max_message_size` and
//! the JMAP session's `maxSizeUpload`. A larger message is never imported and never emptied.

use crate::error::{Error, Result};
use crate::job::Job;
use base64::Engine as _;
use serde_json::Value;
use std::time::Duration;

/// The engine's word for a refusal because of size.
pub const OVER_SIZE: &str = "overSize";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limit {
    pub declared: Option<u64>,
    pub advertised: Option<u64>,
    /// Why the target could not be asked.
    pub unasked: Option<String>,
}

impl Limit {
    /// The smaller of what is known.
    pub fn effective(&self) -> Option<u64> {
        [self.declared, self.advertised].into_iter().flatten().min()
    }

    /// The limit for a step that relies on it: the target must have been asked.
    pub fn required(&self) -> Result<Option<u64>> {
        match &self.unasked {
            Some(why) => Err(Error::Target(why.clone())),
            None => Ok(self.effective()),
        }
    }
}

/// Reads the job's declared limit and asks the target's session for its own. Reads only.
pub fn of(job: &Job) -> Result<Limit> {
    let target = job.target()?;
    let password = target.password.resolve()?;
    let declared = job.limits.max_message_size;
    let base = target.url.trim_end_matches('/');
    let url = if base.matches('/').count() <= 2 {
        format!("{base}/.well-known/jmap")
    } else {
        target.url.clone()
    };
    let auth = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!(
            "{}:{}",
            target.user,
            password.expose()
        ))
    );
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(60)))
        .redirect_auth_headers(ureq::config::RedirectAuthHeaders::SameHost)
        .build()
        .into();
    let session: std::result::Result<Value, String> = agent
        .get(&url)
        .header("Authorization", &auth)
        .call()
        .and_then(|mut r| r.body_mut().read_json())
        .map_err(|e| format!("the JMAP session could not be opened: {e}"));
    let (advertised, unasked) = match session {
        Ok(s) => (
            s["capabilities"]["urn:ietf:params:jmap:core"]["maxSizeUpload"]
                .as_u64()
                .filter(|n| *n > 0),
            None,
        ),
        Err(why) => (None, Some(why)),
    };
    Ok(Limit {
        declared,
        advertised,
        unasked,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_smaller_known_limit_counts_and_an_unasked_target_is_not_relied_on() {
        let mut l = Limit {
            declared: Some(10),
            advertised: Some(5),
            unasked: None,
        };
        assert_eq!(l.required().unwrap(), Some(5));
        l.advertised = None;
        assert_eq!(l.effective(), Some(10));
        l.unasked = Some("no answer".into());
        assert!(l.required().is_err());
        assert_eq!(l.effective(), Some(10));
    }
}
