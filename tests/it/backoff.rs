// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! A server that asks to slow down is waited for.

use crate::fake_jmap;
use crate::support::TempDir;
use cmli::jmap::{Client, Copied, CopyRequest, Patience};
use cmli::secret::SecretRef;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

fn client(url: &str) -> Client {
    let dir = TempDir::new("backoff");
    let secret = SecretRef::File(dir.write("pw", "x")).resolve().unwrap();
    let mut client = Client::connect(url, "a", &secret, "a").unwrap();
    client.patience = Patience {
        first: Duration::from_millis(5),
        longest: Duration::from_millis(20),
        total: Duration::from_millis(200),
    };
    client
}

fn mailboxes() -> Vec<Value> {
    vec![json!(["Mailbox/get", {"list": [{"id": "x", "name": "Inbox"}]}, "m"])]
}

#[test]
fn too_many_requests_and_rate_limits_are_waited_out() {
    let asked = Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    let fake = fake_jmap::start(
        &["a".to_owned()],
        Box::new(move |_| match count.fetch_add(1, Ordering::SeqCst) {
            0 | 1 => Err(429),
            2 => Ok(vec![json!(["error", {"type": "rateLimit"}, "m"])]),
            _ => Ok(mailboxes()),
        }),
    );
    assert_eq!(client(&fake.url).mailboxes().unwrap().len(), 1);
    assert_eq!(asked.load(Ordering::SeqCst), 4);
}

#[test]
fn patience_ends() {
    let fake = fake_jmap::start(&["a".to_owned()], Box::new(|_| Err(429)));
    let error = client(&fake.url).mailboxes().unwrap_err().to_string();
    assert!(error.contains("429"), "{error}");
}

#[test]
fn a_copy_over_quota_is_sent_again_and_only_what_was_not_copied() {
    let asked = Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    let fake = fake_jmap::start(
        &["a".to_owned()],
        Box::new(move |calls| {
            let keys: Vec<&String> = calls[0][1]["create"].as_object().unwrap().keys().collect();
            Ok(vec![match count.fetch_add(1, Ordering::SeqCst) {
                0 => {
                    assert_eq!(keys.len(), 2);
                    json!(["Email/copy", {
                        "created": {"k0": {"id": "n0"}},
                        "notCreated": {"k1": {"type": "overQuota"}}
                    }, "c"])
                }
                _ => {
                    assert_eq!(keys, ["k1"]);
                    json!(["Email/copy", {"created": {"k1": {"id": "n1"}}}, "c"])
                }
            }])
        }),
    );
    let client = client(&fake.url);
    let none = BTreeSet::new();
    let request = |id| CopyRequest {
        id,
        mailboxes: &none,
        keywords: &none,
        received: "2020-01-01T00:00:00Z",
    };
    let copied = client.copy(&client, &[request("1"), request("2")]).unwrap();
    assert_eq!(copied, [Copied::New("n0".into()), Copied::New("n1".into())]);
}
