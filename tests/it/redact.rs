// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! No error of a connection shows the password, in any form it went over the line, whenever the server
//! chooses to repeat it.

use crate::fake_imap::{Fake, State, folder};
use crate::fake_jmap;
use base64::Engine as _;
use cmli::imap::client::{Connection, Options};
use cmli::jmap::{Client, Copied, CopyRequest};
use cmli::secret::SecretRef;
use serde_json::json;
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;

/// A quote and a backslash: inside `LOGIN` it is written otherwise than it is.
const PASSWORD: &str = "open\"sesame\\now";

fn options() -> Options {
    Options {
        allow_cleartext: true,
        retry_attempts: 0,
        ..Options::default()
    }
}

fn password() -> cmli::secret::Secret {
    let dir = crate::support::TempDir::new("redact");
    SecretRef::File(dir.write("pw", PASSWORD))
        .resolve()
        .unwrap()
}

/// Every text that holds the password as a client sends it.
fn forms() -> Vec<String> {
    let escaped = PASSWORD.replace('\\', "\\\\").replace('"', "\\\"");
    let plain = format!("\0user\0{PASSWORD}");
    let b64 = |text: String| base64::engine::general_purpose::STANDARD.encode(text);
    vec![
        PASSWORD.to_owned(),
        escaped,
        b64(plain),
        b64(format!("boss\0user\0{PASSWORD}")),
    ]
}

#[track_caller]
fn hidden(said: &str) {
    for form in forms() {
        assert!(!said.contains(&form), "{said}");
    }
    assert!(said.contains("<redacted>"), "{said}");
}

#[test]
fn a_session_ended_at_a_later_command_shows_no_password() {
    let fake = Fake::start(State {
        folders: vec![folder("INBOX", &[], vec![])],
        user: "user".into(),
        password: PASSWORD.into(),
        bye_at: Some("LIST".into()),
        ..State::default()
    });
    let mut conn = Connection::connect(&fake.url(), options()).unwrap();
    conn.login("user", None, &password()).unwrap();
    let said = conn.list().unwrap_err().to_string();
    assert!(said.contains("not welcome"), "{said}");
    hidden(&said);
}

/// A server that signs anyone in, unless it is to refuse that, and answers the next command by repeating the
/// line of the sign-in, as `how` puts it.
fn echo(capabilities: &'static str, refuse: bool, how: fn(&str, &str) -> String) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("imap://127.0.0.1:{}", listener.local_addr().unwrap().port());
    std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut out = stream.try_clone().unwrap();
        let mut sent = String::new();
        write!(out, "* OK ready\r\n").unwrap();
        for line in BufReader::new(stream).lines().map_while(Result::ok) {
            let Some((tag, rest)) = line.split_once(' ') else {
                continue;
            };
            let answer = match rest.split(' ').next().unwrap_or_default() {
                "CAPABILITY" => {
                    format!("* CAPABILITY IMAP4rev1 {capabilities}\r\n{tag} OK done\r\n")
                }
                "LOGIN" | "AUTHENTICATE" => {
                    sent = rest.to_owned();
                    if refuse {
                        how(tag, &sent)
                    } else {
                        format!("{tag} OK done\r\n")
                    }
                }
                _ => how(tag, &sent),
            };
            if out.write_all(answer.as_bytes()).is_err() {
                return;
            }
        }
    });
    url
}

#[test]
fn a_refused_command_or_an_unreadable_answer_shows_no_password() {
    let refused: fn(&str, &str) -> String = |tag, sent| format!("{tag} NO not now: {sent}\r\n");
    let later: fn(&str, &str) -> String =
        |tag, sent| format!("{tag} NO [OVERQUOTA] too much: {sent}\r\n");
    let another_tag: fn(&str, &str) -> String = |_, sent| {
        let last = sent.rsplit(' ').next().unwrap_or_default();
        format!("{last} OK done\r\n")
    };
    let garbled: fn(&str, &str) -> String = |_, sent| {
        let last = sent.rsplit(' ').next().unwrap_or_default();
        format!("{last} MAYBE\r\n")
    };
    for (capabilities, act_as) in [
        ("AUTH=PLAIN SASL-IR", None),
        ("AUTH=PLAIN SASL-IR", Some("boss")),
        ("", None),
    ] {
        for how in [refused, later, another_tag, garbled] {
            let url = echo(capabilities, false, how);
            let mut conn = Connection::connect(&url, options()).unwrap();
            conn.login("user", act_as, &password()).unwrap();
            hidden(&conn.list().unwrap_err().to_string());
            // and for as long as the connection lives
            let said = conn.examine("INBOX").unwrap_err().to_string();
            for form in forms() {
                assert!(!said.contains(&form), "{said}");
            }
        }
    }
}

#[test]
fn a_refused_sign_in_shows_no_password() {
    let refused: fn(&str, &str) -> String = |tag, sent| format!("{tag} NO wrong: {sent}\r\n");
    let later: fn(&str, &str) -> String =
        |tag, sent| format!("{tag} NO [OVERQUOTA] too much: {sent}\r\n");
    for capabilities in ["AUTH=PLAIN SASL-IR", ""] {
        for how in [refused, later] {
            let url = echo(capabilities, true, how);
            let mut conn = Connection::connect(&url, options()).unwrap();
            hidden(
                &conn
                    .login("user", None, &password())
                    .unwrap_err()
                    .to_string(),
            );
        }
    }
}

#[test]
fn what_a_jmap_server_says_of_a_refusal_shows_no_password() {
    let basic = base64::engine::general_purpose::STANDARD.encode(format!("a:{PASSWORD}"));
    let said = format!("no: Basic {basic} {PASSWORD}");
    let echo = said.clone();
    let fake = fake_jmap::start(
        &["a".to_owned()],
        Box::new(move |calls| {
            let why = json!({"type": echo, "description": echo});
            let name = calls[0][0].as_str().unwrap();
            let asked = calls[0][1].clone();
            Ok(vec![if asked["create"]["new"].is_object() {
                json!(["Mailbox/set", {"notCreated": {"new": why}}, "c"])
            } else if asked["create"].is_object() {
                json!([name, {"notCreated": {"k0": why}}, "c"])
            } else {
                json!(["error", why, "m"])
            }])
        }),
    );
    let client = Client::connect(&fake.url, "a", &password(), "a").unwrap();
    let ids = ["1".to_owned()];
    let none = BTreeSet::new();
    let request = CopyRequest {
        id: "1",
        mailboxes: &none,
        keywords: &none,
        received: "2020-01-01T00:00:00Z",
    };
    let copied = client.copy(&client, &[request]).unwrap();
    let Copied::Refused(why) = &copied[0] else {
        panic!("{copied:?}")
    };
    for shown in [
        client.mailboxes().unwrap_err().to_string(),
        client
            .create_mailbox("m", None, None)
            .unwrap_err()
            .to_string(),
        client.destroy(&ids, "s").unwrap_err().to_string(),
        why.clone(),
    ] {
        assert!(
            !shown.contains(&basic) && !shown.contains(PASSWORD),
            "{shown}"
        );
        assert!(shown.contains("no: Basic <redacted>"), "{shown}");
    }
}

#[test]
fn an_account_name_that_holds_the_password_is_not_listed_with_it() {
    let fake = fake_jmap::start(
        &[format!("mine-{PASSWORD}")],
        Box::new(|_| Ok(vec![json!(["error", {"type": "unknownMethod"}, "m"])])),
    );
    let said = Client::connect(&fake.url, "a", &password(), "other")
        .err()
        .unwrap()
        .to_string();
    assert!(said.contains("no account named other"), "{said}");
    hidden(&said);
}
