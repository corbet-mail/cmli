// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! A server that answers JMAP requests from a closure, for what the real server cannot be made to do on
//! demand (asking to slow down) or cannot hold quickly (an account of 146,265 messages).

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::Arc;

/// Answers one `methodCalls` request: `Err` is an HTTP status, `Ok` the list of method responses.
pub type Answer = dyn Fn(&[Value]) -> Result<Vec<Value>, u16> + Send + Sync;

pub struct Fake {
    pub url: String,
}

/// Starts a server whose session lists `accounts`; account `name` has the id `id-name`.
pub fn start(accounts: &[String], answer: Box<Answer>) -> Fake {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let url = format!("http://{}", listener.local_addr().expect("its address"));
    let listed: serde_json::Map<String, Value> = accounts
        .iter()
        .map(|name| {
            (
                format!("id-{name}"),
                json!({"name": name, "isReadOnly": false}),
            )
        })
        .collect();
    let session = json!({
        "apiUrl": format!("{url}/api"),
        "downloadUrl": format!("{url}/download/{{accountId}}/{{blobId}}/{{name}}"),
        "uploadUrl": format!("{url}/upload/{{accountId}}"),
        "eventSourceUrl": format!("{url}/events"),
        "state": "s",
        "username": "admin",
        "primaryAccounts": {},
        "accounts": listed,
        "capabilities": {"urn:ietf:params:jmap:core": {"maxObjectsInGet": 500, "maxObjectsInSet": 500},
            "urn:ietf:params:jmap:blob": {}},
    });
    let answer: Arc<Answer> = Arc::from(answer);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { break };
            let (answer, session) = (answer.clone(), session.clone());
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().expect("a second handle"));
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    return;
                }
                let get = line.starts_with("GET");
                let mut length = 0;
                loop {
                    line.clear();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).expect("the body");
                let (status, out) = if get {
                    (200, session)
                } else {
                    let request: Value = serde_json::from_slice(&body).expect("JSON");
                    match answer(request["methodCalls"].as_array().expect("calls")) {
                        Ok(r) => (200, json!({ "methodResponses": r })),
                        Err(status) => (status, json!({})),
                    }
                };
                let out = out.to_string();
                let mut stream = stream;
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}",
                    out.len()
                );
            });
        }
    });
    Fake { url }
}
