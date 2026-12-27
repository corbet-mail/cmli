// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! The last question before mail leaves the source: does the target still hold the copy that proves it?

use crate::disposable::disposable;
use crate::error::{Error, Result};
use crate::job::Job;
use crate::receipt::Arrived;
use cmll::{AccountId, Client, Login, Secret, Value, mail};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write;

fn failed(e: cmll::Error) -> Error {
    match e {
        e @ cmll::Error::Status {
            status: 429 | 503, ..
        } => Error::Wall(format!(
            "the target asked for a pause: {e}; run again later, it goes on"
        )),
        cmll::Error::Partial { cause, .. } => failed(*cause),
        e => Error::Target(e.to_string()),
    }
}

/// Of one email: the blob id of its content and the mailboxes it is in.
type Email = (String, Vec<String>);

/// The emails of one account, followed from change to change.
struct Account {
    id: AccountId,
    state: String,
    /// By email id.
    emails: HashMap<String, Email>,
}

pub(super) struct Check {
    client: Client,
    accounts: BTreeMap<String, Account>,
}

fn read(
    client: &Client,
    a: &AccountId,
    ids: &[String],
    into: &mut HashMap<String, Email>,
) -> Result<()> {
    let got = client
        .get(a, "Email", ids, &["id", "blobId", "mailboxIds"])
        .map_err(failed)?;
    for id in got.not_found {
        into.remove(&id);
    }
    for e in got.list {
        let (Some(id), Some(blob)) = (e["id"].as_str(), e["blobId"].as_str()) else {
            return Err(Error::Target("an email came without its content".into()));
        };
        // no mailbox named: nothing says that it stays
        let mailboxes = e["mailboxIds"]
            .as_object()
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        into.insert(id.to_owned(), (blob.to_owned(), mailboxes));
    }
    Ok(())
}

impl Account {
    fn list(client: &Client, id: AccountId) -> Result<Account> {
        let state = client.get(&id, "Email", &[], &[]).map_err(failed)?.state;
        let ids = client
            .ids(&id, "Email", Value::Null, Value::Null)
            .map_err(failed)?;
        let mut emails = HashMap::new();
        read(client, &id, &ids, &mut emails)?;
        Ok(Account { id, state, emails })
    }

    fn catch_up(&mut self, client: &Client) -> Result<()> {
        let changes = client
            .changes(&self.id, "Email", &self.state)
            .map_err(failed)?;
        for id in &changes.destroyed {
            self.emails.remove(id);
        }
        let changed: Vec<String> = changes.created.into_iter().chain(changes.updated).collect();
        read(client, &self.id, &changed, &mut self.emails)?;
        self.state = changes.new_state;
        Ok(())
    }
}

impl Check {
    /// Signs in to the target and lists the accounts these copies are in.
    pub(super) fn connect<'a>(
        job: &Job,
        copies: impl Iterator<Item = &'a Arrived>,
    ) -> Result<Check> {
        let t = job.target()?;
        let password = t.password.resolve()?;
        let login = Login::basic(&t.url, &t.user, Secret::new(password.expose())).keep_origin();
        let client = Client::connect(&login).map_err(failed)?;
        let names: BTreeSet<&str> = copies.map(|c| c.account.as_str()).collect();
        let mut accounts = BTreeMap::new();
        for name in names {
            let id = client.account(name).map_err(failed)?;
            accounts.insert(name.to_owned(), Account::list(&client, id)?);
        }
        Ok(Check { client, accounts })
    }

    /// How many emails of each content last, in every listed account.
    pub(super) fn lasting(&mut self) -> Result<HashMap<(String, String), u64>> {
        let mut out = HashMap::new();
        for (name, account) in &mut self.accounts {
            account.catch_up(&self.client)?;
            let folders = mail::folders(&self.client, &account.id).map_err(failed)?;
            let discard = disposable(&folders.list);
            for (blob, m) in account.emails.values() {
                if !m.is_empty() && m.iter().all(|m| !discard.contains(m)) {
                    *out.entry((name.clone(), blob.clone())).or_default() += 1;
                }
            }
        }
        Ok(out)
    }

    /// Asked right after the first message left the source: did anything go at the target with it? One mailbox
    /// can have two names, and then the removal takes the copy too. The proving copy is not enough to ask for,
    /// since a twin of the same content may stand in for the one that went.
    pub(super) fn still<'a>(
        &mut self,
        before: &HashMap<(String, String), u64>,
        copies: impl Iterator<Item = &'a Arrived>,
    ) -> Result<()> {
        let held = self.holds(copies);
        if let Err(e) = &held
            && !matches!(e, Error::Mismatch(_))
        {
            return held;
        }
        let now = self.lasting()?;
        if held.is_err() || before.iter().any(|(k, n)| now.get(k).is_none_or(|m| m < n)) {
            return Err(Error::Mismatch(
                "a copy at the target went when the first message left the source: they look like one mailbox \
                 under two names (or mail was removed at the target just now). Nothing more is removed; that \
                 first message is to be had back from the Trash folder of the source, if it has one"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Stops unless the target holds every one of these copies now, with the content that was proven.
    pub(super) fn holds<'a>(&mut self, copies: impl Iterator<Item = &'a Arrived>) -> Result<()> {
        let mut wanted: BTreeMap<&str, Vec<&Arrived>> = BTreeMap::new();
        for c in copies {
            wanted.entry(&c.account).or_default().push(c);
        }
        for (name, copies) in wanted {
            let account = self.accounts.get_mut(name).ok_or_else(|| {
                Error::Target("a copy is in an account that was not listed".into())
            })?;
            account.catch_up(&self.client)?;
            // the content of a removed email can still be asked for a while: the email itself must be there
            let folders = mail::folders(&self.client, &account.id).map_err(failed)?;
            let discard = disposable(&folders.list);
            let there: HashSet<&str> = account.emails.values().map(|e| e.0.as_str()).collect();
            let stays: HashSet<&str> = account
                .emails
                .values()
                .filter(|(_, m)| !m.is_empty() && m.iter().all(|m| !discard.contains(m)))
                .map(|e| e.0.as_str())
                .collect();
            let blobs: Vec<String> = copies.iter().map(|c| c.blob.clone()).collect();
            let digests = mail::digests(&self.client, &account.id, &blobs).map_err(failed)?;
            let missing = copies
                .iter()
                .filter(|c| {
                    !stays.contains(c.blob.as_str())
                        || digests.get(&c.blob).is_none_or(|d| hex(d) != c.sha256)
                })
                .count();
            if missing > 0 {
                let binned = copies
                    .iter()
                    .filter(|c| there.contains(c.blob.as_str()) && !stays.contains(c.blob.as_str()))
                    .count();
                return Err(Error::Mismatch(format!(
                    "the target no longer holds {missing} of the messages that are next ({binned} of them \
                     only in the trash or spam folder, which empties itself): nothing of them was touched; \
                     run verify again"
                )));
            }
        }
        Ok(())
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}
