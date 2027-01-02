// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! The last question before mail leaves the source: does the target still hold the copy that proves it?

use crate::disposable::disposable;
use crate::error::{Error, Result};
use crate::job::Job;
use crate::receipt::Arrived;
use cmll::{AccountId, Client, Login, Secret, Set, Value, mail};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write;

/// A number nobody can have used before: the standard library's hasher starts from the system's randomness.
fn random() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish()
}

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

fn pause(e: &Error) -> bool {
    matches!(e, Error::Wall(_))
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
        let password = job.target_password()?;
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

    /// Source and target must not be one mailbox under two names: emptying the one would empty the other. That
    /// is asked, not guessed: an empty folder with a name nobody has is made at the target, and the source must
    /// not show it. No mail is touched for it.
    pub(super) fn apart(&self, at_source: impl FnOnce() -> Result<Vec<String>>) -> Result<()> {
        let name = format!(
            "cmli-is-this-one-mailbox-{:016x}{:016x}",
            random(),
            random()
        );
        let mut made = Vec::new();
        let mut answer = Ok(());
        for account in self.accounts.values() {
            match self.make(&account.id, &name) {
                Ok(id) => made.push((&account.id, id)),
                Err(e) => {
                    answer = Err(e);
                    break;
                }
            }
        }
        if answer.is_ok() {
            answer = at_source().and_then(|folders| {
                // with a prefix where the source shows the folders of others
                if folders.iter().any(|f| f.contains(&name)) {
                    return Err(Error::Refused(
                        "source and target are one mailbox under two names: a folder just made at the \
                         target shows up at the source. Nothing was removed"
                            .into(),
                    ));
                }
                Ok(())
            });
        }
        // It goes again whatever the answer was, in every account.
        let mut left = None;
        for (a, id) in made {
            let change = Set {
                destroy: vec![id],
                ..Set::default()
            };
            let why = match self.client.set(a, "Mailbox", change) {
                Ok(gone) if gone.not_destroyed.is_empty() => continue,
                Ok(_) => Error::Target("a folder is not removed for this login".into()),
                Err(e) => failed(e),
            };
            // The first failure is kept, but a pause takes its place: it is what a rerun cures, and scripts
            // read that from the exit status.
            if left.is_none() || pause(&why) && !left.as_ref().is_some_and(pause) {
                left = Some(why);
            }
        }
        let stays = format!(
            "; the empty folder {name} is still at the target: remove it, no mail was touched"
        );
        match (answer, left) {
            (answer, None) => answer,
            (Err(first), Some(Error::Wall(asked))) if !pause(&first) => {
                Err(Error::Wall(format!("{asked}; before that: {first}{stays}")))
            }
            (Err(e), Some(_)) | (Ok(()), Some(e)) => Err(e.and(&stays)),
        }
    }

    fn make(&self, a: &AccountId, name: &str) -> Result<String> {
        let new = json!({"name": name, "parentId": null, "isSubscribed": true});
        let change = Set {
            create: [("new".to_owned(), new)].into_iter().collect(),
            ..Set::default()
        };
        let answer = self.client.set(a, "Mailbox", change).map_err(failed)?;
        answer.created_id("new").map(str::to_owned).ok_or_else(|| {
            let why = answer
                .not_created
                .get("new")
                .map_or("no reason given", |r| r.kind.as_str());
            Error::Refused(format!(
                "the target makes no folder for this login ({why}), so it cannot be asked whether source and \
                 target are one mailbox: nothing was removed"
            ))
        })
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

    /// The second line behind `apart`, asked right after the first message left the source: did anything go at
    /// the target with it? The proving copy is not enough to ask for, since a twin of the same content may
    /// stand in for the one that went.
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
