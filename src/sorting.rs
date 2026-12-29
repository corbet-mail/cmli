// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! The sorter: the owner's table decides, for every message of an old mailbox, where it goes in the new
//! postal system (an address, whose plus part is a folder), or that it is not kept. The decision is made on
//! the facts of the inventory alone, so a dry run needs no network, and every message gets one recorded
//! outcome: nothing is dropped without a trace.
//!
//! The rules are declared data (TOML), tried top to bottom; the first row whose conditions all hold takes the
//! message. There is no learning and no model in it: the same table and the same inventory give the same outcomes.

use crate::dates;
use crate::error::{Error, Result};
use crate::inventory::{self, Store};
use crate::job::{Limits, Rare, Sorting};
use crate::survey::{human, table};
use crate::utf7;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// The special folders a row may name; the target's own folder of that role takes the mail.
pub const ROLES: &[&str] = &["sent", "drafts", "archive", "trash", "junk"];

/// The level of a plus address that stands for the service the sender belongs to.
pub const SERVICE: &str = "{service}";

/// The most folders inside each other one plus address may name.
pub const MAX_LEVELS: usize = 10;

/// Folder names a plus part may not take: the target files its own special folders under these names, so a
/// plus folder of the same name would be the same folder. Only the first level of a path can collide.
const RESERVED: &[&str] = &[
    "inbox",
    "sent",
    "sent items",
    "sent mail",
    "sent messages",
    "sent-mail",
    "draft",
    "drafts",
    "archive",
    "archives",
    "archived",
    "trash",
    "deleted",
    "deleted items",
    "deleted messages",
    "junk",
    "junk mail",
    "junk e-mail",
    "junk email",
    "spam",
];

/// One value or a list of them, as the table writes conditions.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Many {
    One(String),
    Some(Vec<String>),
}

impl Many {
    fn list(self) -> Vec<String> {
        match self {
            Many::One(s) => vec![s],
            Many::Some(v) => v,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTable {
    version: u32,
    unmatched: Option<String>,
    #[serde(default)]
    complete: bool,
    #[serde(default)]
    services: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    groups: BTreeMap<String, Vec<String>>,
    #[serde(default, rename = "row")]
    rows: Vec<RawRow>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRow {
    name: String,
    #[serde(default)]
    when: Alternatives,
    to: Option<String>,
    role: Option<String>,
    leave: Option<bool>,
    review: Option<bool>,
    /// For a `role` row when there are several accounts: whose folder of that role.
    account: Option<String>,
}

/// `when` is one table of conditions, or a list of tables: the row then takes a message that meets all the
/// conditions of any one of them.
#[derive(Debug)]
struct Alternatives(Vec<RawWhen>);

impl Default for Alternatives {
    fn default() -> Alternatives {
        Alternatives(vec![RawWhen::default()])
    }
}

impl<'de> Deserialize<'de> for Alternatives {
    fn deserialize<D: serde::Deserializer<'de>>(
        d: D,
    ) -> std::result::Result<Alternatives, D::Error> {
        use serde::de::{MapAccess, SeqAccess, Visitor, value::MapAccessDeserializer};
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Alternatives;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a table of conditions or a list of such tables")
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                map: A,
            ) -> std::result::Result<Alternatives, A::Error> {
                Ok(Alternatives(vec![RawWhen::deserialize(
                    MapAccessDeserializer::new(map),
                )?]))
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Alternatives, A::Error> {
                let mut all = Vec::new();
                while let Some(w) = seq.next_element::<RawWhen>()? {
                    all.push(w);
                }
                Ok(Alternatives(all))
            }
        }
        d.deserialize_any(V)
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWhen {
    from: Option<Many>,
    subject: Option<Many>,
    recipient: Option<Many>,
    plus: Option<Many>,
    from_domain: Option<Many>,
    folder: Option<Many>,
    label: Option<Many>,
    list_id: Option<Many>,
    list: Option<bool>,
    list_unsubscribe: Option<bool>,
    bulk: Option<bool>,
    auto: Option<bool>,
    sent: Option<bool>,
    seen: Option<bool>,
    he_wrote: Option<bool>,
    in_his_conversation: Option<bool>,
    before: Option<String>,
    after: Option<String>,
    larger_than: Option<u64>,
    group: Option<Many>,
    /// Conditions that must not hold: the row passes over a message that meets all of them (or all of any
    /// one, when this is a list).
    not: Option<Alternatives>,
}

/// What a row does with the messages it takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dest {
    /// An address of the target account. Each `+` part is a folder inside the one before; none means the inbox.
    To { address: String, path: Vec<String> },
    /// The target's special folder of this role.
    Role(String),
    /// Not kept: nothing is downloaded and nothing is written.
    Leave,
    /// Undecided: nothing is imported until the owner decides.
    Review,
}

impl Dest {
    fn kind(&self) -> &'static str {
        match self {
            Dest::To { .. } => "to",
            Dest::Role(_) => "role",
            Dest::Leave => "leave",
            Dest::Review => "review",
        }
    }

    /// The text the owner reads: the address, the role, or the word.
    fn target(&self) -> String {
        match self {
            Dest::To { address, .. } => address.clone(),
            Dest::Role(r) => r.clone(),
            _ => String::new(),
        }
    }

    /// The folder the mail ends up in, when it is kept.
    fn folder(&self) -> Option<String> {
        match self {
            Dest::To { path, .. } if path.is_empty() => Some("INBOX".into()),
            Dest::To { path, .. } => Some(path.join("/")),
            Dest::Role(r) => Some(r.clone()),
            _ => None,
        }
    }

    pub fn is_kept(&self) -> bool {
        matches!(self, Dest::To { .. } | Dest::Role(_))
    }
}

#[derive(Debug, Default)]
struct Conditions {
    from: Patterns,
    subject: Patterns,
    recipient: Patterns,
    plus: Patterns,
    from_domain: Patterns,
    folder: Patterns,
    label: Patterns,
    list_id: Patterns,
    list: Option<bool>,
    list_unsubscribe: Option<bool>,
    bulk: Option<bool>,
    auto: Option<bool>,
    sent: Option<bool>,
    seen: Option<bool>,
    he_wrote: Option<bool>,
    in_his_conversation: Option<bool>,
    before: Option<i64>,
    after: Option<i64>,
    larger_than: Option<u64>,
    /// The services of the named groups, lowercase; `grouped` when the condition is written at all.
    group: BTreeSet<String>,
    grouped: bool,
    not: Vec<Conditions>,
}

impl Conditions {
    fn is_empty(&self) -> bool {
        [
            &self.from,
            &self.subject,
            &self.recipient,
            &self.plus,
            &self.from_domain,
            &self.folder,
            &self.label,
            &self.list_id,
        ]
        .iter()
        .all(|l| l.is_empty())
            && [
                self.list,
                self.list_unsubscribe,
                self.bulk,
                self.auto,
                self.sent,
                self.seen,
                self.he_wrote,
                self.in_his_conversation,
            ]
            .iter()
            .all(Option::is_none)
            && self.before.is_none()
            && self.after.is_none()
            && self.larger_than.is_none()
            && !self.grouped
            && self.not.is_empty()
    }

    fn uses_subject(&self) -> bool {
        !self.subject.is_empty() || self.not.iter().any(Conditions::uses_subject)
    }
}

#[derive(Debug)]
pub struct Row {
    pub name: String,
    /// The alternatives: the row takes a message that meets every condition of at least one of them.
    cond: Vec<Conditions>,
    pub dest: Dest,
    /// For a `role` destination: the account whose folder it is; the source account when none.
    pub account: Option<String>,
}

impl Row {
    fn holds(&self, m: &Facts, low: &Lowered) -> bool {
        self.cond.iter().any(|c| c.holds(m, low))
    }

    #[cfg(test)]
    fn matches(&self, m: &Facts) -> bool {
        self.holds(m, &Lowered::of(m))
    }
}

#[derive(Debug)]
pub struct Table {
    pub rows: Vec<Row>,
    /// What a message no row takes becomes: `review`, `leave` or an address.
    pub unmatched: Dest,
    /// SHA-256 of the table's text: an outcome belongs to exactly one table.
    pub hash: String,
    /// `(domain, service name)` from `[services]`.
    services: Vec<(String, String)>,
    /// Service names (lowercase) that `[groups]` lists, each with its group.
    grouped: BTreeMap<String, String>,
    rare: Option<Rare>,
    accounts: Accounts,
}

/// The accounts a table may file into: each with its addresses in lowercase. A single target account has no
/// name here.
#[derive(Debug, Clone, Default)]
pub struct Accounts(Vec<Account>);

#[derive(Debug, Clone)]
struct Account {
    name: Option<String>,
    addresses: Vec<String>,
    max_mailboxes: Option<u64>,
}

/// `local+a+b@domain` as `local@domain`, lowercase.
fn base_address(address: &str) -> Option<String> {
    let (local, domain) = address.rsplit_once('@')?;
    let local = local.split_once('+').map_or(local, |x| x.0);
    Some(format!("{local}@{domain}").to_ascii_lowercase())
}

impl Accounts {
    pub fn one(addresses: &[String]) -> Accounts {
        Accounts(vec![Account {
            name: None,
            addresses: addresses.iter().map(|a| a.to_ascii_lowercase()).collect(),
            max_mailboxes: None,
        }])
    }

    pub fn of(sorting: &Sorting) -> Accounts {
        if sorting.accounts.is_empty() {
            return Accounts::one(&sorting.addresses);
        }
        Accounts(
            sorting
                .accounts
                .iter()
                .map(|a| Account {
                    name: Some(a.account.clone()),
                    addresses: a.addresses.iter().map(|a| a.to_ascii_lowercase()).collect(),
                    max_mailboxes: a.max_mailboxes,
                })
                .collect(),
        )
    }

    fn several(&self) -> bool {
        self.0.first().is_some_and(|a| a.name.is_some())
    }

    fn check(&self) -> Result<()> {
        if self.0.iter().all(|a| a.addresses.is_empty()) {
            return Err(Error::Config(
                "sorting.addresses names no address of the target account".into(),
            ));
        }
        let mut seen: HashMap<&str, usize> = HashMap::new();
        for (i, account) in self.0.iter().enumerate() {
            for address in &account.addresses {
                if seen.insert(address, i).is_some_and(|other| other != i) {
                    return Err(Error::Config(format!(
                        "`{address}` is listed for two accounts"
                    )));
                }
            }
        }
        Ok(())
    }

    fn of_address(&self, address: &str) -> Option<&Account> {
        let base = base_address(address)?;
        self.0.iter().find(|a| a.addresses.contains(&base))
    }

    fn index_of(&self, address: &str) -> Option<usize> {
        let base = base_address(address)?;
        self.0.iter().position(|a| a.addresses.contains(&base))
    }

    /// The name of the account a destination is in; empty when there is one account or none is named.
    fn name_of(&self, dest: &Dest) -> String {
        match dest {
            Dest::To { address, .. } => self
                .of_address(address)
                .and_then(|a| a.name.clone())
                .unwrap_or_default(),
            _ => String::new(),
        }
    }
}

/// The patterns of one condition, prepared when the table is read: `*` matches any run of characters, `?`
/// one character, case is ignored and no other character is special. An entry without `*` and `?` is looked up.
#[derive(Debug, Default)]
struct Patterns {
    exact: HashSet<String>,
    wild: Vec<Vec<char>>,
}

impl Patterns {
    fn new(all: impl IntoIterator<Item = String>) -> Patterns {
        let mut out = Patterns::default();
        for p in all {
            let p = p.to_lowercase();
            if p.contains(['*', '?']) {
                out.wild.push(p.chars().collect());
            } else {
                out.exact.insert(p);
            }
        }
        out
    }

    fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.wild.is_empty()
    }

    /// Whether an empty entry is among them.
    fn has_blank(&self) -> bool {
        self.exact.contains("")
    }

    /// `text` is lowercase.
    fn any(&self, text: &str) -> bool {
        self.exact.contains(text) || self.wild.iter().any(|p| wild(p, text))
    }
}

/// Both sides are lowercase.
fn wild(p: &[char], text: &str) -> bool {
    let next = |at: usize| text[at..].chars().next();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (None::<usize>, 0usize);
    while let Some(c) = next(ti) {
        // the pattern's `*` first: a `*` in the text must not use it up
        if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if pi < p.len() && (p[pi] == '?' || p[pi] == c) {
            pi += 1;
            ti += c.len_utf8();
        } else if let Some(s) = star {
            pi = s + 1;
            mark += next(mark).map_or(1, char::len_utf8);
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// The text fields of one message, lowercased once for all rows.
struct Lowered {
    from: Option<String>,
    subject: Option<String>,
    from_domain: Option<String>,
    from_group: Option<String>,
    recipients: Vec<(String, Option<String>)>,
    folders: Vec<String>,
    labels: Vec<String>,
    list_id: Option<String>,
    service: Option<String>,
}

impl Lowered {
    fn of(m: &Facts) -> Lowered {
        let low = |s: &Option<String>| s.as_deref().map(str::to_lowercase);
        Lowered {
            from: low(&m.from),
            subject: low(&m.subject),
            from_domain: low(&m.from_domain),
            from_group: low(&m.from_group),
            recipients: m
                .recipients
                .iter()
                .map(|(a, t)| (a.to_lowercase(), low(t)))
                .collect(),
            folders: std::iter::once(&m.folder)
                .chain(&m.places)
                .map(|f| f.to_lowercase())
                .collect(),
            labels: m.labels.iter().map(|l| l.to_lowercase()).collect(),
            list_id: low(&m.list_id),
            service: low(&m.service),
        }
    }
}

fn day(value: &str, what: &str, row: &str) -> Result<i64> {
    let bad = || {
        Error::Config(format!(
            "row `{row}`: `{what}` must be a date written YYYY-MM-DD"
        ))
    };
    let mut parts = value.split('-');
    let (y, m, d) = (
        parts.next().and_then(|v| v.parse::<i64>().ok()),
        parts.next().and_then(|v| v.parse::<i64>().ok()),
        parts.next().and_then(|v| v.parse::<i64>().ok()),
    );
    match (y, m, d, parts.next()) {
        (Some(y), Some(m), Some(d), None)
            if (1970..=2200).contains(&y) && (1..=12).contains(&m) && (1..=31).contains(&d) =>
        {
            Ok(dates::days_from_civil(y, m, d) * 86_400)
        }
        _ => Err(bad()),
    }
}

impl Table {
    fn uses_subject(&self) -> bool {
        self.rows
            .iter()
            .any(|r| r.cond.iter().any(Conditions::uses_subject))
    }

    /// Reads and checks a table. `addresses` are the addresses that name the target account.
    /// A parse error names the line and the problem and never quotes the text.
    pub fn load(path: &std::path::Path, addresses: &[String]) -> Result<Table> {
        Table::parse(&read_table(path)?, addresses)
    }

    /// The table of a job, with its accounts and its rule for rare services.
    pub fn for_job(sorting: &Sorting) -> Result<Table> {
        Table::parse_with(
            &read_table(&sorting.table)?,
            Accounts::of(sorting),
            sorting.rare.clone(),
        )
    }

    /// The name of the account an address is of, when there are several.
    pub fn account_of(&self, address: &str) -> Option<&str> {
        self.accounts.of_address(address)?.name.as_deref()
    }

    /// The declared accounts with their own folder limits; empty when there is only one, unnamed account.
    /// Names everything that decides where a message goes, apart from the messages themselves: the table's
    /// text, the version of the rules, `rare` and the accounts.
    pub fn identity(&self) -> String {
        format!("{} {:?}", self.hash, self.accounts)
    }

    pub fn accounts(&self) -> Vec<(&str, Option<u64>)> {
        self.accounts
            .0
            .iter()
            .filter_map(|a| Some((a.name.as_deref()?, a.max_mailboxes)))
            .collect()
    }

    pub fn parse(text: &str, addresses: &[String]) -> Result<Table> {
        Table::parse_with(text, Accounts::one(addresses), None)
    }

    pub fn parse_with(text: &str, accounts: Accounts, rare: Option<Rare>) -> Result<Table> {
        let raw: RawTable = toml::from_str(text).map_err(|e| {
            let line = e.span().map_or(0, |s| {
                text[..s.start.min(text.len())].matches('\n').count() + 1
            });
            Error::Config(format!(
                "the sorting table is invalid at line {line}: {}",
                e.message()
            ))
        })?;
        if raw.version != 1 {
            return Err(Error::Config(format!(
                "the sorting table is version {}; this tool reads version 1",
                raw.version
            )));
        }
        accounts.check()?;
        let groups = groups(raw.groups)?;
        if let Some(rare) = &rare
            && (!plus_level(&rare.name)
                || rare.name.contains(['+', '{', '}'])
                || RESERVED.contains(&rare.name.to_lowercase().as_str()))
        {
            return Err(Error::Config(
                "sorting.rare.name cannot be a folder name (no `/`, no `+`, no brace, no control character, no name of a folder the target keeps)".into(),
            ));
        }
        let mut rows = Vec::new();
        // two folders that differ only by case collide within one account only
        let mut spelled: HashMap<String, HashMap<String, String>> = HashMap::new();
        let unmatched = match raw.unmatched.as_deref() {
            None | Some("review") => Dest::Review,
            Some("leave") => Dest::Leave,
            Some(address) if address.contains('@') => {
                let dest = to_address(address, "unmatched", &accounts)?;
                if let Dest::To { path, .. } = &dest {
                    if path.iter().any(|l| l == SERVICE) {
                        return Err(Error::Config(format!(
                            "`unmatched` cannot hold {SERVICE}: it must take every message no row takes"
                        )));
                    }
                    let account = spelled.entry(accounts.name_of(&dest)).or_default();
                    check_folders(account, path, "`unmatched`")?;
                }
                dest
            }
            Some(other) => {
                return Err(Error::Config(format!(
                    "`unmatched` is `{other}`; it must be `review`, `leave` or an address"
                )));
            }
        };
        if raw.complete && !matches!(unmatched, Dest::To { .. }) {
            return Err(Error::Config(
                "the table says `complete = true`: `unmatched` must be an address".into(),
            ));
        }
        for (i, r) in raw.rows.into_iter().enumerate() {
            let name = if r.name.trim().is_empty() {
                return Err(Error::Config(format!("row {} has no name", i + 1)));
            } else {
                r.name.clone()
            };
            let dest = destination(&r, &name, &accounts)?;
            if let Some(account) = &r.account {
                if !matches!(dest, Dest::Role(_)) {
                    return Err(Error::Config(format!(
                        "row `{name}`: `account` belongs to `role` rows; a `to` row's account is that of its address"
                    )));
                }
                if !accounts.0.iter().any(|a| a.name.as_ref() == Some(account)) {
                    return Err(Error::Config(format!(
                        "row `{name}`: `{account}` is not one of the [[sorting.account]] accounts"
                    )));
                }
            }
            if raw.complete && !dest.is_kept() {
                return Err(Error::Config(format!(
                    "row `{name}`: the table says `complete = true`, so every row needs `to` or `role`, not `{}`",
                    dest.kind()
                )));
            }
            if let Dest::To { path, .. } = &dest {
                let account = spelled.entry(accounts.name_of(&dest)).or_default();
                check_folders(account, path, &format!("row `{name}`"))?;
            }
            rows.push(Row {
                cond: alternatives(r.when, &name, &groups)?,
                account: r.account,
                name,
                dest,
            });
        }
        // the outcomes also depend on what the job adds to the table
        let mut hash = Sha256::new();
        // the version of the rules: a change of how a table is read makes old outcomes another table's
        hash.update(b"rules 3\n");
        hash.update(text.as_bytes());
        if let Some(rare) = &rare {
            hash.update(format!("\0rare {} {}", rare.below, rare.name).as_bytes());
        }
        if accounts.several() {
            for a in &accounts.0 {
                hash.update(format!("\0account {:?} {:?}", a.name, a.addresses).as_bytes());
            }
        }
        Ok(Table {
            rows,
            services: services(raw.services)?,
            grouped: groups
                .iter()
                .flat_map(|(group, names)| names.iter().map(|n| (n.clone(), group.clone())))
                .collect(),
            rare,
            accounts,
            unmatched,
            hash: hash.finalize().iter().map(|b| format!("{b:02x}")).collect(),
        })
    }
}

fn read_table(path: &std::path::Path) -> Result<String> {
    std::fs::read_to_string(path).map_err(|e| {
        Error::Config(format!(
            "cannot read the sorting table {}: {e}",
            path.display()
        ))
    })
}

/// `[groups]`: each group's services, lowercase. A service belongs to one group.
fn groups(raw: BTreeMap<String, Vec<String>>) -> Result<BTreeMap<String, Vec<String>>> {
    let mut taken: HashMap<String, String> = HashMap::new();
    let mut all = BTreeMap::new();
    for (group, names) in raw {
        if names.is_empty() {
            return Err(Error::Config(format!(
                "[groups]: `{group}` lists no service"
            )));
        }
        let mut lower = Vec::new();
        for name in names {
            let name = name.to_lowercase();
            if name.is_empty() {
                return Err(Error::Config(format!(
                    "[groups]: `{group}` holds an empty name"
                )));
            }
            if taken
                .insert(name.clone(), group.clone())
                .is_some_and(|other| other != group)
            {
                return Err(Error::Config(format!(
                    "[groups]: the service `{name}` is in two groups"
                )));
            }
            lower.push(name);
        }
        all.insert(group, lower);
    }
    Ok(all)
}

fn services(raw: BTreeMap<String, Vec<String>>) -> Result<Vec<(String, String)>> {
    let mut names: HashMap<String, String> = HashMap::new();
    let mut domains: HashMap<String, String> = HashMap::new();
    for (name, list) in raw {
        if !plus_level(&name) || name.contains('+') || name.contains(SERVICE) {
            return Err(Error::Config(format!(
                "[services]: `{name}` cannot be a folder name (no `/`, no `+`, no control character, at most 255 characters)"
            )));
        }
        if let Some(first) = names.insert(name.to_lowercase(), name.clone()) {
            return Err(Error::Config(format!(
                "[services]: `{name}` differs only by case from `{first}`; the target treats them as one"
            )));
        }
        if list.is_empty() {
            return Err(Error::Config(format!(
                "[services]: `{name}` lists no domain"
            )));
        }
        for domain in list {
            let domain = domain.to_ascii_lowercase();
            if domain.is_empty()
                || domain.starts_with('.')
                || domain.ends_with('.')
                || domain.contains(['@', '*', '?'])
                || domain.chars().any(char::is_whitespace)
            {
                return Err(Error::Config(format!(
                    "[services]: an entry of `{name}` is not a domain (written like `example.org`)"
                )));
            }
            if domains
                .insert(domain.clone(), name.clone())
                .is_some_and(|other| other != name)
            {
                return Err(Error::Config(format!(
                    "[services]: the domain `{domain}` is listed under two names"
                )));
            }
        }
    }
    let mut all: Vec<(String, String)> = domains.into_iter().collect();
    all.sort();
    Ok(all)
}

/// The checks on a folder path against the paths read before it. `origin` names it in the error.
fn check_folders(
    spelled: &mut HashMap<String, String>,
    path: &[String],
    origin: &str,
) -> Result<()> {
    if let Some(top) = path.first()
        && RESERVED.contains(&top.to_lowercase().as_str())
    {
        return Err(Error::Config(format!(
            "{origin}: the folder `{top}` is the name of a folder the target keeps for itself; use `role` for it or choose another plus part"
        )));
    }
    if let Err((folder, first)) = spell(spelled, path) {
        return Err(Error::Config(format!(
            "{origin}: the folder `{folder}` differs only by case from `{first}`; the target treats them as one"
        )));
    }
    Ok(())
}

/// Notes how every folder of a path is written; two that differ only by case come back as an error.
fn spell(
    spelled: &mut HashMap<String, String>,
    path: &[String],
) -> std::result::Result<(), (String, String)> {
    for depth in 1..=path.len() {
        let folder = path[..depth].join("/");
        let first = spelled
            .entry(folder.to_lowercase())
            .or_insert_with(|| folder.clone());
        if *first != folder {
            return Err((folder, first.clone()));
        }
    }
    Ok(())
}

fn destination(r: &RawRow, name: &str, accounts: &Accounts) -> Result<Dest> {
    let chosen = [
        r.to.is_some(),
        r.role.is_some(),
        r.leave.is_some(),
        r.review.is_some(),
    ]
    .iter()
    .filter(|b| **b)
    .count();
    if chosen != 1 {
        return Err(Error::Config(format!(
            "row `{name}` must have exactly one of `to`, `role`, `leave`, `review`"
        )));
    }
    if r.leave == Some(false) || r.review == Some(false) {
        return Err(Error::Config(format!(
            "row `{name}`: `leave` and `review` are written `= true` or left out"
        )));
    }
    if r.leave == Some(true) {
        return Ok(Dest::Leave);
    }
    if r.review == Some(true) {
        return Ok(Dest::Review);
    }
    if let Some(role) = &r.role {
        return if ROLES.contains(&role.as_str()) {
            Ok(Dest::Role(role.clone()))
        } else {
            Err(Error::Config(format!(
                "row `{name}`: role `{role}` is not one of {}",
                ROLES.join(", ")
            )))
        };
    }
    to_address(
        r.to.as_deref().unwrap_or_default(),
        &format!("row `{name}`"),
        accounts,
    )
}

/// An address of the target account as a destination. `origin` names where it was written.
fn to_address(address: &str, origin: &str, accounts: &Accounts) -> Result<Dest> {
    let address = address.trim();
    let Some((local, domain)) = address.rsplit_once('@') else {
        return Err(Error::Config(format!("{origin}: `to` must be an address")));
    };
    if local.is_empty() || domain.is_empty() || address.chars().any(char::is_whitespace) {
        return Err(Error::Config(format!("{origin}: `to` must be an address")));
    }
    let (base_local, tag) = match local.split_once('+') {
        Some((b, t)) => (b, Some(t)),
        None => (local, None),
    };
    let base = format!("{base_local}@{domain}").to_ascii_lowercase();
    if accounts.of_address(&base).is_none() {
        let of = if accounts.several() {
            "an address of none of the [[sorting.account]] accounts"
        } else {
            "not an address of the target account (sorting.addresses)"
        };
        return Err(Error::Config(format!("{origin}: `{base}` is {of}")));
    }
    let path: Vec<String> =
        tag.map_or_else(Vec::new, |t| t.split('+').map(str::to_owned).collect());
    if path.len() > MAX_LEVELS {
        return Err(Error::Config(format!(
            "{origin}: the plus part of `to` names {} folders inside each other; at most {MAX_LEVELS}",
            path.len()
        )));
    }
    for level in &path {
        if level.is_empty() {
            return Err(Error::Config(format!(
                "{origin}: the plus part of `to` is empty or has an empty level (`++`, or `+` at an end)"
            )));
        }
        if level != SERVICE && level.contains('{') && level.contains('}') {
            return Err(Error::Config(format!(
                "{origin}: the level `{level}` is not a placeholder; only `{SERVICE}` is one, and it is a whole level"
            )));
        }
        if !plus_level(level) {
            return Err(Error::Config(format!(
                "{origin}: the plus part `{level}` cannot be a folder name in an address (ASCII only; no `/`, `,`, `;`, `:`, `(`, `<`, `[`, `\\`, `\"` or control character; at most 255 characters)"
            )));
        }
    }
    Ok(Dest::To {
        address: address.to_owned(),
        path,
    })
}

/// Whether a text can be a level of a plus part: a folder name that the server takes in an address and that
/// its delivery files under this very name.
fn plus_level(level: &str) -> bool {
    folder_name(level)
        && level.is_ascii()
        && !level.contains([',', ';', ':', '(', '<', '[', '\\', '"'])
}

/// Whether a text can be the name of one folder.
fn folder_name(level: &str) -> bool {
    !level.is_empty()
        && !level.contains('/')
        && !level.chars().any(char::is_control)
        && level.chars().count() <= 255
}

fn alternatives(
    w: Alternatives,
    row: &str,
    groups: &BTreeMap<String, Vec<String>>,
) -> Result<Vec<Conditions>> {
    if w.0.is_empty() {
        return Err(Error::Config(format!(
            "row `{row}`: `when` or `not` is an empty list of conditions"
        )));
    }
    w.0.into_iter()
        .map(|one| conditions(one, row, groups))
        .collect()
}

fn conditions(w: RawWhen, row: &str, groups: &BTreeMap<String, Vec<String>>) -> Result<Conditions> {
    let many = |v: Option<Many>| v.map(Many::list).unwrap_or_default();
    // an empty list would read as no condition at all, and the row would take everything
    for (key, value) in [
        ("from", &w.from),
        ("subject", &w.subject),
        ("recipient", &w.recipient),
        ("plus", &w.plus),
        ("from_domain", &w.from_domain),
        ("folder", &w.folder),
        ("label", &w.label),
        ("list_id", &w.list_id),
        ("group", &w.group),
    ] {
        if matches!(value, Some(Many::Some(all)) if all.is_empty()) {
            return Err(Error::Config(format!(
                "row `{row}`: `{key}` is an empty list"
            )));
        }
    }
    let mut services = BTreeSet::new();
    let grouped = w.group.is_some();
    for group in w.group.map(Many::list).unwrap_or_default() {
        let Some(names) = groups.get(&group) else {
            return Err(Error::Config(format!(
                "row `{row}`: [groups] has no `{group}`"
            )));
        };
        services.extend(names.iter().cloned());
    }
    let not = match w.not {
        Some(n) => {
            let all = alternatives(n, row, groups)?;
            if all.iter().any(Conditions::is_empty) {
                return Err(Error::Config(format!(
                    "row `{row}`: an empty `not` would exclude every message"
                )));
            }
            all
        }
        None => Vec::new(),
    };
    let c = Conditions {
        group: services,
        grouped,
        not,
        from: Patterns::new(many(w.from)),
        subject: Patterns::new(many(w.subject)),
        recipient: Patterns::new(many(w.recipient)),
        plus: Patterns::new(many(w.plus)),
        from_domain: Patterns::new(many(w.from_domain)),
        folder: Patterns::new(many(w.folder)),
        label: Patterns::new(many(w.label)),
        list_id: Patterns::new(many(w.list_id)),
        list: w.list,
        list_unsubscribe: w.list_unsubscribe,
        bulk: w.bulk,
        auto: w.auto,
        sent: w.sent,
        seen: w.seen,
        he_wrote: w.he_wrote,
        in_his_conversation: w.in_his_conversation,
        before: w
            .before
            .as_deref()
            .map(|d| day(d, "before", row))
            .transpose()?,
        after: w
            .after
            .as_deref()
            .map(|d| day(d, "after", row))
            .transpose()?,
        larger_than: w.larger_than,
    };
    for list in [
        &c.from,
        &c.subject,
        &c.recipient,
        &c.plus,
        &c.from_domain,
        &c.folder,
        &c.label,
        &c.list_id,
    ] {
        if list.has_blank() {
            return Err(Error::Config(format!(
                "row `{row}`: a condition holds an empty value, which would match nothing"
            )));
        }
    }
    Ok(c)
}

/// What the sorter knows of one message; every field is a column of the inventory.
#[derive(Debug, Default, Clone)]
pub struct Facts {
    pub id: i64,
    pub folder: String,
    pub from: Option<String>,
    /// None only in an inventory made before subjects were kept.
    pub subject: Option<String>,
    pub from_domain: Option<String>,
    pub from_group: Option<String>,
    pub sent: bool,
    pub seen: bool,
    pub list_id: Option<String>,
    pub list_unsubscribe: bool,
    pub bulk: bool,
    pub auto: bool,
    pub size: u64,
    pub received: Option<i64>,
    pub he_wrote: bool,
    pub in_his_conversation: bool,
    /// Every recipient address seen (lowercase) with its plus part.
    pub recipients: Vec<(String, Option<String>)>,
    pub labels: Vec<String>,
    /// For a JMAP account: every folder the message is in; `folder` names one of them.
    pub places: Vec<String>,
    /// The service of the sender, as `{service}` names it; set by the table.
    pub service: Option<String>,
}

impl Conditions {
    #[cfg(test)]
    fn matches(&self, m: &Facts) -> bool {
        self.holds(m, &Lowered::of(m))
    }

    fn holds(&self, m: &Facts, low: &Lowered) -> bool {
        let flag = |want: Option<bool>, have: bool| want.is_none_or(|w| w == have);
        if !flag(self.list, m.list_id.is_some())
            || !flag(self.list_unsubscribe, m.list_unsubscribe)
            || !flag(self.bulk, m.bulk)
            || !flag(self.auto, m.auto)
            || !flag(self.sent, m.sent)
            || !flag(self.seen, m.seen)
            || !flag(self.he_wrote, m.he_wrote)
            || !flag(self.in_his_conversation, m.in_his_conversation)
        {
            return false;
        }
        let one = |p: &Patterns, text: &Option<String>| {
            p.is_empty() || text.as_deref().is_some_and(|t| p.any(t))
        };
        if !one(&self.from, &low.from)
            || !one(&self.subject, &low.subject)
            || !one(&self.list_id, &low.list_id)
        {
            return false;
        }
        if !self.from_domain.is_empty()
            && ![&low.from_domain, &low.from_group]
                .into_iter()
                .flatten()
                .any(|d| self.from_domain.any(d))
        {
            return false;
        }
        if !self.recipient.is_empty() && !low.recipients.iter().any(|(a, _)| self.recipient.any(a))
        {
            return false;
        }
        if !self.plus.is_empty()
            && !low
                .recipients
                .iter()
                .filter_map(|(_, t)| t.as_deref())
                .any(|t| self.plus.any(t))
        {
            return false;
        }
        if !self.folder.is_empty() && !low.folders.iter().any(|f| self.folder.any(f)) {
            return false;
        }
        if !self.label.is_empty() && !low.labels.iter().any(|l| self.label.any(l)) {
            return false;
        }
        if let Some(before) = self.before
            && !m.received.is_some_and(|r| r < before)
        {
            return false;
        }
        if let Some(after) = self.after
            && !m.received.is_some_and(|r| r >= after)
        {
            return false;
        }
        if let Some(n) = self.larger_than
            && m.size <= n
        {
            return false;
        }
        if self.grouped
            && !low
                .service
                .as_deref()
                .is_some_and(|s| self.group.contains(s))
        {
            return false;
        }
        !self.not.iter().any(|c| c.holds(m, low))
    }
}

/// Why a row whose conditions hold does not take a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NoService {
    /// The message has no sender domain that names a service.
    Sender,
    /// The service name is that of a folder the target keeps for itself, at the top of the path.
    Reserved,
}

impl Table {
    /// The service a sender domain belongs to: the longest matching entry of `[services]` (the domain and
    /// everything below it), otherwise the first label of the registrable domain.
    pub fn service(&self, domain: &str) -> Option<String> {
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        let listed = self
            .services
            .iter()
            .filter(|(d, _)| {
                domain
                    .strip_suffix(d.as_str())
                    .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
            })
            .max_by_key(|(d, _)| d.len());
        if let Some((_, name)) = listed {
            return Some(name.clone());
        }
        // an address literal names no service
        if domain.starts_with('[') || domain.parse::<std::net::IpAddr>().is_ok() {
            return None;
        }
        let label = psl::domain_str(&domain)?.split('.').next()?;
        // a name in another script is written as the address system writes it (`xn--`)
        let label = idna::domain_to_ascii(label).ok()?;
        (plus_level(&label) && !label.contains('+')).then_some(label)
    }

    /// Whether `[services]` or `[groups]` names this service, which keeps it from being folded into the rare.
    fn named(&self, service: &str) -> bool {
        self.services.iter().any(|(_, n)| n == service)
            || self.grouped.contains_key(&service.to_lowercase())
    }

    /// Gives every message its service. The counts are taken once over all of them; rare services get the
    /// shared name. Returns the services that are in no group (when there are groups) and what was folded.
    #[allow(clippy::type_complexity)]
    fn assign_services(
        &self,
        all: &mut [Facts],
        own: &HashSet<String>,
    ) -> (
        Vec<(String, u64)>,
        Option<RareReport>,
        BTreeMap<String, Vec<String>>,
    ) {
        let mut known: HashMap<String, Option<String>> = HashMap::new();
        let mut counts: HashMap<String, u64> = HashMap::new();
        let mut ungrouped: HashMap<String, u64> = HashMap::new();
        for m in all.iter_mut() {
            m.service = m.from_domain.as_ref().and_then(|d| {
                known
                    .entry(d.clone())
                    .or_insert_with(|| self.service(d))
                    .clone()
            });
            if let Some(name) = &m.service {
                *counts.entry(name.clone()).or_default() += 1;
                if !self.grouped.is_empty()
                    && !m.sent
                    && !self.grouped.contains_key(&name.to_lowercase())
                {
                    *ungrouped.entry(name.clone()).or_default() += 1;
                }
            }
        }
        let mut ungrouped: Vec<(String, u64)> = ungrouped.into_iter().collect();
        ungrouped.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        // names in [groups] that fit no sender: a mistyped one would otherwise never be noticed
        let met: HashSet<String> = counts.keys().map(|n| n.to_lowercase()).collect();
        let mut unmet: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (name, group) in &self.grouped {
            if !met.contains(name) {
                unmet.entry(group.clone()).or_default().push(name.clone());
            }
        }
        let rare = self.rare.as_ref().map(|rare| {
            let folded: HashMap<&str, u64> = counts
                .iter()
                .filter(|(name, n)| {
                    **n < rare.below && !self.named(name) && !own.contains(&name.to_lowercase())
                })
                .map(|(name, n)| (name.as_str(), *n))
                .collect();
            for m in all.iter_mut() {
                if m.service.as_deref().is_some_and(|s| folded.contains_key(s)) {
                    m.service = Some(rare.name.clone());
                }
            }
            RareReport {
                below: rare.below,
                name: rare.name.clone(),
                services: folded.len() as u64,
                messages: folded.values().sum(),
            }
        });
        (ungrouped, rare, unmet)
    }

    /// The destination a row's `to` gives this message.
    fn resolve(&self, dest: &Dest, m: &Facts) -> std::result::Result<Dest, NoService> {
        let Dest::To { address, path } = dest else {
            return Ok(dest.clone());
        };
        if !path.iter().any(|l| l == SERVICE) {
            return Ok(dest.clone());
        }
        let name = m
            .service
            .clone()
            .or_else(|| m.from_domain.as_deref().and_then(|d| self.service(d)))
            .ok_or(NoService::Sender)?;
        if path[0] == SERVICE && RESERVED.contains(&name.to_lowercase().as_str()) {
            return Err(NoService::Reserved);
        }
        Ok(Dest::To {
            address: address.replace(SERVICE, &name),
            path: path
                .iter()
                .map(|l| {
                    if l == SERVICE {
                        name.clone()
                    } else {
                        l.clone()
                    }
                })
                .collect(),
        })
    }

    /// The row that takes a message, or None when none does.
    pub fn decide(&self, m: &Facts) -> Option<usize> {
        let mut m = m.clone();
        if m.service.is_none() {
            m.service = m.from_domain.as_deref().and_then(|d| self.service(d));
        }
        let m = &m;
        let low = Lowered::of(m);
        self.rows
            .iter()
            .position(|r| r.holds(m, &low) && self.resolve(&r.dest, m).is_ok())
    }

    #[cfg(test)]
    fn dest(&self, row: Option<usize>) -> &Dest {
        row.map_or(&self.unmatched, |i| &self.rows[i].dest)
    }
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq, Default)]
pub struct RowStat {
    /// 1-based position in the table; 0 for the messages no row took.
    pub row: usize,
    pub name: String,
    /// `to`, `role`, `leave` or `review`.
    pub kind: String,
    /// The address or the role; empty for `leave` and `review`.
    pub target: String,
    /// The folder the mail lands in (`INBOX`, a tag, a role); none when not kept.
    pub folder: Option<String>,
    pub messages: u64,
    pub bytes: u64,
    pub first: Option<String>,
    pub last: Option<String>,
    /// The senders with the most messages in this row.
    pub top_senders: Vec<(String, u64)>,
    /// How many messages the row would take if the rows above it did not exist.
    pub alone: u64,
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq, Default)]
pub struct Totals {
    pub messages: u64,
    pub bytes: u64,
    pub to_fetch_messages: u64,
    pub to_fetch_bytes: u64,
    pub left_messages: u64,
    pub left_bytes: u64,
    pub review_messages: u64,
    pub review_bytes: u64,
}

/// What `sorting.rare` folded into one name.
#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub struct RareReport {
    pub below: u64,
    pub name: String,
    pub services: u64,
    pub messages: u64,
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub struct FolderPlan {
    /// The account, when there are several; empty for one, and for a `role` row that names none.
    pub account: String,
    pub folder: String,
    pub messages: u64,
    pub bytes: u64,
}

/// A folder that `{service}` named, with the sender domains that share it.
#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub struct ServiceFolder {
    pub account: String,
    pub folder: String,
    pub messages: u64,
    pub domains: Vec<String>,
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub struct SortReport {
    pub table_hash: String,
    /// Whether the outcomes were written to the inventory.
    pub recorded: bool,
    pub rows: Vec<RowStat>,
    /// The messages no row took, with the table's `unmatched` outcome.
    pub unmatched: RowStat,
    pub totals: Totals,
    /// The folders the kept mail needs: the inbox, tags (top-level folders), roles.
    pub folders: Vec<FolderPlan>,
    /// The folders derived from sender domains, so that a wrong merge can be seen.
    pub services: Vec<ServiceFolder>,
    /// The services that are in no group of `[groups]`, most messages first (own messages not counted).
    pub ungrouped: Vec<(String, u64)>,
    pub rare: Option<RareReport>,
    pub warnings: Vec<String>,
}

fn sql(e: rusqlite::Error) -> Error {
    Error::Io(format!("the inventory: {e}"))
}

/// A broken header leaves characters after a domain that cannot stand in one. An address literal keeps its bracket.
fn clean_domain(mut domain: String) -> String {
    if !domain.starts_with('[') {
        let kept = domain
            .trim_end_matches(|c: char| !(c.is_alphanumeric() || c == '-'))
            .len();
        domain.truncate(kept);
    }
    domain
}

/// Every message of the inventory with the facts the table decides on.
pub fn facts(store: &Store) -> Result<Vec<Facts>> {
    let db = store.db();
    let mut recipients: HashMap<i64, Vec<(String, Option<String>)>> = HashMap::new();
    {
        let mut st = db
            .prepare("SELECT message, address, tag FROM recipients ORDER BY message")
            .map_err(sql)?;
        let rows = st
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                ))
            })
            .map_err(sql)?;
        for row in rows {
            let (id, address, tag) = row.map_err(sql)?;
            recipients.entry(id).or_default().push((address, tag));
        }
    }
    let mut labels: HashMap<i64, Vec<String>> = HashMap::new();
    {
        let mut st = db
            .prepare("SELECT message, label FROM labels ORDER BY message")
            .map_err(sql)?;
        let rows = st
            .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
            .map_err(sql)?;
        for row in rows {
            let (id, label) = row.map_err(sql)?;
            labels.entry(id).or_default().push(label);
        }
    }
    let subject = if inventory::has_subjects(db)? {
        "m.subject"
    } else {
        "NULL"
    };
    let mut st = db
        .prepare(&format!(
            "SELECT m.id, f.name, m.from_addr, m.from_domain, m.from_group, m.sent, m.seen, m.list_id,
                    m.list_unsub, m.bulk, m.auto, m.size, m.received,
                    COALESCE(m.from_addr IN (SELECT address FROM written_to), 0),
                    COALESCE(m.thread IN (SELECT thread FROM his_threads), 0)
                      OR COALESCE(m.in_reply_to IN (SELECT message_id FROM his_message_ids), 0),
                    {subject}
             FROM messages m JOIN folders f ON f.id = m.folder ORDER BY m.id"
        ))
        .map_err(sql)?;
    let rows = st
        .query_map([], |r| {
            let id: i64 = r.get(0)?;
            Ok(Facts {
                id,
                folder: utf7::decode(&r.get::<_, String>(1)?),
                from: r.get(2)?,
                from_domain: r.get::<_, Option<String>>(3)?.map(clean_domain),
                from_group: r.get::<_, Option<String>>(4)?.map(clean_domain),
                sent: r.get(5)?,
                seen: r.get(6)?,
                list_id: r.get(7)?,
                list_unsubscribe: r.get(8)?,
                bulk: r.get(9)?,
                auto: r.get(10)?,
                size: r.get::<_, i64>(11)? as u64,
                received: r.get(12)?,
                he_wrote: r.get(13)?,
                in_his_conversation: r.get(14)?,
                subject: r.get(15)?,
                recipients: Vec::new(),
                labels: Vec::new(),
                places: Vec::new(),
                service: None,
            })
        })
        .map_err(sql)?;
    let account = store
        .meta("identity")?
        .is_some_and(|i| i.starts_with("jmap:"));
    let mut out = Vec::new();
    for row in rows {
        let mut f = row.map_err(sql)?;
        f.recipients = recipients.remove(&f.id).unwrap_or_default();
        let mut its = labels.remove(&f.id).unwrap_or_default();
        if account {
            its.sort();
            f.places = its.clone();
        }
        f.labels = its.into_iter().map(|l| l.to_lowercase()).collect();
        out.push(f);
    }
    Ok(out)
}

#[derive(Default)]
struct Acc {
    messages: u64,
    bytes: u64,
    first: Option<i64>,
    last: Option<i64>,
    senders: HashMap<String, u64>,
    alone: u64,
}

impl Acc {
    fn add(&mut self, m: &Facts) {
        self.messages += 1;
        self.bytes += m.size;
        if let Some(r) = m.received {
            self.first = Some(self.first.map_or(r, |f| f.min(r)));
            self.last = Some(self.last.map_or(r, |l| l.max(r)));
        }
        *self
            .senders
            .entry(m.from.clone().unwrap_or_else(|| "(no sender)".into()))
            .or_default() += 1;
    }

    fn stat(self, row: usize, name: &str, dest: &Dest) -> RowStat {
        let mut senders: Vec<(String, u64)> = self.senders.into_iter().collect();
        senders.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        senders.truncate(5);
        RowStat {
            row,
            name: name.to_owned(),
            kind: dest.kind().into(),
            target: dest.target(),
            folder: dest.folder(),
            messages: self.messages,
            bytes: self.bytes,
            first: self.first.map(dates::day),
            last: self.last.map(dates::day),
            top_senders: senders,
            alone: self.alone,
        }
    }
}

/// The row (0-based) that took each message, by message id (none when no row did), and where it goes.
pub type Decisions = Vec<(i64, Option<usize>, Dest)>;

/// What the table decides, without writing anything: the report and the row that took each message.
pub fn plan(store: &Store, table: &Table, limits: &Limits) -> Result<(SortReport, Decisions)> {
    let mut all = facts(store)?;
    let (ungrouped, rare, unmet) = table.assign_services(&mut all, &own_folders(store)?);
    if table.uses_subject() && all.iter().any(|m| m.subject.is_none()) {
        return Err(Error::Refused(
            "the table asks for `subject`, and the inventory holds messages surveyed before subjects were kept: survey again".into(),
        ));
    }
    let mut accs: Vec<Acc> = table.rows.iter().map(|_| Acc::default()).collect();
    let mut rest = Acc::default();
    let mut decisions: Decisions = Vec::with_capacity(all.len());
    let mut warnings = Vec::new();
    for (group, names) in unmet {
        warnings.push(format!(
            "[groups] `{group}`: no message is from the service {}",
            names.join(", ")
        ));
    }
    // the `not` entries that have not met a message yet: (row, entry, its conditions)
    let mut unfit: Vec<(usize, usize, &Conditions)> = table
        .rows
        .iter()
        .enumerate()
        .flat_map(|(i, row)| {
            let nots = row.cond.iter().flat_map(|c| &c.not);
            nots.enumerate().map(move |(j, c)| (i, j, c))
        })
        .collect();
    let mut folders: BTreeMap<(String, String), (String, u64, u64)> = BTreeMap::new();
    let mut oversize = 0u64;
    let account_of = |dest: &Dest, row: Option<usize>| -> String {
        match dest {
            Dest::To { .. } => table.accounts.name_of(dest),
            _ => row
                .and_then(|i| table.rows[i].account.clone())
                .unwrap_or_default(),
        }
    };
    let mut spelled: HashMap<String, HashMap<String, String>> = HashMap::new();
    for dest in table.rows.iter().map(|r| &r.dest).chain([&table.unmatched]) {
        if let Dest::To { path, .. } = dest
            && !path.iter().any(|l| l == SERVICE)
        {
            // already checked when the table was read
            let _ = spell(spelled.entry(account_of(dest, None)).or_default(), path);
        }
    }
    let mut services: BTreeMap<(String, String), (u64, BTreeSet<String>)> = BTreeMap::new();
    let (mut no_sender, mut reserved) = (0u64, 0u64);
    for m in &all {
        let mut taken: Option<(usize, Dest)> = None;
        let mut passed_over: Option<NoService> = None;
        let low = Lowered::of(m);
        unfit.retain(|(_, _, c)| !c.holds(m, &low));
        for (i, row) in table.rows.iter().enumerate() {
            if row.holds(m, &low) {
                match table.resolve(&row.dest, m) {
                    Ok(dest) => {
                        accs[i].alone += 1;
                        taken.get_or_insert((i, dest));
                    }
                    Err(why) if taken.is_none() => {
                        passed_over.get_or_insert(why);
                    }
                    Err(_) => {}
                }
            }
        }
        match passed_over {
            Some(NoService::Sender) => no_sender += 1,
            Some(NoService::Reserved) => reserved += 1,
            None => {}
        }
        let (taken, dest) = match taken {
            Some((i, dest)) => {
                accs[i].add(m);
                (Some(i), dest)
            }
            None => {
                rest.add(m);
                (None, table.unmatched.clone())
            }
        };
        if let Dest::To { path, .. } = &dest {
            let account = spelled.entry(account_of(&dest, taken)).or_default();
            if let Err((folder, first)) = spell(account, path) {
                return Err(Error::Config(format!(
                    "the folder `{folder}` differs only by case from `{first}`; the target treats them as one: change the table or [services]"
                )));
            }
            let derived = taken.is_some_and(|i| {
                matches!(&table.rows[i].dest, Dest::To { path, .. } if path.iter().any(|l| l == SERVICE))
            });
            if derived {
                let e = services
                    .entry((account_of(&dest, taken), path.join("/")))
                    .or_default();
                e.0 += 1;
                if let Some(domain) = m.from_group.as_ref().or(m.from_domain.as_ref()) {
                    e.1.insert(domain.clone());
                }
            }
        }
        if let Some(folder) = dest.folder() {
            let e = folders
                .entry((account_of(&dest, taken), folder.to_lowercase()))
                .or_insert((folder, 0, 0));
            e.1 += 1;
            e.2 += m.size;
            if limits.max_message_size.is_some_and(|max| m.size > max) {
                oversize += 1;
            }
        }
        decisions.push((m.id, taken, dest));
    }
    for (i, j, _) in unfit {
        warnings.push(format!(
            "row {} `{}`: `not` table {} met no message",
            i + 1,
            table.rows[i].name,
            j + 1
        ));
    }
    let mut totals = Totals::default();
    let mut rows = Vec::new();
    for (i, (row, acc)) in table.rows.iter().zip(accs).enumerate() {
        if acc.messages == 0 && acc.alone == 0 {
            warnings.push(format!("row {} `{}` matches no message", i + 1, row.name));
        } else if acc.messages == 0 {
            warnings.push(format!(
                "row {} `{}` is shadowed: the {} messages it would take are taken by rows above it",
                i + 1,
                row.name,
                acc.alone
            ));
        }
        rows.push(acc.stat(i + 1, &row.name, &row.dest));
    }
    let unmatched = rest.stat(0, "no row takes these", &table.unmatched);
    for s in rows.iter().chain(std::iter::once(&unmatched)) {
        totals.messages += s.messages;
        totals.bytes += s.bytes;
        match s.kind.as_str() {
            "to" | "role" => {
                totals.to_fetch_messages += s.messages;
                totals.to_fetch_bytes += s.bytes;
            }
            "leave" => {
                totals.left_messages += s.messages;
                totals.left_bytes += s.bytes;
            }
            _ => {
                totals.review_messages += s.messages;
                totals.review_bytes += s.bytes;
            }
        }
    }
    // every folder a plus part needs, its parents included
    let mut tags: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    let mut deepest = 0u64;
    for ((account, key), (folder, _, _)) in &folders {
        if folder == "INBOX" || ROLES.contains(&folder.as_str()) {
            continue;
        }
        let levels: Vec<&str> = key.split('/').collect();
        deepest = deepest.max(levels.len() as u64);
        tags.entry(account.as_str())
            .or_default()
            .extend((1..=levels.len()).map(|n| levels[..n].join("/")));
    }
    for (account, tags) in &tags {
        let own = table
            .accounts()
            .into_iter()
            .find(|a| a.0 == *account)
            .and_then(|a| a.1);
        if let Some(max) = own.or(limits.max_mailboxes)
            && tags.len() as u64 > max
        {
            let at = if account.is_empty() {
                "the target".to_owned()
            } else {
                format!("the account {account}")
            };
            warnings.push(format!(
                "{} folders would be created but {at} allows {max}",
                tags.len()
            ));
        }
    }
    if let Some(max) = limits.max_mailbox_depth
        && deepest > max
    {
        warnings.push(format!(
            "a folder is {deepest} levels deep but the target allows {max}"
        ));
    }
    if oversize > 0 {
        warnings.push(format!(
            "{oversize} kept messages are larger than the target's limit and would be refused"
        ));
    }
    let unfinished: i64 = store
        .db()
        .query_row(
            "SELECT COUNT(*) FROM folders WHERE done = 0 AND read = 1",
            [],
            |r| r.get(0),
        )
        .map_err(sql)?;
    if unfinished > 0 {
        warnings.push(format!(
            "{unfinished} folders were not read to the end by the survey: these counts are partial"
        ));
    }
    if table.unmatched == Dest::Review && unmatched.messages > 0 {
        warnings.push(format!(
            "{} messages are taken by no row and wait in review: nothing is imported for them",
            unmatched.messages
        ));
    }
    if no_sender > 0 {
        warnings.push(format!(
            "{no_sender} messages have no sender domain that names a service: rows with {SERVICE} do not take them"
        ));
    }
    if reserved > 0 {
        warnings.push(format!(
            "{reserved} messages have a service name that the target keeps for a folder of its own: rows that start with {SERVICE} do not take them"
        ));
    }
    let report = SortReport {
        table_hash: table.hash.clone(),
        recorded: false,
        rows,
        unmatched,
        totals,
        folders: {
            // the inbox first, then the special folders, then the folders the plus parts make
            let mut all: Vec<(String, String, u64, u64)> = folders
                .into_iter()
                .map(|((account, _), (f, n, b))| (account, f, n, b))
                .collect();
            all.sort_by_key(|(account, f, _, _)| {
                let rank = if f == "INBOX" {
                    0
                } else if ROLES.contains(&f.as_str()) {
                    1
                } else {
                    2
                };
                (account.clone(), rank, f.to_lowercase())
            });
            all
        }
        .into_iter()
        .map(|(account, folder, messages, bytes)| FolderPlan {
            account,
            folder,
            messages,
            bytes,
        })
        .collect(),
        services: services
            .into_iter()
            .map(|((account, folder), (messages, domains))| ServiceFolder {
                account,
                folder,
                messages,
                domains: domains.into_iter().collect(),
            })
            .collect(),
        ungrouped,
        rare,
        warnings,
    };
    Ok((report, decisions))
}

/// What an import has to bring, and where to.
#[derive(Debug, Default, Clone)]
pub struct Work {
    /// The accounts in the order of the table. One unnamed account (name "") is the job's target account.
    pub accounts: Vec<AccountWork>,
    /// Every message that is kept, by source folder and uid.
    pub messages: Vec<Item>,
    pub table_hash: String,
    /// Messages the table leaves where they are.
    pub left: u64,
    /// Messages that wait in review.
    pub review: u64,
    /// Messages no run brings, whatever the table says: in a folder the job leaves out, or flagged `\Deleted`.
    pub set_aside: u64,
}

#[derive(Debug, Default, Clone)]
pub struct AccountWork {
    /// The account's name in the JMAP session.
    pub name: String,
    /// The folders its messages need: paths (`a/b`), or `INBOX`.
    pub folders: Vec<String>,
}

#[derive(Debug, Default, Clone)]
pub struct Item {
    /// The id in the inventory.
    pub message: i64,
    /// The source folder as the server wrote it.
    pub folder: String,
    pub uidvalidity: u64,
    pub uid: u64,
    pub size: u64,
    pub received: Option<i64>,
    pub flags: String,
    pub message_id: Option<String>,
    pub account: usize,
    /// Index into the account's folders; unused with a role.
    pub target: usize,
    pub role: Option<String>,
    /// The source folder's id in the inventory.
    pub folder_id: i64,
    /// For a JMAP source: the email's id and the id of its content.
    pub jmap_id: Option<String>,
    pub blob: Option<String>,
}

fn own_folders(store: &Store) -> Result<HashSet<String>> {
    let mut st = store
        .db()
        .prepare("SELECT name FROM own_folders")
        .map_err(sql)?;
    let names = st.query_map([], |r| r.get(0)).map_err(sql)?;
    names.collect::<std::result::Result<_, _>>().map_err(sql)
}

/// Records which services have a folder of their own among these, each given as (account, path): the account
/// as [`AccountWork::name`] has it, the path as `a/b`. Call it before sorting with the folders that are there,
/// and again once folders are made. A service recorded once stays recorded, also when its folder is renamed or
/// removed later, and `rare` no longer takes its mail.
pub fn record_folders<'a>(
    store: &mut Store,
    table: &Table,
    folders: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Result<()> {
    let there: HashSet<(&str, String)> = folders
        .into_iter()
        .map(|(account, path)| (account, path.to_lowercase()))
        .collect();
    let mut domains = Vec::new();
    {
        let mut st = store
            .db()
            .prepare("SELECT DISTINCT from_domain FROM messages WHERE from_domain IS NOT NULL")
            .map_err(sql)?;
        for domain in st.query_map([], |r| r.get::<_, String>(0)).map_err(sql)? {
            domains.push(clean_domain(domain.map_err(sql)?));
        }
    }
    let names: BTreeSet<String> = domains.iter().filter_map(|d| table.service(d)).collect();
    // the folders a row gives a service: the account's name and the path with the name still to be put in
    let places: Vec<(String, &Vec<String>)> = table
        .rows
        .iter()
        .filter_map(|r| match &r.dest {
            Dest::To { path, .. } if path.iter().any(|l| l == SERVICE) => {
                Some((table.accounts.name_of(&r.dest), path))
            }
            _ => None,
        })
        .collect();
    let tx = store.db_mut().transaction().map_err(sql)?;
    for name in &names {
        if table.rare.as_ref().is_some_and(|r| &r.name == name) {
            continue;
        }
        let found = places.iter().any(|(account, path)| {
            let path: Vec<&str> = path
                .iter()
                .map(|l| if l == SERVICE { name } else { l.as_str() })
                .collect();
            there.contains(&(account.as_str(), path.join("/").to_lowercase()))
        });
        if found {
            tx.execute(
                "INSERT OR IGNORE INTO own_folders(name) VALUES(?1)",
                [name.to_lowercase()],
            )
            .map_err(sql)?;
        }
    }
    tx.commit().map_err(sql)
}

/// Sorts what the inventory holds now and lists what is to be brought. Stored outcomes are not read and
/// nothing is written.
pub fn work(store: &Store, table: &Table, limits: &Limits) -> Result<Work> {
    let db = store.db();
    let unfinished: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM folders WHERE done = 0 AND read = 1",
            [],
            |r| r.get(0),
        )
        .map_err(sql)?;
    if unfinished > 0 {
        return Err(Error::Refused(format!(
            "the survey did not finish reading {unfinished} folders: run again"
        )));
    }
    // a message that is brought is in no account yet, so a role folder needs one named; `place` does not come
    // this way, it has the account the message is in
    if table.accounts.several()
        && let Some(row) = table
            .rows
            .iter()
            .find(|r| matches!(r.dest, Dest::Role(_)) && r.account.is_none())
    {
        return Err(Error::Config(format!(
            "row `{}`: with several accounts a `role` row names its `account`",
            row.name
        )));
    }
    let (report, decisions) = plan(store, table, limits)?;
    let aside: HashSet<i64> = {
        let mut st = db
            .prepare(
                "SELECT m.id FROM messages m JOIN folders f ON f.id = m.folder
                 WHERE f.left_out IS NOT NULL OR m.id IN (SELECT message FROM absent)
                    OR instr(' ' || lower(m.flags) || ' ', ' \\deleted ') > 0",
            )
            .map_err(sql)?;
        let ids = st.query_map([], |r| r.get(0)).map_err(sql)?;
        ids.collect::<std::result::Result<_, _>>().map_err(sql)?
    };
    let mut kept: HashMap<i64, (Option<usize>, Dest)> = HashMap::new();
    let mut work = Work {
        table_hash: report.table_hash,
        accounts: table
            .accounts
            .0
            .iter()
            .map(|a| AccountWork {
                name: a.name.clone().unwrap_or_default(),
                folders: Vec::new(),
            })
            .collect(),
        ..Work::default()
    };
    for (id, row, dest) in decisions {
        if aside.contains(&id) {
            work.set_aside += 1;
            continue;
        }
        match dest {
            Dest::Leave => work.left += 1,
            Dest::Review => work.review += 1,
            _ => {
                kept.insert(id, (row, dest));
            }
        }
    }
    let mut st = db
        .prepare(
            "SELECT m.id, f.id, f.name, f.uidvalidity, m.uid, m.size, m.received, m.flags, NULLIF(m.message_id, ''), j.id, NULLIF(j.blob, '')
             FROM messages m JOIN folders f ON f.id = m.folder LEFT JOIN jmap j ON j.message = m.id
             ORDER BY f.name, m.uid",
        )
        .map_err(sql)?;
    let rows = st
        .query_map([], |r| {
            Ok(Item {
                message: r.get(0)?,
                folder_id: r.get(1)?,
                folder: r.get(2)?,
                uidvalidity: r.get::<_, i64>(3)?.max(0) as u64,
                uid: r.get::<_, i64>(4)?.max(0) as u64,
                size: r.get::<_, i64>(5)?.max(0) as u64,
                received: r.get(6)?,
                flags: r.get(7)?,
                message_id: r.get(8)?,
                jmap_id: r.get(9)?,
                blob: r.get(10)?,
                ..Item::default()
            })
        })
        .map_err(sql)?;
    let mut listed: HashMap<(usize, String), usize> = HashMap::new();
    for item in rows {
        let mut item = item.map_err(sql)?;
        let Some((row, dest)) = kept.remove(&item.message) else {
            continue;
        };
        match dest {
            Dest::To { address, path } => {
                // the table was checked: every address is one of an account
                item.account = table.accounts.index_of(&address).ok_or_else(|| {
                    Error::Config("a kept message goes to an address of no account".into())
                })?;
                let folder = if path.is_empty() {
                    "INBOX".to_owned()
                } else {
                    path.join("/")
                };
                item.target = *listed.entry((item.account, folder)).or_insert_with_key(
                    |(account, folder)| {
                        let folders = &mut work.accounts[*account].folders;
                        folders.push(folder.clone());
                        folders.len() - 1
                    },
                );
            }
            Dest::Role(role) => {
                let named = row.and_then(|i| table.rows[i].account.as_ref());
                item.account = match named {
                    Some(name) => table
                        .accounts
                        .0
                        .iter()
                        .position(|a| a.name.as_ref() == Some(name))
                        .ok_or_else(|| {
                            Error::Config("a row names an account the table does not have".into())
                        })?,
                    None => 0,
                };
                item.role = Some(role);
            }
            Dest::Leave | Dest::Review => continue,
        }
        work.messages.push(item);
    }
    // every message is listed or counted: one that is in neither would be left behind without a word
    let all: i64 = db
        .query_row("SELECT COUNT(*) FROM messages", [], |r| r.get(0))
        .map_err(sql)?;
    let counted = work.messages.len() as u64 + work.left + work.review + work.set_aside;
    if counted != all.max(0) as u64 {
        return Err(Error::Refused(format!(
            "the inventory holds {all} messages and {counted} are accounted for: survey again"
        )));
    }
    Ok(work)
}

/// Shows what the table would do. Nothing is written, not even to the inventory.
pub fn dry_run(store: &Store, table: &Table, limits: &Limits) -> Result<SortReport> {
    Ok(plan(store, table, limits)?.0)
}

/// Decides every message and records the outcomes in the inventory (replacing earlier ones) in one
/// transaction, so a message never has two outcomes and a failed run leaves the old ones.
pub fn record(store: &mut Store, table: &Table, limits: &Limits) -> Result<SortReport> {
    let (mut report, decisions) = plan(store, table, limits)?;
    let tx = store.db_mut().transaction().map_err(sql)?;
    tx.execute("DELETE FROM outcomes", []).map_err(sql)?;
    {
        let mut insert = tx
            .prepare(
                "INSERT INTO outcomes(message, row, kind, target, folder) VALUES(?1, ?2, ?3, ?4, ?5)",
            )
            .map_err(sql)?;
        for (id, taken, dest) in &decisions {
            insert
                .execute(rusqlite::params![
                    id,
                    taken.map(|i| i as i64 + 1),
                    dest.kind(),
                    dest.target(),
                    dest.folder()
                ])
                .map_err(sql)?;
        }
    }
    for (key, value) in [
        ("table_hash", table.hash.clone()),
        ("sorted", now().to_string()),
    ] {
        tx.execute(
            "INSERT INTO meta(key, value) VALUES(?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            rusqlite::params![key, value],
        )
        .map_err(sql)?;
    }
    tx.commit().map_err(sql)?;
    report.recorded = true;
    Ok(report)
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn what(s: &RowStat) -> String {
    match s.kind.as_str() {
        "to" => s.target.clone(),
        "role" => format!("role {}", s.target),
        "leave" => "leave (not kept)".into(),
        _ => "review (nothing imported)".into(),
    }
}

/// The dry run as tables for the operator.
pub fn render(r: &SortReport) -> String {
    let mut rows = vec![
        [
            "#", "row", "messages", "size", "first", "last", "goes to", "folder",
        ]
        .map(String::from)
        .to_vec(),
    ];
    for s in r.rows.iter().chain(std::iter::once(&r.unmatched)) {
        rows.push(vec![
            if s.row == 0 {
                "-".into()
            } else {
                s.row.to_string()
            },
            s.name.clone(),
            s.messages.to_string(),
            human(s.bytes),
            s.first.clone().unwrap_or_default(),
            s.last.clone().unwrap_or_default(),
            what(s),
            s.folder.clone().unwrap_or_default(),
        ]);
    }
    let t = &r.totals;
    let mut out = String::new();
    out.push_str(if r.recorded {
        "outcomes recorded in the inventory\n\n"
    } else {
        "dry run: nothing is written\n\n"
    });
    out.push_str(&table(&rows, &[2, 3]));
    out.push_str(&format!(
        "\n{} messages ({}): {} to fetch ({}), {} left ({}), {} in review ({})\n",
        t.messages,
        human(t.bytes),
        t.to_fetch_messages,
        human(t.to_fetch_bytes),
        t.left_messages,
        human(t.left_bytes),
        t.review_messages,
        human(t.review_bytes)
    ));
    let several = r.folders.iter().any(|f| !f.account.is_empty());
    let named = |account: &str, folder: &str| {
        if several {
            format!("{account}: {folder}")
        } else {
            folder.to_owned()
        }
    };
    if !r.folders.is_empty() {
        let mut rows = vec![
            ["folder of the target", "messages", "size"]
                .map(String::from)
                .to_vec(),
        ];
        rows.extend(r.folders.iter().map(|f| {
            vec![
                named(&f.account, &f.folder),
                f.messages.to_string(),
                human(f.bytes),
            ]
        }));
        out.push('\n');
        out.push_str(&table(&rows, &[1, 2]));
    }
    if !r.services.is_empty() {
        let mut rows = vec![
            ["folder by {service}", "messages", "sender domains"]
                .map(String::from)
                .to_vec(),
        ];
        rows.extend(r.services.iter().map(|s| {
            vec![
                named(&s.account, &s.folder),
                s.messages.to_string(),
                s.domains.join(", "),
            ]
        }));
        out.push('\n');
        out.push_str(&table(&rows, &[1]));
    }
    if let Some(rare) = &r.rare {
        out.push_str(&format!(
            "\nrare: {} services with fewer than {} messages ({} messages) are named `{}`\n",
            rare.services, rare.below, rare.messages, rare.name
        ));
    }
    if !r.ungrouped.is_empty() {
        let mut rows = vec![
            ["service in no group", "messages"]
                .map(String::from)
                .to_vec(),
        ];
        rows.extend(
            r.ungrouped
                .iter()
                .map(|(name, n)| vec![name.clone(), n.to_string()]),
        );
        out.push('\n');
        out.push_str(&table(&rows, &[1]));
    }
    let mut rows = vec![
        ["#", "row", "most messages from"]
            .map(String::from)
            .to_vec(),
    ];
    for s in r.rows.iter().chain(std::iter::once(&r.unmatched)) {
        if s.messages == 0 {
            continue;
        }
        rows.push(vec![
            if s.row == 0 {
                "-".into()
            } else {
                s.row.to_string()
            },
            s.name.clone(),
            s.top_senders
                .iter()
                .map(|(a, n)| format!("{a} ({n})"))
                .collect::<Vec<_>>()
                .join(", "),
        ]);
    }
    out.push('\n');
    out.push_str(&table(&rows, &[]));
    for w in &r.warnings {
        out.push_str(&format!("warning: {w}\n"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::headers;

    const ME: &[&str] = &["me@example.org"];

    fn addresses() -> Vec<String> {
        ME.iter().map(|s| (*s).to_owned()).collect()
    }

    fn parse(text: &str) -> Result<Table> {
        Table::parse(text, &addresses())
    }

    fn err(text: &str) -> String {
        parse(text).unwrap_err().to_string()
    }

    #[test]
    fn stars_in_the_text() {
        for (pattern, text) in [
            ("*sale*", "*** SALE ***"),
            ("*spam*", "***SPAM*** hello"),
            ("*", "*x"),
            ("a*b", "a*xb"),
            ("*?end", "**end"),
        ] {
            let patterns = Patterns::new([pattern.to_owned()]);
            assert!(patterns.any(&text.to_lowercase()), "{pattern} {text}");
            assert!(old_glob(pattern, text), "{pattern} {text}");
        }
    }

    /// The matching as it was before the patterns were prepared: both sides lowercased for every comparison.
    fn old_glob(pattern: &str, text: &str) -> bool {
        let p: Vec<char> = pattern.to_lowercase().chars().collect();
        let t: Vec<char> = text.to_lowercase().chars().collect();
        let (mut pi, mut ti) = (0usize, 0usize);
        let (mut star, mut mark) = (None::<usize>, 0usize);
        while ti < t.len() {
            if pi < p.len() && p[pi] == '*' {
                star = Some(pi);
                mark = ti;
                pi += 1;
            } else if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
                pi += 1;
                ti += 1;
            } else if let Some(s) = star {
                pi = s + 1;
                mark += 1;
                ti = mark;
            } else {
                return false;
            }
        }
        while pi < p.len() && p[pi] == '*' {
            pi += 1;
        }
        pi == p.len()
    }

    fn glob(pattern: &str, text: &str) -> bool {
        Patterns::new([pattern.to_owned()]).any(&text.to_lowercase())
    }

    #[test]
    fn globs_match_case_blind_with_star_and_question_mark() {
        assert!(glob("*@shop.example.com", "News@Shop.Example.com"));
        assert!(glob("*+shop@*", "me+shop@example.org"));
        assert!(glob("a?c", "abc"));
        assert!(!glob("a?c", "ac"));
        assert!(glob("*", ""));
        assert!(!glob("shop", "shop@x"));
        assert!(glob("[gmail]/spam", "[Gmail]/Spam"));
        assert!(glob("caf?*", "CAFÉ au lait"));
    }

    #[test]
    fn prepared_patterns_decide_as_the_old_matching_did() {
        const FIELDS: &[&str] = &[
            "from",
            "subject",
            "recipient",
            "plus",
            "from_domain",
            "folder",
            "label",
            "list_id",
        ];
        const WORDS: &[&str] = &[
            "a@shop.example.org",
            "shop.example.org",
            "example.org",
            "News",
            "Ärger über Öl",
            "INBOX",
            "inbox",
            "Old/2020",
            "shop",
            "me+shop@example.org",
            "x",
            "ab",
        ];
        const PATTERNS: &[&str] = &[
            "*@shop.example.org",
            "shop.example.org",
            "Shop.Example.ORG",
            "*.example.org",
            "example.org",
            "*ger*",
            "ärger*",
            "ÄRGER ÜBER ÖL",
            "?nbox",
            "inbox",
            "old/*",
            "shop",
            "*+shop@*",
            "a?",
            "x",
            "*",
        ];
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut pick = move |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % n as u64) as usize
        };
        let mut matched = 0;
        for _ in 0..200 {
            let spec: Vec<(usize, Vec<&str>)> = {
                let first = pick(FIELDS.len());
                let mut fields = vec![first];
                if pick(3) == 0 {
                    fields.push((first + 1 + pick(FIELDS.len() - 1)) % FIELDS.len());
                }
                fields
                    .into_iter()
                    .map(|f| {
                        (
                            f,
                            (0..1 + pick(4))
                                .map(|_| PATTERNS[pick(PATTERNS.len())])
                                .collect(),
                        )
                    })
                    .collect()
            };
            let when: Vec<String> = spec
                .iter()
                .map(|(f, list)| format!("{} = {list:?}", FIELDS[*f]))
                .collect();
            let t = parse(&format!(
                "version = 1\n[[row]]\nname = \"r\"\nwhen = {{ {} }}\nleave = true\n",
                when.join(", ")
            ))
            .unwrap();
            for _ in 0..50 {
                let mut word = || (pick(4) != 0).then(|| WORDS[pick(WORDS.len())].to_owned());
                let m = Facts {
                    from: word(),
                    subject: word(),
                    from_domain: word(),
                    from_group: word(),
                    list_id: word(),
                    folder: word().unwrap_or_default(),
                    places: word().into_iter().collect(),
                    labels: word().map(|l| l.to_lowercase()).into_iter().collect(),
                    recipients: word()
                        .map(|a| (a.to_lowercase(), word()))
                        .into_iter()
                        .collect(),
                    ..Facts::default()
                };
                let expected = spec.iter().all(|(f, list)| {
                    let has = |text: Option<&str>| {
                        text.is_some_and(|t| list.iter().any(|p| old_glob(p, t)))
                    };
                    match FIELDS[*f] {
                        "from" => has(m.from.as_deref()),
                        "subject" => has(m.subject.as_deref()),
                        "recipient" => m.recipients.iter().any(|(a, _)| has(Some(a))),
                        "plus" => m.recipients.iter().any(|(_, t)| has(t.as_deref())),
                        "from_domain" => {
                            has(m.from_domain.as_deref()) || has(m.from_group.as_deref())
                        }
                        "folder" => std::iter::once(&m.folder)
                            .chain(&m.places)
                            .any(|x| has(Some(x))),
                        "label" => m.labels.iter().any(|l| has(Some(l))),
                        _ => has(m.list_id.as_deref()),
                    }
                });
                assert_eq!(t.rows[0].matches(&m), expected, "{spec:?} {m:?}");
                matched += u32::from(expected);
            }
        }
        assert!(
            (500..9_500).contains(&matched),
            "the made-up messages hit both outcomes: {matched}"
        );
    }

    #[test]
    fn what_cannot_end_a_domain_is_cut_off() {
        for (read, kept) in [
            ("example.org]", "example.org"),
            ("example.org>\")", "example.org"),
            ("example.org", "example.org"),
            ("bücher.example", "bücher.example"),
            ("[192.0.2.1]", "[192.0.2.1]"),
        ] {
            assert_eq!(clean_domain(read.to_owned()), kept);
        }
    }

    #[test]
    fn a_service_with_a_folder_keeps_its_name() {
        let mut store = Store::open(None, "imap:test").unwrap();
        let info = crate::inventory::FolderInfo {
            name: "INBOX".into(),
            read: true,
            ..Default::default()
        };
        let folder = store.begin_folder(&info, 1, 2, false).unwrap().id;
        let rec = |uid, from: &str, to: &str, sent| crate::inventory::Rec {
            uid,
            sent,
            header: format!("From: {from}\r\nTo: {to}\r\nMessage-ID: <{uid}@x>\r\n\r\n")
                .into_bytes(),
            ..Default::default()
        };
        store
            .add_chunk(
                folder,
                &[
                    rec(1, "a@shop.test", "me@example.org", false),
                    rec(2, "me@example.org", "friend@pal.test", true),
                    rec(3, "friend@pal.test", "me@example.org", false),
                ],
            )
            .unwrap();
        store.finish_folder(folder).unwrap();
        let text = "version = 1\nunmatched = \"leave\"\n\
                    [[row]]\nname = \"friends\"\nto = \"me+friends@example.org\"\nwhen = { he_wrote = true }\n\
                    [[row]]\nname = \"all\"\nto = \"me+shops+{service}@example.org\"\nwhen = { sent = false }\n";
        let rare = Rare {
            below: 5,
            name: "various".into(),
        };
        let table = Table::parse_with(text, Accounts::one(&addresses()), Some(rare)).unwrap();
        let folders = |store: &Store| {
            let w = work(store, &table, &Limits::default()).unwrap();
            w.accounts[0].folders.clone()
        };
        // the sent mail leaves: whom he wrote to stays known
        let sent: i64 = store
            .db()
            .query_row("SELECT id FROM messages WHERE sent = 1", [], |r| r.get(0))
            .unwrap();
        store.forget(sent).unwrap();
        assert_eq!(folders(&store), ["shops/various", "friends"]);
        record_folders(&mut store, &table, [("", "Shops/Shop")]).unwrap();
        assert_eq!(folders(&store), ["shops/shop", "friends"]);
        record_folders(&mut store, &table, []).unwrap();
        assert_eq!(folders(&store), ["shops/shop", "friends"]);
    }

    #[test]
    fn mail_that_is_brought_needs_the_account_of_a_role_named() {
        let store = Store::open(None, "imap:test").unwrap();
        // refused also when no message meets the row yet
        let table = Table::parse_with(
            "version = 1\n[[row]]\nname = \"old\"\nrole = \"junk\"\nwhen = { from_domain = \"x.test\" }\n",
            several(),
            None,
        )
        .unwrap();
        let refused = work(&store, &table, &Limits::default())
            .unwrap_err()
            .to_string();
        assert!(refused.contains("names its `account`"), "{refused}");
    }

    #[test]
    fn work_lists_what_the_table_keeps_account_by_account() {
        let mut store = Store::open(None, "imap:test").unwrap();
        let info = crate::inventory::FolderInfo {
            name: "Old".into(),
            role: None,
            read: true,
            left_out: None,
            label: None,
            sent: false,
        };
        let folder = store.begin_folder(&info, 7, 4, false).unwrap().id;
        let senders = [
            "a@shop.example",
            "b@other.example",
            "c@gone.example",
            "d@paper.example",
        ];
        let recs: Vec<_> = senders
            .iter()
            .zip(1u64..)
            .map(|(from, uid)| crate::inventory::Rec {
                uid,
                size: 100 * uid,
                received: Some(1_000),
                seen: true,
                flags: "\\Seen".into(),
                gm_msgid: None,
                thread: None,
                labels: Vec::new(),
                header: format!("From: {from}\r\nSubject: s\r\nMessage-ID: <{uid}@x>\r\n\r\n")
                    .into_bytes(),
                sent: false,
                jmap: None,
            })
            .collect();
        store.add_chunk(folder, &recs).unwrap();
        let mut deleted = recs[0].clone();
        (deleted.uid, deleted.flags) = (5, "\\Seen \\Deleted".into());
        store.add_chunk(folder, &[deleted]).unwrap();
        let mut spam = info.clone();
        spam.name = "Spam".into();
        spam.left_out = Some("a role the job skips".into());
        let spam = store.begin_folder(&spam, 7, 1, false).unwrap().id;
        store.add_chunk(spam, &recs[..1]).unwrap();
        store.finish_folder(spam).unwrap();
        let table = Table::parse_with(
            r#"
version = 1
[[row]]
name = "gone"
when = { from_domain = "gone.example" }
leave = true
[[row]]
name = "paper"
when = { from_domain = "paper.example" }
role = "junk"
account = "shops"
[[row]]
name = "shop"
when = { from_domain = "shop.example" }
to = "me+{service}@example.org"
"#,
            several(),
            None,
        )
        .unwrap();
        let limits = Limits::default();
        let unfinished = work(&store, &table, &limits).unwrap_err().to_string();
        assert!(unfinished.contains("did not finish"), "{unfinished}");
        store.finish_folder(folder).unwrap();
        let w = work(&store, &table, &limits).unwrap();
        assert_eq!((w.left, w.review, w.set_aside), (1, 1, 2));
        assert_eq!(w.table_hash, table.hash);
        let uids: Vec<u64> = w.messages.iter().map(|m| m.uid).collect();
        assert_eq!(uids, [1, 4]);
        let shop = &w.messages[0];
        assert_eq!(w.accounts[shop.account].folders, ["shop"]);
        assert_eq!((shop.target, shop.role.as_deref()), (0, None));
        assert_eq!(
            (shop.folder.as_str(), shop.uidvalidity, shop.size),
            ("Old", 7, 100)
        );
        assert!(shop.message_id.is_some());
        // a message the listing cannot reach is not passed over
        store
            .db()
            .execute_batch(
                "PRAGMA foreign_keys = OFF; UPDATE messages SET folder = 999 WHERE uid = 2",
            )
            .unwrap();
        let lost = work(&store, &table, &limits).unwrap_err().to_string();
        assert!(lost.contains("accounted for"), "{lost}");
        store
            .db()
            .execute("UPDATE messages SET folder = ?1 WHERE uid = 2", [folder])
            .unwrap();
        let paper = &w.messages[1];
        assert_eq!(paper.role.as_deref(), Some("junk"));
        assert_eq!(w.accounts[paper.account].name, "shops");
        assert_ne!(paper.account, shop.account);
    }

    #[test]
    fn a_plus_part_the_server_would_refuse_is_refused_here() {
        for level in ["a,b", "a;b", "a:b", "a(b", "a<b", "a[b", "a\\\\b", "café"] {
            let text =
                format!("version = 1\n[[row]]\nname = \"x\"\nto = \"me+{level}@example.org\"\n");
            assert!(err(&text).contains("plus part"), "{level}: {}", err(&text));
        }
        let t = parse("version = 1\n").unwrap();
        assert_eq!(
            t.service("news.münchen.example").as_deref(),
            Some("xn--mnchen-3ya")
        );
    }

    #[test]
    fn a_table_needs_exactly_one_destination_per_row() {
        assert!(err("version = 1\n[[row]]\nname = \"x\"\n").contains("exactly one"));
        assert!(
            err("version = 1\n[[row]]\nname = \"x\"\nleave = true\nreview = true\n")
                .contains("exactly one")
        );
        assert!(err("version = 1\n[[row]]\nname = \"x\"\nleave = false\n").contains("`= true`"));
        assert!(parse("version = 1\n[[row]]\nname = \"x\"\nleave = true\n").is_ok());
    }

    #[test]
    fn an_address_must_belong_to_the_target_and_give_a_usable_folder() {
        let row = |to: &str| format!("version = 1\n[[row]]\nname = \"x\"\nto = \"{to}\"\n");
        assert!(parse(&row("me+shop@example.org")).is_ok());
        assert!(parse(&row("Me@Example.org")).is_ok());
        assert!(err(&row("you+shop@example.org")).contains("not an address of the target"));
        assert!(err(&row("me+a/b@example.org")).contains("cannot be a folder name"));
        assert!(err(&row("me+@example.org")).contains("empty"));
        for bad in ["me+a++b", "me++a", "me+a+"] {
            assert!(
                err(&row(&format!("{bad}@example.org"))).contains("empty level"),
                "{bad}"
            );
        }
        assert!(err(&row("me+Sent@example.org")).contains("keeps for itself"));
        assert!(err(&row("me+INBOX@example.org")).contains("keeps for itself"));
        assert!(parse(&row("me+sentry@example.org")).is_ok());
        assert!(err(&row("not an address")).contains("must be an address"));
        let long = "x".repeat(256);
        assert!(err(&row(&format!("me+{long}@example.org"))).contains("at most 255"));
        assert!(parse(&row("me+acme.outlet@example.org")).is_ok());
    }

    #[test]
    fn every_plus_part_is_a_folder_inside_the_one_before() {
        let row = |to: &str| format!("version = 1\n[[row]]\nname = \"x\"\nto = \"{to}\"\n");
        let t = parse(&row("me+a+b+c@example.org")).unwrap();
        assert_eq!(t.rows[0].dest.folder().as_deref(), Some("a/b/c"));
        assert!(
            parse(&row("me+a+sent@example.org")).is_ok(),
            "only the top collides"
        );
        assert!(err(&row("me+Trash+a@example.org")).contains("keeps for itself"));
        let levels = |n: usize| row(&format!("me{}@example.org", "+x".repeat(n)));
        assert!(parse(&levels(MAX_LEVELS)).is_ok());
        assert!(err(&levels(MAX_LEVELS + 1)).contains("at most 10"));
        let two = |a: &str, b: &str| {
            format!(
                "version = 1\n[[row]]\nname = \"a\"\nto = \"{a}@example.org\"\n[[row]]\nname = \"b\"\nto = \"{b}@example.org\"\n"
            )
        };
        assert!(err(&two("me+Shop+a", "me+shop+b")).contains("differs only by case"));
        assert!(err(&two("me+x+Shop", "me+x+shop")).contains("differs only by case"));
        assert!(
            parse(&two("me+x+shop", "me+y+Shop")).is_ok(),
            "two parents, two folders"
        );
    }

    #[test]
    fn the_service_comes_from_the_table_or_the_registrable_domain() {
        let t = parse(
            "version = 1\n[services]\nshop = [\"example.com\", \"Example.net\"]\nnews = [\"news.example.com\"]\n[[row]]\nname = \"x\"\nto = \"me+shops+{service}@example.org\"\n",
        )
        .unwrap();
        let of = |d: &str| t.service(d);
        assert_eq!(of("example.com").as_deref(), Some("shop"));
        assert_eq!(of("a.b.example.net").as_deref(), Some("shop"));
        assert_eq!(
            of("x.News.example.com").as_deref(),
            Some("news"),
            "longest wins"
        );
        assert_eq!(of("notexample.com").as_deref(), Some("notexample"));
        assert_eq!(of("mail.Example.co.uk").as_deref(), Some("example"));
        for none in ["localhost", "co.uk", "192.0.2.7", "[192.0.2.7]", ""] {
            assert_eq!(of(none), None, "{none}");
        }
        let m = facts_of("a@mail.example.org");
        let dest = t.resolve(&t.rows[0].dest, &m).unwrap();
        assert_eq!(dest.folder().as_deref(), Some("shops/example"));
        assert_eq!(dest.target(), "me+shops+example@example.org");
        assert_eq!(t.decide(&m), Some(0));
        assert_eq!(t.decide(&Facts::default()), None, "no sender, no service");
    }

    #[test]
    fn placeholders_and_service_entries_are_checked() {
        let row = |to: &str| format!("version = 1\n[[row]]\nname = \"x\"\nto = \"{to}\"\n");
        assert!(parse(&row("me+{service}@example.org")).is_ok());
        assert!(err(&row("me+a{service}@example.org")).contains("whole level"));
        assert!(err(&row("me+{sender}@example.org")).contains("not a placeholder"));
        let s = |body: &str| err(&format!("version = 1\n[services]\n{body}\n"));
        assert!(s("a = [\"x.org\"]\nb = [\"X.org\"]").contains("two names"));
        assert!(s("a = [\"x.org\"]\nA = [\"y.org\"]").contains("only by case"));
        assert!(s("a = []").contains("no domain"));
        assert!(s("a = [\"@x.org\"]").contains("not a domain"));
        assert!(s("\"a/b\" = [\"x.org\"]").contains("cannot be a folder name"));
    }

    #[test]
    fn a_complete_table_leaves_no_message_without_a_folder() {
        let head = "version = 1\ncomplete = true\n";
        let rest = "unmatched = \"me+rest@example.org\"\n";
        let row = |dest: &str| format!("{head}{rest}[[row]]\nname = \"x\"\n{dest}\n");
        assert!(parse(&row("role = \"sent\"")).is_ok());
        assert!(parse(&row("to = \"me+a@example.org\"")).is_ok());
        assert!(err(&row("leave = true")).contains("complete"));
        assert!(err(&row("review = true")).contains("complete"));
        for unmatched in ["", "unmatched = \"review\"\n", "unmatched = \"leave\"\n"] {
            assert!(
                err(&format!("{head}{unmatched}")).contains("must be an address"),
                "{unmatched}"
            );
        }
        assert!(
            err(&format!(
                "{head}unmatched = \"me+{{service}}@example.org\"\n"
            ))
            .contains("cannot hold")
        );
        assert!(
            err(&format!("{head}unmatched = \"you@example.org\"\n"))
                .contains("not an address of the target account")
        );
        assert!(
            err(&format!("{head}unmatched = \"me+Trash@example.org\"\n"))
                .contains("keeps for itself")
        );
        let t = parse(&format!("{head}{rest}")).unwrap();
        assert_eq!(t.dest(None).folder().as_deref(), Some("rest"));
    }

    #[test]
    fn two_folders_that_differ_only_by_case_are_refused() {
        let text = "version = 1\n[[row]]\nname = \"a\"\nto = \"me+Shop@example.org\"\n[[row]]\nname = \"b\"\nto = \"me+shop@example.org\"\n";
        assert!(err(text).contains("differs only by case"));
        let same = "version = 1\n[[row]]\nname = \"a\"\nto = \"me+shop@example.org\"\n[[row]]\nname = \"b\"\nto = \"me+shop@example.org\"\n";
        assert!(parse(same).is_ok());
    }

    #[test]
    fn unknown_keys_roles_versions_and_dates_are_errors_that_do_not_echo_values() {
        assert!(
            err("version = 1\n[[row]]\nname = \"x\"\nleave = true\nwhen = { colour = 1 }\n")
                .contains("line")
        );
        assert!(err("version = 2\n").contains("version 2"));
        assert!(
            err("version = 1\nunmatched = \"drop\"\n").contains("`review`, `leave` or an address")
        );
        assert!(
            err("version = 1\n[[row]]\nname = \"x\"\nrole = \"inbox\"\n").contains("not one of")
        );
        assert!(
            err("version = 1\n[[row]]\nname = \"x\"\nleave = true\nwhen = { before = \"2021\" }\n")
                .contains("YYYY-MM-DD")
        );
        assert!(
            err("version = 1\n[[row]]\nname = \"x\"\nleave = true\nwhen = { from = [\"\"] }\n")
                .contains("empty value")
        );
        assert!(
            Table::parse("version = 1\n", &[])
                .unwrap_err()
                .to_string()
                .contains("no address")
        );
    }

    fn facts_of(from: &str) -> Facts {
        Facts {
            from: Some(from.into()),
            from_domain: Some(from.rsplit('@').next().unwrap().into()),
            from_group: Some(headers::registrable(from.rsplit('@').next().unwrap())),
            size: 100,
            received: Some(dates::parse_internaldate("18-Mar-2024 12:00:00 +0000").unwrap()),
            ..Facts::default()
        }
    }

    #[test]
    fn conditions_are_and_between_keys_and_or_inside_a_list() {
        let t = parse(
            "version = 1\n[[row]]\nname = \"a\"\nleave = true\nwhen = { from_domain = [\"example.com\", \"example.net\"], list_unsubscribe = true, after = \"2024-01-01\", before = \"2025-01-01\", larger_than = 50 }\n",
        )
        .unwrap();
        let c = &t.rows[0].cond[0];
        let mut m = facts_of("news@shop.example.com");
        m.list_unsubscribe = true;
        assert!(c.matches(&m), "the registrable domain matches");
        m.list_unsubscribe = false;
        assert!(!c.matches(&m));
        m.list_unsubscribe = true;
        m.received = Some(dates::parse_internaldate("18-Mar-2023 12:00:00 +0000").unwrap());
        assert!(!c.matches(&m), "too early");
        m.received = None;
        assert!(!c.matches(&m), "no date, no match");
        m.received = Some(dates::parse_internaldate("18-Mar-2024 12:00:00 +0000").unwrap());
        m.size = 50;
        assert!(!c.matches(&m), "larger_than is strict");
        m.size = 51;
        assert!(c.matches(&m));
        assert!(!c.matches(&facts_of("a@other.org")));
    }

    #[test]
    fn recipients_plus_parts_labels_and_folders_match_the_inventory_columns() {
        let t = parse(
            "version = 1\n[[row]]\nname = \"a\"\nleave = true\nwhen = { recipient = \"*+shop@*\", plus = [\"shop\"], label = \"\\\\Inbox\", folder = [\"[gmail]/all mail\"] }\n",
        )
        .unwrap();
        let mut m = facts_of("a@x.example");
        m.recipients = vec![("me+shop@example.org".into(), Some("shop".into()))];
        m.labels = vec!["\\inbox".into()];
        m.folder = "[Gmail]/All Mail".into();
        assert!(t.rows[0].matches(&m));
        m.recipients = vec![("me@example.org".into(), None)];
        assert!(!t.rows[0].matches(&m));
    }

    #[test]
    fn a_list_of_condition_tables_takes_a_message_that_meets_any_one_of_them() {
        let t = parse(
            "version = 1\n[[row]]\nname = \"a\"\nleave = true\nwhen = [{ from = \"a@x.example\" }, { list_unsubscribe = true, bulk = true }]\n",
        )
        .unwrap();
        let mut m = facts_of("a@x.example");
        assert!(t.rows[0].matches(&m), "the first alternative");
        m = facts_of("b@x.example");
        assert!(!t.rows[0].matches(&m));
        m.list_unsubscribe = true;
        assert!(
            !t.rows[0].matches(&m),
            "one condition of the second alternative is not enough"
        );
        m.bulk = true;
        assert!(t.rows[0].matches(&m), "the second alternative");
        assert!(
            err("version = 1\n[[row]]\nname = \"a\"\nleave = true\nwhen = []\n")
                .contains("empty list")
        );
        let unknown =
            err("version = 1\n[[row]]\nname = \"a\"\nleave = true\nwhen = [{ colour = 1 }]\n");
        assert!(
            unknown.contains("line") && unknown.contains("colour"),
            "{unknown}"
        );
    }

    #[test]
    fn the_first_row_that_matches_takes_the_message_and_unmatched_is_review_by_default() {
        let t = parse(
            "version = 1\n[[row]]\nname = \"one\"\nleave = true\nwhen = { from = \"a@x.example\" }\n[[row]]\nname = \"two\"\nreview = true\nwhen = { from = \"*@x.example\" }\n",
        )
        .unwrap();
        assert_eq!(t.decide(&facts_of("a@x.example")), Some(0));
        assert_eq!(t.decide(&facts_of("b@x.example")), Some(1));
        assert_eq!(t.decide(&facts_of("c@y.example")), None);
        assert_eq!(t.dest(None), &Dest::Review);
        assert_eq!(t.hash.len(), 64);
    }

    fn several() -> Accounts {
        Accounts(
            ["me", "shops"]
                .iter()
                .map(|n| Account {
                    name: Some((*n).to_owned()),
                    addresses: vec![format!("{n}@example.org")],
                    max_mailboxes: None,
                })
                .collect(),
        )
    }

    #[test]
    fn an_address_belongs_to_exactly_one_account() {
        let read = |to: &str, accounts: Accounts| {
            let text = format!("version = 1\n[[row]]\nname = \"x\"\n{to}\n");
            Table::parse_with(&text, accounts, None)
        };
        let t = read("to = \"shops+a@example.org\"", several()).unwrap();
        assert_eq!(t.account_of("shops+a@Example.org"), Some("shops"));
        let err = read("to = \"you@example.org\"", several()).unwrap_err();
        assert!(err.to_string().contains("none of the"), "{err}");
        let mut twice = several();
        twice.0[1].addresses.push("me@example.org".into());
        let err = read("role = \"sent\"", twice).unwrap_err();
        assert!(err.to_string().contains("two accounts"), "{err}");
        assert!(read("role = \"sent\"\naccount = \"shops\"", several()).is_ok());
        for wrong in [
            "role = \"sent\"\naccount = \"nobody\"",
            "to = \"me@example.org\"\naccount = \"shops\"",
        ] {
            assert!(read(wrong, several()).is_err(), "{wrong}");
        }
        // the same folder name in two accounts, written differently, is two folders
        let two = "to = \"me+A@example.org\"\n[[row]]\nname = \"y\"\nto = \"shops+a@example.org\"";
        assert!(read(two, several()).is_ok());
    }

    #[test]
    fn groups_not_and_rare_services() {
        let text = "version = 1\n[groups]\nshop = [\"Alpha\", \"beta\"]\n\
                    [[row]]\nname = \"shops\"\nto = \"me+{service}@example.org\"\nwhen = { group = \"shop\" }\n\
                    [[row]]\nname = \"people\"\nto = \"me+people@example.org\"\n\
                    when = { from_domain = \"*.test\", not = { from = [\"info@*\", \"noreply@*\"] } }\n";
        let rare = Rare {
            below: 3,
            name: "various".into(),
        };
        let t = Table::parse_with(text, Accounts::one(&addresses()), Some(rare.clone())).unwrap();
        let mut all: Vec<Facts> = [
            "a@alpha.test",
            "a@gamma.test",
            "a@gamma.test",
            "a@gamma.test",
            "info@delta.test",
        ]
        .map(facts_of)
        .into();
        let (ungrouped, folded, unmet) = t.assign_services(&mut all, &HashSet::new());
        assert_eq!(unmet["shop"], ["beta"]);
        assert_eq!(ungrouped, [("gamma".into(), 3), ("delta".into(), 1)]);
        let folded = folded.unwrap();
        // alpha is named by a group and keeps its name, delta is rare
        assert_eq!((folded.services, folded.messages), (1, 1));
        let services: Vec<_> = all.iter().map(|m| m.service.clone().unwrap()).collect();
        assert_eq!(services, ["alpha", "gamma", "gamma", "gamma", "various"]);
        let taken: Vec<_> = all.iter().map(|m| t.decide(m)).collect();
        assert_eq!(taken, [Some(0), Some(1), Some(1), Some(1), None]);
        // a `not` that fits nothing is named
        let (mut store, folder) = (Store::open(None, "imap:test").unwrap(), "Old");
        let info = crate::inventory::FolderInfo {
            name: folder.into(),
            read: true,
            ..Default::default()
        };
        let id = store.begin_folder(&info, 1, 0, false).unwrap().id;
        store.finish_folder(id).unwrap();
        let warned = plan(&store, &t, &Limits::default()).unwrap().0.warnings;
        let named = |what: &str| warned.iter().any(|w| w.contains(what));
        assert!(named("`not` table 1 met no message"), "{warned:?}");
        assert!(named("[groups] `shop`"), "{warned:?}");
        // the outcomes belong to the table and the rule for rare services
        let without = Table::parse(text, &addresses()).unwrap();
        assert_ne!(t.hash, without.hash);
    }

    #[test]
    fn groups_and_not_are_checked() {
        let head = "version = 1\n";
        let groups = "[groups]\na = [\"x\"]\nb = [\"X\"]\n";
        assert!(err(&format!("{head}{groups}")).contains("two groups"));
        let row = |when: &str| {
            err(&format!(
                "{head}[[row]]\nname = \"r\"\nto = \"me@example.org\"\nwhen = {when}\n"
            ))
        };
        assert!(row("{ group = \"none\" }").contains("has no `none`"));
        let rare = Rare {
            below: 3,
            name: "Trash".into(),
        };
        let refused = Table::parse_with(head, Accounts::one(&addresses()), Some(rare));
        assert!(refused.is_err());
        assert!(row("{ not = {} }").contains("exclude every message"));
        for when in [
            "{ from = [] }",
            "{ from_domain = [] }",
            "{ group = [] }",
            "{ not = { from = [] } }",
            "{ not = [] }",
        ] {
            assert!(row(when).contains("empty list"), "{when}");
        }
    }
}
