// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! `run`, `verify` and `empty` killed at random points, against a throwaway source and target. The points
//! follow from fixed seeds: `CMLI_KILLS` sets how many (300) from `CMLI_KILL_FROM` (1), `CMLI_KILL_SEED`
//! runs one of them.
//!
//! Whatever is killed: every message that left the source is at the target, as often as it left; and once
//! everything was run again, the target holds every message exactly as often as the source had it.

use crate::direct_odd::{Light, light};
use crate::fake_imap::{Fake, State, folder, msg};
use crate::support::TempDir;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Kills asked for and done, of `run`, `verify` and `empty`.
static ASKED: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
static DIED: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

/// Which command is running, and at which of its requests it dies.
#[derive(Default)]
struct Killer {
    child: Mutex<Option<Child>>,
    seen: AtomicU64,
    at: AtomicU64,
    /// Whether the request at which it dies is still carried out (its answer is lost) or not.
    carried_out: AtomicU64,
    /// Commands that did die.
    died: AtomicU64,
}

impl Killer {
    /// Called by both servers for every request. `false`: the request is lost.
    fn tick(&self) -> bool {
        let at = self.at.load(Ordering::SeqCst);
        if self.seen.fetch_add(1, Ordering::SeqCst) + 1 != at {
            return true;
        }
        if let Some(child) = self.child.lock().unwrap().as_mut()
            && child.kill().is_ok()
        {
            self.died.fetch_add(1, Ordering::SeqCst);
        }
        self.carried_out.load(Ordering::SeqCst) != 0
    }
}

struct Trial {
    fake: Fake,
    target: Arc<Mutex<Light>>,
    dir: TempDir,
    job: PathBuf,
    killer: Arc<Killer>,
    /// Source messages at the start, by the digest the target would compute.
    had: BTreeMap<String, usize>,
    mode: &'static str,
}

fn digest(raw: &[u8]) -> String {
    use base64::Engine as _;
    use sha2::Digest as _;
    base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(raw))
}

fn raw(n: u64) -> Vec<u8> {
    format!("Message-ID: <k{n}@example.org>\r\nFrom: a@example.org\r\nTo: me@example.org\r\nSubject: {n}\r\nDate: Mon, 18 Mar 2024 12:00:00 +0000\r\n\r\nbody {n}\r\n").into_bytes()
}

/// What a source folder or the target holds, by digest.
fn count<'a>(of: impl Iterator<Item = &'a str>) -> BTreeMap<String, usize> {
    let mut out = BTreeMap::new();
    for d in of {
        *out.entry(d.to_owned()).or_default() += 1;
    }
    out
}

const FOLDERS: [&str; 3] = ["INBOX", "Kept", "Old"];

impl Trial {
    fn new(seed: u64) -> Trial {
        let trash = seed % 2 == 1;
        // two messages in each folder, one of them there twice
        let numbers = [[1, 2], [3, 4], [5, 5]];
        let mut folders: Vec<_> = FOLDERS
            .iter()
            .zip(numbers)
            .map(|(name, n)| {
                folder(
                    name,
                    &[],
                    vec![msg(1, &[], raw(n[0])), msg(2, &["\\Seen"], raw(n[1]))],
                )
            })
            .collect();
        if trash {
            folders.push(folder("Trash", &["\\Trash"], vec![]));
        }
        let had = count(
            numbers
                .iter()
                .flatten()
                .map(|n| digest(&raw(*n)))
                .collect::<Vec<_>>()
                .iter()
                .map(String::as_str),
        );
        let killer: Arc<Killer> = Arc::default();
        let k = killer.clone();
        let fake = Fake::start(State {
            folders,
            user: "user".into(),
            password: "pw".into(),
            offer_move: seed % 4 == 1,
            tick: Some(Arc::new(move || {
                k.tick();
            })),
            ..State::default()
        });
        let (url, target) = light();
        let k = killer.clone();
        target.lock().unwrap().tick = Some(Arc::new(move || k.tick()));
        let dir = TempDir::new("kills");
        let (o, n) = (dir.write("o", "pw"), dir.write("n", "pw"));
        let table = dir.write(
            "t.toml",
            "version = 1\nunmatched = \"me+rest@example.org\"\n",
        );
        let job = dir.write("job.toml", format!("[source]\nkind = \"imap\"\nurl = \"{}\"\nuser = \"user\"\npassword = \"file:{}\"\nallow_cleartext = true\nskip_roles = [\"trash\"]\n\n[target]\nurl = \"{url}\"\nuser = \"me\"\npassword = \"file:{}\"\naccount = \"me\"\n\n[inventory]\npath = \"{}\"\n\n[sorting]\ntable = \"{}\"\naddresses = [\"me@example.org\"]\n",
            fake.url(), o.display(), n.display(), dir.path().join("i.sqlite").display(), table.display()));
        Trial {
            fake,
            target,
            dir,
            job,
            killer,
            had,
            mode: if trash { "trash" } else { "delete" },
        }
    }

    /// Runs a command, killed at its request `at` when that is not 0. Returns whether it succeeded and what it
    /// said.
    fn cmli(&self, args: &[&str], at: u64, carried_out: bool) -> (bool, String) {
        self.killer.seen.store(0, Ordering::SeqCst);
        self.killer.at.store(at, Ordering::SeqCst);
        self.killer
            .carried_out
            .store(u64::from(carried_out), Ordering::SeqCst);
        let out = self.dir.path().join("said");
        let file = std::fs::File::create(&out).unwrap();
        let died = self.killer.died.load(Ordering::SeqCst);
        let child = Command::new(env!("CARGO_BIN_EXE_cmli"))
            .args(args)
            .arg("--job")
            .arg(&self.job)
            .stdout(file.try_clone().unwrap())
            .stderr(Stdio::from(file))
            .spawn()
            .unwrap();
        *self.killer.child.lock().unwrap() = Some(child);
        let begun = Instant::now();
        let status = loop {
            let done = self
                .killer
                .child
                .lock()
                .unwrap()
                .as_mut()
                .unwrap()
                .try_wait();
            if let Some(status) = done.unwrap() {
                break status;
            }
            assert!(begun.elapsed() < Duration::from_secs(90), "{args:?} hangs");
            std::thread::sleep(Duration::from_millis(2));
        };
        self.killer.at.store(0, Ordering::SeqCst);
        if at != 0 {
            let kind = usize::from(args[0] != "run") + usize::from(args[0] == "empty");
            ASKED[kind].fetch_add(1, Ordering::SeqCst);
            if self.killer.died.load(Ordering::SeqCst) > died {
                DIED[kind].fetch_add(1, Ordering::SeqCst);
            }
        } else if std::env::var_os("CMLI_KILL_SEED").is_some() {
            println!(
                "{args:?}: {} requests",
                self.killer.seen.load(Ordering::SeqCst)
            );
        }
        (
            status.success(),
            String::from_utf8_lossy(&std::fs::read(out).unwrap()).into_owned(),
        )
    }

    fn done(&self, args: &[&str], seed: u64) -> String {
        let (ok, said) = self.cmli(args, 0, false);
        assert!(ok, "seed {seed}: {args:?}: {said}");
        said
    }

    /// `empty` shows its phrase, then carries it out; killed there when `at` is not 0.
    fn empty(&self, at: u64, carried_out: bool) -> String {
        let (_, plan) = self.cmli(&["empty", "--mode", self.mode], 0, false);
        match plan
            .split("--confirm \"")
            .nth(1)
            .and_then(|p| p.split('"').next())
        {
            Some(phrase) => {
                self.cmli(
                    &["empty", "--mode", self.mode, "--confirm", phrase],
                    at,
                    carried_out,
                )
                .1
            }
            None => plan,
        }
    }

    fn at_source(&self) -> BTreeMap<String, usize> {
        let state = self.fake.state.lock().unwrap();
        let all: Vec<String> = state
            .folders
            .iter()
            .filter(|f| FOLDERS.contains(&f.name.as_str()))
            .flat_map(|f| f.messages.iter().map(|m| digest(&m.raw)))
            .collect();
        count(all.iter().map(String::as_str))
    }

    fn unmarked_at_source(&self) -> usize {
        let state = self.fake.state.lock().unwrap();
        state
            .folders
            .iter()
            .filter(|f| FOLDERS.contains(&f.name.as_str()))
            .flat_map(|f| &f.messages)
            .filter(|m| !m.flags.iter().any(|x| x == "\\Deleted"))
            .count()
    }

    fn at_target(&self) -> BTreeMap<String, usize> {
        count(
            self.target
                .lock()
                .unwrap()
                .emails
                .iter()
                .map(|e| e.3.as_str()),
        )
    }

    /// What left the source is at the target, as often as it left.
    fn nothing_lost(&self, seed: u64, when: &str) {
        let (source, target) = (self.at_source(), self.at_target());
        for (sha, had) in &self.had {
            let left = had - source.get(sha).copied().unwrap_or(0);
            let there = target.get(sha).copied().unwrap_or(0);
            assert!(
                there >= left,
                "seed {seed}, {when}: {left} left the source, {there} at the target"
            );
        }
    }
}

/// xorshift: the same points for the same seed, everywhere.
fn random(seed: u64) -> impl FnMut(u64) -> u64 {
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    move |below| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x % below
    }
}

fn trial(seed: u64) {
    let mut random = random(seed);
    let t = Trial::new(seed);
    // which command dies, how often it dies before it is let finish, and where
    let which = random(3);
    let deaths = 1 + random(2);
    let mut die = |most: u64| (1 + random(most), random(2) == 0);
    if which == 0 {
        for _ in 0..deaths {
            let (at, carried) = die(53);
            let _ = t.cmli(&["run"], at, carried);
            t.nothing_lost(seed, "run killed");
        }
    }
    t.done(&["run"], seed);
    assert_eq!(t.at_target(), t.had, "seed {seed}: after run");
    if which == 1 {
        for _ in 0..deaths {
            let (at, carried) = die(26);
            let _ = t.cmli(&["verify"], at, carried);
        }
    }
    t.done(&["verify"], seed);
    if which == 2 {
        for _ in 0..deaths {
            let (at, carried) = die(43);
            t.empty(at, carried);
            t.nothing_lost(seed, "empty killed");
        }
        // as somebody would after a kill: check again, then go on
        t.done(&["run"], seed);
        t.done(&["verify"], seed);
    }
    t.empty(0, false);
    t.nothing_lost(seed, "emptied");
    // An `empty` killed between marking mail deleted and expunging it leaves it marked: it is set aside and
    // named from then on, never taken for something to bring or to empty.
    let unmarked = t.unmarked_at_source();
    assert_eq!(unmarked, 0, "seed {seed}: {:?}", t.at_source());
    assert_eq!(t.at_target(), t.had, "seed {seed}: at the end");
    t.done(&["run"], seed);
    t.done(&["verify"], seed);
    assert_eq!(t.at_target(), t.had, "seed {seed}: after the last run");
}

#[test]
fn run_verify_and_empty_killed_at_random_points_lose_nothing_and_double_nothing() {
    let number = |name: &str| std::env::var(name).ok().and_then(|n| n.parse::<u64>().ok());
    let seeds: Vec<u64> = match number("CMLI_KILL_SEED") {
        Some(seed) => vec![seed],
        // the fake servers' listeners live as long as the test program: more than about 500 points go in
        // several calls, from `CMLI_KILL_FROM` on
        None => {
            let from = number("CMLI_KILL_FROM").unwrap_or(1);
            (from..from + number("CMLI_KILLS").unwrap_or(300)).collect()
        }
    };
    let next = AtomicU64::new(0);
    let begun = Instant::now();
    // most of the time is waiting for the target to be at rest after a lost import, so many go side by side
    std::thread::scope(|scope| {
        for _ in 0..40.min(seeds.len()) {
            scope.spawn(|| {
                while let Some(seed) = seeds.get(next.fetch_add(1, Ordering::SeqCst) as usize) {
                    trial(*seed);
                }
            });
        }
    });
    let died = DIED.each_ref().map(|n| n.load(Ordering::SeqCst));
    let asked = ASKED.each_ref().map(|n| n.load(Ordering::SeqCst));
    println!(
        "{} trials in {:.1?}; run, verify, empty killed {died:?} times of {asked:?}",
        seeds.len(),
        begun.elapsed()
    );
    // a point after a command's last request kills nothing: most must not be such
    if seeds.len() > 30 {
        assert!(
            died.iter().zip(asked).all(|(d, a)| 2 * d >= a),
            "{died:?} of {asked:?}"
        );
    }
}
