// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! The engine driver against a stand-in program that records how it was started.

use crate::support::TempDir;
use cmli::engine::{self, RunOptions};
use cmli::error::Error;
use cmli::job::Job;
use std::path::Path;

const TARGET_SECRET: &str = "target-secret-value";

/// A job whose source is a takeout tree (no source password) and whose engine is `program`.
fn job(dir: &TempDir, program: &Path) -> Job {
    let target_pw = dir.write("target.pw", format!("{TARGET_SECRET}\n"));
    let text = format!(
        "[source]\nkind = \"takeout\"\npath = \"{}\"\n\n[target]\nurl = \"http://127.0.0.1:9\"\nuser = \"admin%person\"\npassword = \"file:{}\"\naccount = \"person\"\n\n[archive]\npath = \"{}\"\n\n[engine]\nprogram = \"{}\"\n",
        dir.path().join("takeout").display(),
        target_pw.display(),
        dir.path().join("archive.sqlite").display(),
        program.display()
    );
    Job::parse(&text, "test").unwrap()
}

/// A stand-in engine: logs its arguments and the password it was given, then behaves per `body`.
fn stand_in(dir: &TempDir, body: &str) -> std::path::PathBuf {
    let log = dir.path().join("engine.log");
    dir.executable(
        "engine",
        &format!(
            "#!/bin/sh\necho \"$*\" >> '{log}'\necho \"password=${{VANDELAY_PASSWORD-none}} token=${{VANDELAY_TOKEN-none}}\" >> '{log}'\n{body}\n",
            log = log.display()
        ),
    )
}

fn log(dir: &TempDir) -> String {
    std::fs::read_to_string(dir.path().join("engine.log")).unwrap_or_default()
}

#[test]
fn a_run_imports_then_exports_and_each_step_gets_only_its_own_password() {
    let dir = TempDir::new("run");
    let program = stand_in(
        &dir,
        &format!("echo \"talking with {TARGET_SECRET}\" >&2\nexit 0"),
    );
    let mut out = Vec::new();
    let report = engine::run(&job(&dir, &program), &RunOptions::default(), &mut out).unwrap();
    assert!(report.imported && report.exported);

    let log = log(&dir);
    let lines: Vec<&str> = log.lines().collect();
    assert!(lines[0].starts_with("import takeout "), "{log}");
    assert_eq!(
        lines[1], "password=none token=none",
        "a takeout import needs no password"
    );
    assert!(
        lines[2].starts_with("export --url http://127.0.0.1:9 "),
        "{log}"
    );
    assert!(
        lines[2].contains("--objects mailbox,email") && !lines[2].contains("--prune"),
        "{log}"
    );
    assert_eq!(lines[3], format!("password={TARGET_SECRET} token=none"));
    assert!(
        !lines[2].contains(TARGET_SECRET),
        "the password must not be on the command line"
    );

    let shown = String::from_utf8(out).unwrap();
    assert!(shown.contains("talking with ***"), "{shown}");
    assert!(!shown.contains(TARGET_SECRET), "{shown}");
}

#[test]
fn the_providers_wall_pauses_the_run_before_the_export() {
    let dir = TempDir::new("wall");
    let program = stand_in(
        &dir,
        "echo '[ALERT] Account exceeded command or bandwidth limits. (Failure)' >&2\nexit 5",
    );
    let err = engine::run(
        &job(&dir, &program),
        &RunOptions::default(),
        &mut Vec::new(),
    )
    .unwrap_err();
    assert!(matches!(err, Error::Wall(_)), "{err}");
    assert_eq!(err.status(), 75);
    assert!(
        !log(&dir).contains("export"),
        "the export must not start after a pause"
    );
}

#[test]
fn a_failed_step_stops_the_run_and_says_why() {
    let dir = TempDir::new("fail");
    let program = stand_in(
        &dir,
        "echo 'archive was written for another source' >&2\nexit 4",
    );
    let err = engine::run(
        &job(&dir, &program),
        &RunOptions::default(),
        &mut Vec::new(),
    )
    .unwrap_err();
    let text = err.to_string();
    assert!(matches!(err, Error::Engine(_)), "{text}");
    assert!(
        text.contains("different source") && text.contains("another source"),
        "{text}"
    );
    assert!(!log(&dir).contains("export"));
}

#[test]
fn an_engine_that_is_not_there_is_named() {
    let dir = TempDir::new("missing");
    let err = engine::run(
        &job(&dir, &dir.path().join("no-such-engine")),
        &RunOptions::default(),
        &mut Vec::new(),
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("cannot start the engine") && err.contains("engine.program"),
        "{err}"
    );
}

#[test]
fn a_dry_run_plans_the_import_and_the_export_only_when_an_archive_exists() {
    let dir = TempDir::new("dry");
    let program = stand_in(&dir, "exit 0");
    let j = job(&dir, &program);
    let report = engine::run(&j, &RunOptions { dry_run: true }, &mut Vec::new()).unwrap();
    assert!(
        report.imported && !report.exported && report.skipped.len() == 1,
        "{report:?}"
    );
    let first = log(&dir);
    assert!(
        first.contains("--dry-run") && !first.contains("export"),
        "{first}"
    );

    dir.write("archive.sqlite", "");
    let report = engine::run(&j, &RunOptions { dry_run: true }, &mut Vec::new()).unwrap();
    assert!(report.imported && report.exported, "{report:?}");
    assert_eq!(log(&dir).matches("--dry-run").count(), 3, "{}", log(&dir));
}

#[test]
fn a_problem_the_run_can_see_in_advance_fails_before_anything_starts() {
    let dir = TempDir::new("preflight");
    let program = stand_in(&dir, "exit 0");

    let mut no_folder = job(&dir, &program);
    no_folder.archive.as_mut().unwrap().path = dir.path().join("missing").join("archive.sqlite");
    let err = engine::run(&no_folder, &RunOptions::default(), &mut Vec::new()).unwrap_err();
    assert!(
        matches!(err, Error::Config(_)) && err.to_string().contains("folder for the archive"),
        "{err}"
    );

    let mut no_secret = job(&dir, &program);
    no_secret.target.as_mut().unwrap().password =
        cmli::secret::SecretRef::File(dir.path().join("absent.pw"));
    let err = engine::run(&no_secret, &RunOptions::default(), &mut Vec::new()).unwrap_err();
    assert!(matches!(err, Error::Config(_)), "{err}");

    assert_eq!(log(&dir), "", "the engine must not have been started");
}

#[test]
fn the_command_runs_the_job_and_does_not_pass_on_its_own_credentials() {
    let dir = TempDir::new("cli");
    let program = stand_in(&dir, "exit 0");
    let j = job(&dir, &program);
    let job_file = dir.write(
        "job.toml",
        format!(
            "[source]\nkind = \"takeout\"\npath = \"{}\"\n\n[target]\nurl = \"http://127.0.0.1:9\"\nuser = \"admin%person\"\npassword = \"{}\"\naccount = \"person\"\n\n[archive]\npath = \"{}\"\n\n[engine]\nprogram = \"{}\"\n",
            dir.path().join("takeout").display(),
            format_args!("file:{}", dir.path().join("target.pw").display()),
            j.archive.as_ref().unwrap().path.display(),
            program.display()
        ),
    );
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_cmli"))
        .args(["run", "--job"])
        .arg(&job_file)
        .env("VANDELAY_TOKEN", "ambient-token")
        .env("VANDELAY_PASSWORD", "ambient-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let log = log(&dir);
    assert!(
        !log.contains("ambient"),
        "an ambient credential reached the engine: {log}"
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("import: done; export: done"));
}

#[test]
fn what_the_engine_prints_of_the_sign_in_is_masked_in_every_form() {
    let dir = TempDir::new("echo");
    // `\0admin%person\0pw` and `admin%person:pw`, as a server would repeat them to the engine.
    let forms = [
        "AGFkbWluJXBlcnNvbgB0YXJnZXQtc2VjcmV0LXZhbHVl",
        "YWRtaW4lcGVyc29uOnRhcmdldC1zZWNyZXQtdmFsdWU=",
        "dGFyZ2V0LXNlY3JldC12YWx1ZQ==",
    ];
    let program = stand_in(
        &dir,
        &format!(
            "case $1 in export) echo 'not welcome: {}' >&2; exit 2;; esac",
            forms.join(" ")
        ),
    );
    let mut out = Vec::new();
    let err = engine::run(&job(&dir, &program), &RunOptions::default(), &mut out)
        .unwrap_err()
        .to_string();
    let shown = String::from_utf8(out).unwrap();
    for text in [&err, &shown] {
        assert!(text.contains("not welcome: *** *** ***"), "{text}");
    }
}
