// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

use clap::{Parser, Subcommand};
use cmli::empty;
use cmli::engine;
use cmli::error::{Result, exit};
use cmli::job::Job;
use cmli::report;
use cmli::survey;
use cmli::verify;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "cmli",
    version,
    about = "Bring old mail from another provider into a JMAP server, verify it, and only then empty the source"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum EmptyMode {
    /// Copy into the source's Trash folder, then remove from the folder.
    Trash,
    /// Remove at once.
    Delete,
}

#[derive(Subcommand)]
enum Command {
    /// Read the source and report what an import would carry. Writes nothing anywhere.
    Survey {
        /// The job file.
        #[arg(long, short, env = "CMLI_JOB")]
        job: PathBuf,
        /// Print the survey as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show what the inventory of a survey says about the old mailbox: who writes, to which addresses,
    /// how much is mail from lists or machines, whom the owner wrote to. Reads the local file only.
    Report {
        /// The job file (its `[inventory]` path names the file).
        #[arg(long, short, env = "CMLI_JOB", conflicts_with = "store")]
        job: Option<PathBuf>,
        /// The inventory file itself, when no job file is at hand.
        #[arg(long)]
        store: Option<PathBuf>,
        /// How many rows each top table holds.
        #[arg(long, default_value_t = report::DEFAULT_TOP)]
        top: usize,
        /// Print the report as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Check that every message the import should have brought is at the target, byte for byte,
    /// and write the receipt that `empty` needs. Reads the source and the target; writes only the receipt.
    Verify {
        /// The job file.
        #[arg(long, short, env = "CMLI_JOB")]
        job: PathBuf,
        /// Print the report as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Remove from an IMAP source exactly the messages `verify` proved to be at the target. It is never part
    /// of any default flow and changes nothing unless it is given the confirmation phrase it prints.
    Empty {
        /// The job file.
        #[arg(long, short, env = "CMLI_JOB")]
        job: PathBuf,
        /// How the mail leaves the source. There is no default.
        #[arg(long, value_enum)]
        mode: EmptyMode,
        /// The phrase the plan prints. Without it the plan is only shown.
        #[arg(long)]
        confirm: Option<String>,
    },
    /// Copy the source into the target: the import into the archive, then the export. Safe to repeat.
    Run {
        /// The job file.
        #[arg(long, short, env = "CMLI_JOB")]
        job: PathBuf,
        /// Plan only: nothing is written anywhere.
        #[arg(long)]
        dry_run: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(()) => ExitCode::from(exit::OK as u8),
        Err(e) => {
            eprintln!("cmli: {e}");
            ExitCode::from(e.status() as u8)
        }
    }
}

fn dispatch(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Survey { job, json } => {
            let job = Job::load(&job)?;
            let s = survey::run(&job)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&s)
                        .map_err(|e| cmli::error::Error::Io(e.to_string()))?
                );
            } else {
                print!("{}", survey::render(&s));
            }
            Ok(())
        }
        Command::Report {
            job,
            store,
            top,
            json,
        } => {
            let path = match (store, job) {
                (Some(path), _) => path,
                (None, Some(job)) => Job::load(&job)?.inventory.path.ok_or_else(|| {
                    cmli::error::Error::Config(
                        "the job file has no [inventory] path: name one, or pass --store".into(),
                    )
                })?,
                (None, None) => {
                    return Err(cmli::error::Error::Config(
                        "give the job file (--job) or the inventory file (--store)".into(),
                    ));
                }
            };
            let r = report::from_file(&path, top)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&r)
                        .map_err(|e| cmli::error::Error::Io(e.to_string()))?
                );
            } else {
                print!("{}", report::render(&r));
            }
            Ok(())
        }
        Command::Verify { job, json } => {
            let job = Job::load(&job)?;
            let opts = cmli::imap::Options {
                allow_cleartext: job.source.allow_cleartext,
                ..cmli::imap::Options::default()
            };
            let report = verify::run(&job, opts)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report)
                        .map_err(|e| cmli::error::Error::Io(e.to_string()))?
                );
            } else {
                print!("{}", verify::render(&report));
            }
            if report.ok() {
                Ok(())
            } else {
                Err(cmli::error::Error::Mismatch(
                    "the target does not hold everything the source does".into(),
                ))
            }
        }
        Command::Empty { job, mode, confirm } => {
            let job = Job::load(&job)?;
            let opts = cmli::imap::Options {
                allow_cleartext: job.source.allow_cleartext,
                ..cmli::imap::Options::default()
            };
            let mode = match mode {
                EmptyMode::Trash => empty::Mode::Trash,
                EmptyMode::Delete => empty::Mode::Delete,
            };
            let done = empty::run(&job, mode, confirm.as_deref(), opts, &mut std::io::stdout())?;
            if let Some(done) = done {
                println!("removed {} messages from the source", done.removed);
            }
            Ok(())
        }
        Command::Run { job, dry_run } => {
            let job = Job::load(&job)?;
            let report = engine::run(
                &job,
                &engine::RunOptions { dry_run },
                &mut std::io::stderr(),
            )?;
            for note in &report.skipped {
                println!("skipped {note}");
            }
            println!(
                "import: {}; export: {}",
                if report.imported { "done" } else { "not run" },
                if report.exported { "done" } else { "not run" }
            );
            Ok(())
        }
    }
}
