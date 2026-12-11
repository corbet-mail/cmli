// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

use clap::{Parser, Subcommand};
use cmli::engine;
use cmli::error::{Result, exit};
use cmli::job::Job;
use cmli::survey;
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
