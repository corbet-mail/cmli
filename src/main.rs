// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

use clap::{Parser, Subcommand};
use cmli::dedupe;
use cmli::direct;
use cmli::empty;
use cmli::engine;
use cmli::error::{Result, exit};
use cmli::extract;
use cmli::job::{Job, SourceKind};
use cmli::place;
use cmli::report;
use cmli::sorting;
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
    /// Move into the source's Trash folder; on a server without MOVE, copy there and then remove from the
    /// folder.
    Trash,
    /// Remove at once; the first message goes to the Trash folder where there is one. Refused on Gmail, where
    /// nothing is ever removed for good by this tool.
    Delete,
}

/// What every `extract` kind takes besides its input.
#[derive(clap::Args)]
struct ExtractArgs {
    /// The directory the results go into: `eml/` (one file per message), the mbox and `manifest.sha256`.
    /// It must be new or empty.
    #[arg(long, short)]
    out: PathBuf,
    /// Keep only messages with an address of this domain in an address header (From, To, Cc, Bcc, Reply-To,
    /// Sender, Return-Path). Repeat for several domains; without it everything is kept.
    #[arg(long = "domain")]
    domains: Vec<String>,
    /// The file name of the mbox inside the output directory.
    #[arg(long, default_value = "extracted.mbox")]
    mbox_name: String,
    /// Print the result as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Subcommand)]
enum ExtractKind {
    /// Apple Mail `.emlx` files below an account directory.
    AppleMail {
        /// The account directory (it holds the `.mbox` directories).
        input: PathBuf,
        #[command(flatten)]
        args: ExtractArgs,
    },
    /// An Outlook for Mac `.olm` archive.
    Olm {
        /// The `.olm` file.
        input: PathBuf,
        #[command(flatten)]
        args: ExtractArgs,
    },
    /// Every `.eml` file below a directory.
    Eml {
        /// The directory.
        input: PathBuf,
        #[command(flatten)]
        args: ExtractArgs,
    },
    /// The newer Outlook for Mac's local cache: complete `.eml` messages and HTML bodies
    /// beside the closed store, plus the attachment files lying there. `--domain` filters the
    /// messages, and the bodies by `@domain`/`.domain`; it cannot filter the attachments
    /// (which message one belongs to is only in the closed store), so use --no-attachments
    /// to leave those out.
    OutlookMac {
        /// The profile directory.
        input: PathBuf,
        /// Do not copy the attachment files.
        #[arg(long)]
        no_attachments: bool,
        #[command(flatten)]
        args: ExtractArgs,
    },
    /// An Outlook `.pst` file (Unicode or ANSI). Messages are rebuilt (X-Cmli-Rebuilt: pst)
    /// because a PST stores bodies and attachments as properties, not as MIME.
    Pst {
        /// The `.pst` file.
        input: PathBuf,
        #[command(flatten)]
        args: ExtractArgs,
    },
}

#[derive(Subcommand)]
enum Command {
    /// Get the messages out of what a mail program left on disk (Apple Mail, an Outlook for Mac archive, a tree
    /// of `.eml` files, the newer Outlook for Mac's cache, a `.pst` file) into `.eml` files, one mbox and a
    /// checksum manifest. Nothing at the input is changed; the mbox can be the `takeout` source of a job.
    Extract {
        #[command(subcommand)]
        kind: ExtractKind,
    },
    /// Find each domain in any binary file, as ASCII and as UTF-16LE, case-blind. One JSON line per hit
    /// with its offset, a 4096-byte window each side, and the printable fragments in that window.
    /// The file is read in overlapping blocks; the output file must not exist.
    Carve {
        /// The file to search.
        file: PathBuf,
        /// A domain to find (`@` optional). Repeat for several domains; at least one is required.
        #[arg(long = "domain", required = true)]
        domains: Vec<String>,
        /// The JSONL file to write.
        #[arg(long, short)]
        out: PathBuf,
    },
    /// Merge mbox files into one mbox without repeated messages (same Message-ID, or the same sender, date,
    /// subject and start of the body). The first copy wins. The output file must not exist.
    Dedupe {
        /// The mbox to write.
        #[arg(long, short)]
        out: PathBuf,
        /// Print the result as JSON.
        #[arg(long)]
        json: bool,
        /// The mbox files to read, in order.
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
    },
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
    /// Decide, for every message of the inventory, where the owner's sorting table sends it (an address and so
    /// a folder, a special folder, left where it is, or review). Only shows the plan: `run` and `place` sort
    /// by themselves right before they act.
    Sort {
        /// The job file (its `[inventory]` and `[sorting]` tables are used).
        #[arg(long, short, env = "CMLI_JOB")]
        job: PathBuf,
        /// Print the result as JSON.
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
        /// Only the first this many proven messages, for a supervised first trial.
        #[arg(long)]
        limit: Option<usize>,
        /// The phrase the plan prints. Without it the plan is only shown.
        #[arg(long)]
        confirm: Option<String>,
    },
    /// Carry the outcomes of `sort` out on a JMAP account: missing folders are created and messages moved into
    /// them; with several accounts, a message is copied into the other account, proven, and only then removed
    /// from this one. No flag changes. It changes nothing unless it is given the confirmation phrase it prints.
    Place {
        /// The job file.
        #[arg(long, short, env = "CMLI_JOB")]
        job: PathBuf,
        /// The phrase the plan prints. Without it the plan is only shown.
        #[arg(long)]
        confirm: Option<String>,
        /// Restore the folders from before, as this journal of an earlier run records them.
        #[arg(long, value_name = "JOURNAL")]
        undo: Option<PathBuf>,
    },
    /// Copy the source into the target. With a `[sorting]` table: survey, sort and import each message straight
    /// into its account and folder; without one, the import into the archive, then the export. Safe to repeat.
    Run {
        /// The job file.
        #[arg(long, short, env = "CMLI_JOB")]
        job: PathBuf,
        /// Plan only: nothing is written anywhere.
        #[arg(long)]
        dry_run: bool,
        /// Bring at most this many messages, the oldest first: the same ones every time. With a sorting table.
        #[arg(long)]
        limit: Option<usize>,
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
        Command::Extract { kind } => {
            let (input, args) = match &kind {
                ExtractKind::AppleMail { input, args }
                | ExtractKind::Olm { input, args }
                | ExtractKind::Eml { input, args }
                | ExtractKind::OutlookMac { input, args, .. }
                | ExtractKind::Pst { input, args } => (input, args),
            };
            extract::refuse_output_inside(input, &args.out)?;
            let mut sink = extract::Sink::create(
                &args.out,
                &extract::Options {
                    domains: args.domains.clone(),
                    mbox_name: args.mbox_name.clone(),
                },
            )?;
            match kind {
                ExtractKind::AppleMail { .. } => extract::apple::run(input, &mut sink)?,
                ExtractKind::Olm { .. } => extract::olm::run(input, &mut sink)?,
                ExtractKind::Eml { .. } => extract::eml::run(input, &mut sink)?,
                ExtractKind::OutlookMac { no_attachments, .. } => {
                    extract::outlook_mac::run(input, &mut sink, no_attachments)?
                }
                ExtractKind::Pst { .. } => extract::pst::run(input, &mut sink)?,
            }
            let report = sink.finish()?;
            if args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report)
                        .map_err(|e| cmli::error::Error::Io(e.to_string()))?
                );
            } else {
                print!("{}", report.render(&args.domains));
            }
            if report.unreadable > 0 || !report.attachments_unreadable.is_empty() {
                return Err(cmli::error::Error::Io(format!(
                    "{} inputs could not be read as messages and there are {} attachment or structure errors (everything else was written)",
                    report.unreadable,
                    report.attachments_unreadable.len()
                )));
            }
            Ok(())
        }
        Command::Carve { file, domains, out } => {
            let report = cmli::carve::run(&file, &domains, &out)?;
            print!("{}", report.render());
            Ok(())
        }
        Command::Dedupe { out, json, inputs } => {
            let report = dedupe::run(&out, &inputs)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report)
                        .map_err(|e| cmli::error::Error::Io(e.to_string()))?
                );
            } else {
                print!("{}", report.render());
            }
            Ok(())
        }
        Command::Survey { job, json } => {
            let job = Job::load(&job)?;
            let _lock = job.lock()?;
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
        Command::Sort { job, json } => {
            let job = Job::load(&job)?;
            let sorting_job = job.sorting()?;
            let table = sorting::Table::for_job(sorting_job)?;
            let store = cmli::inventory::Store::open_existing(job.inventory_path()?)?;
            let r = sorting::dry_run(&store, &table, &job.sort_limits())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&r)
                        .map_err(|e| cmli::error::Error::Io(e.to_string()))?
                );
            } else {
                print!("{}", sorting::render(&r));
            }
            Ok(())
        }
        Command::Verify { job, json } => {
            let job = Job::load(&job)?;
            let _lock = job.lock()?;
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
        Command::Empty {
            job,
            mode,
            limit,
            confirm,
        } => {
            let job = Job::load(&job)?;
            let _lock = job.lock()?;
            let opts = cmli::imap::Options {
                allow_cleartext: job.source.allow_cleartext,
                ..cmli::imap::Options::default()
            };
            let mode = match mode {
                EmptyMode::Trash => empty::Mode::Trash,
                EmptyMode::Delete => empty::Mode::Delete,
            };
            let done = empty::run(
                &job,
                mode,
                limit,
                confirm.as_deref(),
                opts,
                &mut std::io::stdout(),
            )?;
            if let Some(done) = done {
                println!("removed {} messages from the source", done.removed);
            }
            Ok(())
        }
        Command::Place { job, confirm, undo } => {
            let job = Job::load(&job)?;
            let _lock = job.lock()?;
            let out = &mut std::io::stdout();
            let options = place::Options::default();
            match undo {
                Some(journal) => place::undo(&job, &journal, confirm.as_deref(), options, out)?,
                None => place::run(&job, confirm.as_deref(), options, out)?,
            };
            Ok(())
        }
        Command::Run {
            job,
            dry_run,
            limit,
        } => {
            let job = Job::load(&job)?;
            let _lock = job.lock()?;
            if job.sorting.is_some() && job.source.kind != SourceKind::Jmap {
                let opts = cmli::imap::Options {
                    allow_cleartext: job.source.allow_cleartext,
                    ..cmli::imap::Options::default()
                };
                return direct::command::run(&job, dry_run, limit, opts, &mut std::io::stdout());
            }
            if limit.is_some() {
                return Err(cmli::error::Error::Config(
                    "--limit is for a run with a sorting table over an IMAP source".into(),
                ));
            }
            let report = engine::run(
                &job,
                &engine::RunOptions { dry_run },
                &mut std::io::stderr(),
            )?;
            for note in &report.skipped {
                println!("skipped {note}");
            }
            if let Some(n) = report.too_large {
                println!("stay at the source (too large for the job or the target): {n}");
                for line in &report.stays {
                    println!("  stays at the source: {line}");
                }
            }
            for note in &report.notes {
                println!("note: {note}");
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
