//! The command line, hand-rolled (A §14): the [`Command`] tree, [`parse`], [`USAGE`] and [`run`],
//! which dispatches to `crate::cmd`.
//!
//! Filled by U00b3; U25a re-owns this file. Each subcommand's own options are parsed by its
//! `cmd` module where it has any (`tenant`, `record`). Configuration comes from the environment
//! only, never from flags.

use std::ffi::OsString;
use std::io::{self, Write};

use polyzing_app::config::Env;

use crate::cmd;
use crate::cmd::record::RecordArgs;
use crate::cmd::tenant::TenantCommand;

/// The help text.
pub const USAGE: &str = "Usage: polyzing <command>

Commands:
  serve                  Run PolyZing; exit code 75 asks the supervisor for a restart
  migrate [--check]      Apply pending migrations, or with --check list them
  backup                 Write a backup now
  admin set-password     Set the Owner's password, read from stdin
  admin setup-url        Print the one-time setup link
  healthcheck            Exit 0 when the local server answers /healthz within 2 s
  config check           Print the configuration, secrets redacted
  tenant export|delete   Export or delete a tenant's data
  record                 Record live public data as development fixtures
  help                   Print this help

Configuration comes from POLYZING_* environment variables only.";

/// A command line, parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// `help`, `-h`, `--help` or no command: print [`USAGE`].
    Help,
    /// `serve`: run the app until shutdown (U25a).
    Serve,
    /// `migrate [--check]` (U25b).
    Migrate(MigrateMode),
    /// `backup` (U25b).
    Backup,
    /// `admin set-password` or `admin setup-url` (U25b).
    Admin(AdminCommand),
    /// `healthcheck` (U25b).
    Healthcheck,
    /// `config check` (U25b).
    Config(ConfigCommand),
    /// `tenant export` or `tenant delete` (U24b, milestone 3).
    Tenant(TenantCommand),
    /// `record` (U45, milestone 2).
    Record(RecordArgs),
}

/// What `migrate` does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MigrateMode {
    /// Apply pending migrations, after a backup.
    Apply,
    /// `--check`: list pending migrations, changing nothing.
    Check,
}

/// An `admin` subcommand.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AdminCommand {
    /// `set-password`: set the Owner's password from stdin.
    SetPassword,
    /// `setup-url`: print the setup link to this terminal only.
    SetupUrl,
}

/// A `config` subcommand.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConfigCommand {
    /// `check`: print the configuration, secrets redacted.
    Check,
}

/// A command line that is not one of [`USAGE`]'s.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum UsageError {
    /// An argument that is not UTF-8.
    #[error("an argument is not UTF-8")]
    NotUnicode,
    /// An unknown command or subcommand.
    #[error("unknown command {0:?}")]
    Unknown(String),
    /// An argument the command does not take.
    #[error("unexpected argument {0:?}")]
    Unexpected(String),
    /// A required argument is missing.
    #[error("missing {0}")]
    Missing(&'static str),
    /// The command's unit has not built it yet, so it is refused instead of running a stub.
    #[error("{command} is not built yet; unit {unit} builds it")]
    NotBuilt {
        /// The command.
        command: &'static str,
        /// The unit that builds it.
        unit: &'static str,
    },
}

/// `tenant` and the unit that builds it.
const TENANT: (&str, &str) = ("tenant", "U24b");

/// `record` and the unit that builds it.
const RECORD: (&str, &str) = ("record", "U45");

/// [`UsageError::NotBuilt`] for `(command, unit)` unless `built`.
fn check_built(
    built: bool,
    (command, unit): (&'static str, &'static str),
) -> Result<(), UsageError> {
    if built {
        Ok(())
    } else {
        Err(UsageError::NotBuilt { command, unit })
    }
}

/// How the process exits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Exit {
    /// Code 0.
    Success,
    /// Code 1: the command failed.
    Failure,
    /// Code 2: the command line was wrong.
    Usage,
    /// Code 75: a fatal storage error; the supervisor restarts the process (A §6.7).
    Restart,
}

impl Exit {
    /// The process exit code.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Success => 0,
            Self::Failure => 1,
            Self::Usage => 2,
            Self::Restart => 75,
        }
    }
}

/// Parses the arguments after the program name.
///
/// # Errors
///
/// [`UsageError`] for anything [`USAGE`] does not describe.
pub fn parse<I>(args: I) -> Result<Command, UsageError>
where
    I: IntoIterator<Item = OsString>,
{
    let args = args
        .into_iter()
        .map(|arg| arg.into_string().map_err(|_| UsageError::NotUnicode))
        .collect::<Result<Vec<_>, _>>()?;
    let Some((command, rest)) = args.split_first() else {
        return Ok(Command::Help);
    };
    match command.as_str() {
        "help" | "-h" | "--help" => no_more(rest).map(|()| Command::Help),
        "serve" => no_more(rest).map(|()| Command::Serve),
        "migrate" => match rest {
            [] => Ok(Command::Migrate(MigrateMode::Apply)),
            [flag] if flag == "--check" => Ok(Command::Migrate(MigrateMode::Check)),
            [other, ..] => Err(UsageError::Unexpected(other.clone())),
        },
        "backup" => no_more(rest).map(|()| Command::Backup),
        "admin" => match rest.split_first() {
            None => Err(UsageError::Missing(
                "an admin command: set-password or setup-url",
            )),
            Some((sub, more)) => {
                let admin = match sub.as_str() {
                    "set-password" => AdminCommand::SetPassword,
                    "setup-url" => AdminCommand::SetupUrl,
                    other => return Err(UsageError::Unknown(format!("admin {other}"))),
                };
                no_more(more).map(|()| Command::Admin(admin))
            }
        },
        "healthcheck" => no_more(rest).map(|()| Command::Healthcheck),
        "config" => match rest.split_first() {
            None => Err(UsageError::Missing("a config command: check")),
            Some((sub, more)) if sub == "check" => {
                no_more(more).map(|()| Command::Config(ConfigCommand::Check))
            }
            Some((other, _)) => Err(UsageError::Unknown(format!("config {other}"))),
        },
        "tenant" => {
            check_built(cmd::tenant::BUILT, TENANT)?;
            cmd::tenant::parse(rest).map(Command::Tenant)
        }
        "record" => {
            check_built(cmd::record::BUILT, RECORD)?;
            cmd::record::parse(rest).map(Command::Record)
        }
        other => Err(UsageError::Unknown(other.to_owned())),
    }
}

/// `Ok` when nothing follows.
fn no_more(rest: &[String]) -> Result<(), UsageError> {
    match rest.first() {
        None => Ok(()),
        Some(extra) => Err(UsageError::Unexpected(extra.clone())),
    }
}

/// Reports `error` on stderr and returns the usage exit. A failed write has nowhere better to go.
fn refuse(error: &UsageError) -> Exit {
    let _ = writeln!(io::stderr(), "polyzing: {error}");
    Exit::Usage
}

/// Runs `command` with the process's `POLYZING_*` environment. A command that is not built is
/// refused here too, so one made without [`parse`] never runs a stub either.
pub async fn run(command: Command, env: Env) -> Exit {
    match command {
        Command::Help => match writeln!(io::stdout(), "{USAGE}") {
            Ok(()) => Exit::Success,
            Err(_) => Exit::Failure,
        },
        Command::Serve => cmd::serve::run(env).await,
        Command::Migrate(mode) => cmd::migrate::run(env, mode).await,
        Command::Backup => cmd::backup::run(env).await,
        Command::Admin(AdminCommand::SetPassword) => cmd::admin::set_password(env).await,
        Command::Admin(AdminCommand::SetupUrl) => cmd::admin::setup_url(env).await,
        Command::Healthcheck => cmd::healthcheck::run(env).await,
        Command::Config(ConfigCommand::Check) => cmd::config::check(env).await,
        Command::Tenant(command) => match check_built(cmd::tenant::BUILT, TENANT) {
            Ok(()) => cmd::tenant::run(env, command).await,
            Err(error) => refuse(&error),
        },
        Command::Record(args) => match check_built(cmd::record::BUILT, RECORD) {
            Ok(()) => cmd::record::run(env, args).await,
            Err(error) => refuse(&error),
        },
    }
}
