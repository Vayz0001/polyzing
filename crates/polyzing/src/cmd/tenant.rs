//! `polyzing tenant export|delete`: an allowlisted export, secrets masked, and deletion with the
//! pruner's last-reference rule (A §10.7, milestone 3).
//!
//! Stub: U24b fills it and sets [`BUILT`]. Frozen by U00b3: the signatures below and `BUILT`.

use polyzing_app::config::Env;

use crate::cli::{Exit, UsageError};

/// Whether `tenant` is built: until then the command line refuses it as not built rather than
/// running a stub. U24b sets it when it fills this module.
pub const BUILT: bool = false;

/// A `tenant` subcommand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TenantCommand {
    /// `tenant export`.
    Export(TenantExport),
    /// `tenant delete`.
    Delete(TenantDelete),
}

/// The options of `tenant export`. Fields: U24b.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantExport {}

/// The options of `tenant delete`. Fields: U24b.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantDelete {}

/// Parses the arguments after `tenant`.
///
/// # Errors
///
/// [`UsageError`] for anything else.
#[expect(clippy::todo, reason = "stub: U24b")]
pub fn parse(_args: &[String]) -> Result<TenantCommand, UsageError> {
    todo!()
}

/// Runs `command`.
#[expect(clippy::todo, reason = "stub: U24b")]
pub async fn run(_env: Env, _command: TenantCommand) -> Exit {
    todo!()
}
