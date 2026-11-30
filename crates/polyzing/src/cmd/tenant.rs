//! `polyzing tenant export|delete`: an allowlisted export, secrets masked, and deletion with the
//! pruner's last-reference rule (A §10.7, milestone 3).
//!
//! Stub: U24b. Frozen by U00b3: the signatures below.

use polyzing_app::config::Env;

use crate::cli::{Exit, UsageError};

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
