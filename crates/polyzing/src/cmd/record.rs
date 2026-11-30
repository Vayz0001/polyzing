//! `polyzing record`: records live public data through the normal wiring as development fixtures,
//! within the 25% budgets (milestone 2).
//!
//! Stub: U45 fills it and sets [`BUILT`]. Frozen by U00b3: the signatures below and `BUILT`.

use polyzing_app::config::Env;

use crate::cli::{Exit, UsageError};

/// Whether `record` is built: until then the command line refuses it as not built rather than
/// running a stub. U45 sets it when it fills this module.
pub const BUILT: bool = false;

/// The options of `record`. Fields: U45.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordArgs {}

/// Parses the arguments after `record`.
///
/// # Errors
///
/// [`UsageError`] for anything else.
#[expect(clippy::todo, reason = "stub: U45")]
pub fn parse(_args: &[String]) -> Result<RecordArgs, UsageError> {
    todo!()
}

/// Records until stopped.
#[expect(clippy::todo, reason = "stub: U45")]
pub async fn run(_env: Env, _args: RecordArgs) -> Exit {
    todo!()
}
