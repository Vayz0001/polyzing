//! `polyzing record`: records live public data through the normal wiring as development fixtures,
//! within the 25% budgets (milestone 2).
//!
//! Stub: U45. Frozen by U00b3: the signatures below.

use polyzing_app::config::Env;

use crate::cli::{Exit, UsageError};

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
