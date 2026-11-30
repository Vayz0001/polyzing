//! `polyzing serve`: `run(cfg)` until shutdown; exit 75 after a fatal storage error (A §14).
//!
//! Stub: U25a. Frozen by U00b3: the signatures below.

use polyzing_app::config::Env;

use crate::cli::Exit;

/// Runs the app until SIGINT or SIGTERM.
#[expect(clippy::todo, reason = "stub: U25a")]
pub async fn run(_env: Env) -> Exit {
    todo!()
}
