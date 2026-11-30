//! `polyzing config check`: prints `Config::redacted` (A §14).
//!
//! Stub: U25b. Frozen by U00b3: the signatures below.

use polyzing_app::config::Env;

use crate::cli::Exit;

/// Prints the configuration, secrets redacted; exits 1 naming the first invalid variable.
#[expect(clippy::todo, reason = "stub: U25b")]
pub async fn check(_env: Env) -> Exit {
    todo!()
}
