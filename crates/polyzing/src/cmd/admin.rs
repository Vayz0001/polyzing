//! `polyzing admin set-password` (from stdin) and `polyzing admin setup-url` (to this terminal
//! only) (A §9).
//!
//! Stub: U25b. Frozen by U00b3: the signatures below.

use polyzing_app::config::Env;

use crate::cli::Exit;

/// Sets the Owner's password, read from stdin.
#[expect(clippy::todo, reason = "stub: U25b")]
pub async fn set_password(_env: Env) -> Exit {
    todo!()
}

/// Prints `<PUBLIC_URL or http://127.0.0.1:18080>/setup?token=...` to stdout only.
#[expect(clippy::todo, reason = "stub: U25b")]
pub async fn setup_url(_env: Env) -> Exit {
    todo!()
}
