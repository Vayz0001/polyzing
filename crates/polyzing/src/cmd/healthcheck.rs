//! `polyzing healthcheck`: a loopback GET of `/healthz` with a 2 s timeout, for the image
//! `HEALTHCHECK` (A §14).
//!
//! Stub: U25b. Frozen by U00b3: the signatures below.

use polyzing_app::config::Env;

use crate::cli::Exit;

/// Exits 0 when the local server answers, 1 otherwise.
#[expect(clippy::todo, reason = "stub: U25b")]
pub async fn run(_env: Env) -> Exit {
    todo!()
}
