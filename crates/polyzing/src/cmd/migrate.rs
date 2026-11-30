//! `polyzing migrate [--check]`: a backup, then pending migrations; `--check` lists them and
//! ignores zero-byte stubs (A §10.3).
//!
//! Stub: U25b. Frozen by U00b3: the signatures below.

use polyzing_app::config::Env;

use crate::cli::{Exit, MigrateMode};

/// Applies or lists pending migrations.
#[expect(clippy::todo, reason = "stub: U25b")]
pub async fn run(_env: Env, _mode: MigrateMode) -> Exit {
    todo!()
}
