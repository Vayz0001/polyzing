//! The backups component: `VACUUM INTO` daily at `POLYZING_BACKUP_AT`, keeping
//! `POLYZING_BACKUP_KEEP` (A §10.5).
//!
//! Stub: U25b fills `start` and sets [`BUILT`]. Frozen by U00b3: the signature of `start` and
//! `BUILT`.

use super::{Component, StartCtx, StartError};
use crate::config::backup::BackupConfig;

/// Whether this component is built: `run_with` starts it only while true. U25b sets it when it
/// fills `start`.
pub const BUILT: bool = false;

/// Starts this component.
///
/// # Errors
///
/// [`StartError`] when it cannot start.
#[expect(clippy::todo, reason = "stub: U25b")]
pub async fn start(_ctx: &StartCtx, _cfg: &BackupConfig) -> Result<Component, StartError> {
    todo!()
}
