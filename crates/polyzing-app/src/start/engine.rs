//! The engine component: runs `Engine::run` as a task, its stop trigger draining the lanes.
//!
//! Stub: U25a fills `start`. Frozen by U00b3: the signature of `start`.

use polyzing_engine::engine::Engine;

use super::{Component, StartCtx, StartError};

/// Starts the engine made with `ctx.engine`, as one task.
///
/// # Errors
///
/// [`StartError`] when the engine cannot start.
#[expect(clippy::todo, reason = "stub: U25a")]
pub async fn start(_ctx: &StartCtx, _engine: Engine) -> Result<Component, StartError> {
    todo!()
}
