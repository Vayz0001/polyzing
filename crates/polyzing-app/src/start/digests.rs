//! The digests component: the digest closer, closing clock-aligned windows after re-checking mutes
//! and quiet hours (A §7.7).
//!
//! Frozen by U00b3: the signature of `start` and `BUILT`.

use std::sync::Arc;

use polyzing_delivery::actor::{DeliveryFatal, Wakes};
use polyzing_delivery::digest::{CloserDeps, run_closer};

use super::{Component, ComponentName, StartCtx, StartError, Task, TaskError};

/// Whether this component is built: `run_with` starts it only while true.
pub const BUILT: bool = true;

/// Starts the digest closer. It wakes on every commit, which may open a window, and on queue
/// changes; a window that was due while the process was down closes on its first look, and one
/// closed before a crash is not closed again: its digest row is already queued for the actors.
///
/// # Errors
///
/// Never: the closer reads the store in its task, which reports a fatal storage failure as its
/// end.
pub async fn start(ctx: &StartCtx) -> Result<Component, StartError> {
    let (mut component, stop) = Component::new(ComponentName::Digests);
    let deps = CloserDeps {
        store: ctx.store.clone(),
        clock: Arc::clone(&ctx.clock),
        wakes: Wakes {
            commits: ctx.store.writer().high_water(),
            queue: ctx.store.queue_changes().subscribe(),
        },
    };
    let handle = tokio::spawn(async move {
        run_closer(deps, stop)
            .await
            .map_err(|DeliveryFatal(error)| TaskError::Fatal(error))
    });
    component.tasks.push(Task {
        name: "digest closer",
        handle,
    });
    Ok(component)
}
