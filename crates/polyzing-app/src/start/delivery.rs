//! The delivery component: one actor per active destination (U15b), with every contributed sender;
//! started after every sender contribution.
//!
//! Frozen by U00b3: the signature of `start`.

use std::sync::Arc;

use polyzing_delivery::actor::{ActorDeps, DeliveryFatal, Wakes, run_actors};
use polyzing_delivery::registry::SenderRegistry;

use super::{Component, ComponentName, StartCtx, StartError, Task, TaskError};

/// Starts delivery actors for every active destination, after `release_all_leases`: `run_with`
/// releases the last run's leases before it calls this, so rows a killed process was sending are
/// due at once rather than after their lease (A §7.2).
///
/// Actors wake on every commit and on queue changes without a commit (a closed digest, a
/// replay), and report disabled destinations and expired rows through the engine.
///
/// # Errors
///
/// Never: the actors read destinations in their task, which reports failures as its end.
pub async fn start(ctx: &StartCtx, senders: SenderRegistry) -> Result<Component, StartError> {
    let (mut component, stop) = Component::new(ComponentName::Delivery);
    let deps = ActorDeps {
        store: ctx.store.clone(),
        clock: Arc::clone(&ctx.clock),
        senders,
        facts: Arc::new(ctx.engine.clone()),
        engine: Arc::new(ctx.engine.clone()),
        wakes: Wakes {
            commits: ctx.store.writer().high_water(),
            queue: ctx.store.queue_changes().subscribe(),
        },
    };
    let handle = tokio::spawn(async move {
        run_actors(deps, stop)
            .await
            .map_err(|DeliveryFatal(error)| TaskError::Fatal(error))
    });
    component.tasks.push(Task {
        name: "actors",
        handle,
    });
    Ok(component)
}
