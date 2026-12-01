//! The engine component: runs `Engine::run` as a task, its stop trigger draining the lanes.
//!
//! Frozen by U00b3: the signature of `start`.

use std::sync::Arc;

use polyzing_engine::engine::{Engine, EngineDeps, EngineError};

use super::{Component, ComponentName, StartCtx, StartError, Task, TaskError};

/// Starts the engine made with `ctx.engine`, as one task. At start the engine activates every
/// tenant's rules and rebuilds its flood state from the store (A §6.5), so the first-boot tenant
/// exists before this runs.
///
/// # Errors
///
/// Never: the engine reports failures as its task's end. The signature leaves room for a start
/// step that can fail.
pub async fn start(ctx: &StartCtx, engine: Engine) -> Result<Component, StartError> {
    let (mut component, stop) = Component::new(ComponentName::Engine);
    let deps = EngineDeps {
        store: ctx.store.clone(),
        clock: Arc::clone(&ctx.clock),
        entitlements: Arc::clone(&ctx.entitlements),
        stop,
    };
    let handle = tokio::spawn(async move {
        engine.run(deps).await.map_err(|error| match error {
            EngineError::Fatal(error) => TaskError::Fatal(error),
            error @ EngineError::Failed(_) => TaskError::Failed(Box::new(error)),
        })
    });
    component.tasks.push(Task {
        name: "engine",
        handle,
    });
    Ok(component)
}
