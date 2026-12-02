//! The lifecycle component: new markets, closures and resolution stages (A §3.4, milestone 2).
//!
//! It wires [`Lifecycle`] to what the sources component shares: lifecycle becomes the
//! catalogue's listener and reads the CLOB lifecycle hints and the chain's finalized resolutions,
//! and the engine's source interest says when lifecycle events are needed (A §3.12).
//!
//! The `/v2/resolutions` poller needs a Data API client, which [`SourceLinks`] does not share,
//! so it does not run here yet: resolution stages come from chain resolutions only.
//!
//! Frozen by U00b3: the signature of `start` and `BUILT`.

use std::sync::Arc;

use polyzing_sources::lifecycle::{Lifecycle, LifecycleDeps};

use super::sources::SourceLinks;
use super::{Component, ComponentName, StartCtx, StartError, Task};
use crate::config::sources::SourcesConfig;

/// Whether this component is built: `run_with` starts it only while true. It needs the sources
/// component, so it is built only once `sources` is.
pub const BUILT: bool = super::sources::BUILT;

/// Starts this component with what the sources component shares (`links`, returned by
/// `sources::start`).
///
/// # Errors
///
/// Never: lifecycle works in its task, which ends only with its stop signal or the engine. The
/// signature leaves room for a start step that can fail.
pub async fn start(
    ctx: &StartCtx,
    _cfg: &SourcesConfig,
    links: &SourceLinks,
) -> Result<Component, StartError> {
    let (mut component, stop) = Component::new(ComponentName::Lifecycle);
    let lifecycle = Lifecycle::new(LifecycleDeps {
        catalogue: links.catalogue.clone(),
        tokens: links.tokens.clone(),
        facts: Arc::new(ctx.engine.clone()),
        clock: Arc::clone(&ctx.clock),
        interest: ctx.engine.source_interest(),
    });
    let hints = links.market_hints.subscribe();
    let resolutions = links.chain_resolutions.subscribe();
    let handle = tokio::spawn(async move {
        lifecycle.run(stop, hints, resolutions).await;
        Ok(())
    });
    component.tasks.push(Task {
        name: "lifecycle",
        handle,
    });
    Ok(component)
}
