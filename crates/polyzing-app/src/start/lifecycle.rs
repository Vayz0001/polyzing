//! The lifecycle component: new markets, closures and resolution stages (A §3.4, milestone 2).
//!
//! It wires [`Lifecycle`] to what the sources component shares: lifecycle becomes the
//! catalogue's listener and reads the CLOB lifecycle hints and the chain's finalized resolutions,
//! and the `/v2/resolutions` poller asks through the token resolver's Data API client, so it
//! shares that client's connections. The engine's source interest says when lifecycle events
//! are needed and which markets are watched (A §3.12). The poller reports its polls on
//! `SourceLinks::resolution_polls`, which health reads through the sources controller.
//!
//! Frozen by U00b3: the signature of `start` and `BUILT`.

use std::sync::Arc;

use polyzing_core::seams::SourcePart;
use polyzing_sources::data_api::resolutions::ResolutionsPoller;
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
/// Never: lifecycle and the poller work in their tasks, which end only with the stop signal or
/// the engine. The signature leaves room for a start step that can fail.
pub async fn start(
    ctx: &StartCtx,
    cfg: &SourcesConfig,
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
    // `POLYZING_SOURCES` without `resolutions` switches the poller off.
    let poller = (!cfg.off.contains(&SourcePart::Resolutions)).then(|| {
        ResolutionsPoller::new(links.tokens.api().clone(), lifecycle.clone())
            .with_polls(links.resolution_polls.clone())
    });
    let hints = links.market_hints.subscribe();
    let resolutions = links.chain_resolutions.subscribe();
    let polling = stop.clone();
    let handle = tokio::spawn(async move {
        lifecycle.run(stop, hints, resolutions).await;
        Ok(())
    });
    component.tasks.push(Task {
        name: "lifecycle",
        handle,
    });
    if let Some(poller) = poller {
        let handle = tokio::spawn(async move {
            poller.run(polling).await;
            Ok(())
        });
        component.tasks.push(Task {
            name: "resolutions",
            handle,
        });
    }
    Ok(component)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use polyzing_core::clock::{Clock, UtcMillis};
    use polyzing_core::entitlements::{ConfigEntitlements, Limits};
    use polyzing_engine::engine::Engine;
    use polyzing_net::budget::{
        Budget, DATA_API, DATA_API_POSITIONS, DATA_API_TRADES, GAMMA_MARKETS,
    };
    use polyzing_net::http::{ClientKind, HttpClient};
    use polyzing_sources::data_api::client::DataApiClient;
    use polyzing_sources::data_api::resolutions::Polls;
    use polyzing_sources::data_api::tokens::TokenResolver;
    use polyzing_sources::gamma::catalogue::Catalogue;
    use polyzing_sources::gamma::client::GammaClient;
    use polyzing_store_sqlite::store::SqliteStore;
    use polyzing_testkit::clock::ManualClock;
    use polyzing_testkit::tempdir::TempDir;
    use secrecy::SecretBox;
    use tokio::sync::{broadcast, watch};
    use url::Url;

    use super::*;
    use crate::start::SubKeys;

    /// No request is sent: the engine's interest watches no market, and nothing is hinted.
    const UNREACHABLE: &str = "http://127.0.0.1:9";

    #[tokio::test]
    async fn start_runs_lifecycle_and_the_resolutions_poller_until_stopped() {
        let clock: Arc<dyn Clock> =
            Arc::new(ManualClock::new(UtcMillis::from_millis(1_796_181_499_946)));
        let dir = TempDir::new().unwrap();
        let store = SqliteStore::open(&dir.path().join("polyzing.db"), Arc::clone(&clock))
            .await
            .unwrap();
        let (_engine, handle) = Engine::new();
        let ctx = StartCtx {
            store: store.clone(),
            clock: Arc::clone(&clock),
            entitlements: Arc::new(ConfigEntitlements::new(Limits::default())),
            engine: handle.clone(),
            keys: Arc::new(SubKeys {
                aead: SecretBox::new(Box::new([1; 32])),
                api_key_pepper: SecretBox::new(Box::new([2; 32])),
            }),
            public_url: None,
        };
        let families = [DATA_API, DATA_API_TRADES, DATA_API_POSITIONS, GAMMA_MARKETS];
        let budget = Arc::new(Budget::new(Arc::clone(&clock), families).unwrap());
        let http = HttpClient::new(ClientKind::Polymarket, Arc::clone(&clock)).unwrap();
        let origin = Url::parse(UNREACHABLE).unwrap();
        let api = DataApiClient::new(
            http.clone(),
            origin.clone(),
            Arc::clone(&budget),
            Arc::clone(&clock),
        )
        .unwrap();
        let tokens = TokenResolver::new(api, Arc::new(store), Arc::clone(&clock));
        let gamma = GammaClient::new(http, origin, budget, Arc::clone(&clock)).unwrap();
        let catalogue = Catalogue::new(gamma, tokens.clone(), Arc::new(handle), Arc::clone(&clock));
        let links = SourceLinks {
            tokens,
            catalogue,
            market_hints: broadcast::channel(4).0,
            chain_resolutions: broadcast::channel(4).0,
            resolution_polls: watch::channel(Polls::default()).0,
        };

        let component = start(
            &ctx,
            &SourcesConfig::from_env(&crate::config::Env::default()).unwrap(),
            &links,
        )
        .await
        .unwrap();
        let names: Vec<&str> = component.tasks.iter().map(|task| task.name).collect();
        assert_eq!(names, ["lifecycle", "resolutions"]);
        assert_eq!(links.market_hints.receiver_count(), 1);
        assert_eq!(links.chain_resolutions.receiver_count(), 1);
        component.stop.stop();
        for task in component.tasks {
            tokio::time::timeout(Duration::from_secs(30), task.handle)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        }
    }
}
