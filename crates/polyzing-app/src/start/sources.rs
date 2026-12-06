//! The sources component: the token resolver, the Gamma catalogue, the CLOB lifecycle socket and
//! the health monitor under the demand-driven controller (`crate::interest`); provides the
//! `health`, `market_search` and `enrich` web parts and the [`SourceLinks`] lifecycle (U36)
//! reads (A §3, milestone 2).
//!
//! One HTTP client, one budget and one socket connector serve every part, so the 25% budgets
//! hold per process (A §3.10). The token resolver is the ingest [`EnrichHook`] and lifecycle's
//! resolver; it calls the Data API only when a connector event names a market or a market needs
//! resolving. Market search is the catalogue, and a search is demand for it.
//!
//! Tasks: `controller` starts and stops the parts on demand, and on stop halts the catalogue and
//! closes every socket before it ends; `health` is the monitor. Neither ends before its stop
//! signal, so an engine that stops first during shutdown is not taken for a failed task.
//!
//! **Not started here yet (U45b).** The chain task (`polyzing_sources::chain::pipeline`) with its
//! positions ledger, the reconciler and the failover poller start here once the chain source is
//! approved: from `SourcesConfig::providers` and `::contracts`, with this module's token
//! resolver as their market resolver, `SourceLinks::chain_resolutions` as the chain's resolution
//! sender, `HealthDeps::chain` and `::reconciler` filled from their watches, the position
//! tracker's health link attached to `ChainTask::health`, and the `wallet_status` web part from
//! its wallet board. Until then those parts are `crate::interest::NOT_WIRED`, which health shows
//! down, "not available in this build", while a rule needs them. Book shards wait for the engine to share per-rule-version detector registrations; the
//! market-state task runs only its lifecycle socket meanwhile.
//!
//! Frozen by U00b3: the signature of `start`, the name `SourceLinks` and `BUILT`; by U2C: the
//! fields of `SourceLinks`, which lifecycle (U36) reads. `SourceLinks::resolution_polls` was
//! added by U45c with the owner's approval (2026-12-06), so health reads the resolutions poller.

use std::collections::BTreeMap;
use std::sync::Arc;

use polyzing_core::seams::{EdgeSink, FactSink};
use polyzing_net::budget::{
    Budget, CLOB_BOOKS, DATA_API, DATA_API_POSITIONS, DATA_API_TRADES, GAMMA_MARKETS,
};
use polyzing_net::http::{ClientKind, HttpClient};
use polyzing_net::ws::WsConnector;
use polyzing_sources::chain::ChainResolution;
use polyzing_sources::clob::MarketHint;
use polyzing_sources::clob::market_state::{MarketState, MarketStateDeps};
use polyzing_sources::clob::resnapshot::Resnapshots;
use polyzing_sources::data_api::client::DataApiClient;
use polyzing_sources::data_api::resolutions::Polls;
use polyzing_sources::data_api::tokens::TokenResolver;
use polyzing_sources::gamma::catalogue::Catalogue;
use polyzing_sources::gamma::client::GammaClient;
use polyzing_sources::health::{self, HealthDeps};
use polyzing_store::error::BackendError;
use tokio::sync::{broadcast, watch};

use super::{Component, ComponentName, StartCtx, StartError, Task, TaskError, WebParts};
use crate::config::sources::SourcesConfig;
use crate::interest::{Controller, ControllerDeps};

/// Whether this component is built: `run_with` starts it only while true.
pub const BUILT: bool = true;

/// The lifecycle hints a slow receiver may fall behind by before it is told it missed some.
const HINTS: usize = 1_024;

/// The chain resolutions a slow receiver may fall behind by.
const RESOLUTIONS: usize = 1_024;

/// What the sources component shares with the lifecycle component (U36): the token resolver, the
/// market catalogue, the CLOB lifecycle socket's hints and the chain's finalized resolutions, so
/// lifecycle never builds a second copy. It lives here rather than in `polyzing_core::seams`
/// because its fields are polyzing-sources types.
///
/// Hints and resolutions are broadcast: a receiver that falls behind misses some and is told so,
/// which costs nothing that `/v2/resolutions` and Gamma's `createdAt` poll do not recover
/// (A §3.2).
#[derive(Clone, Debug)]
pub struct SourceLinks {
    /// The token resolver (U30), shared with the chain task, the pollers and ingest.
    pub tokens: TokenResolver,
    /// The Gamma market catalogue (U30).
    pub catalogue: Catalogue,
    /// New-market and resolution hints from the CLOB lifecycle socket (U35); subscribe for a
    /// receiver.
    pub market_hints: broadcast::Sender<MarketHint>,
    /// Condition resolutions the chain task saw on S4, once finalized (U31); subscribe for a
    /// receiver.
    pub chain_resolutions: broadcast::Sender<ChainResolution>,
    /// Where the `/v2/resolutions` poller lifecycle runs reports its polls
    /// (`ResolutionsPoller::with_polls`); the controller reads them for health.
    pub resolution_polls: watch::Sender<Polls>,
}

/// `what` failed to start with `error`.
fn failed(what: &str, error: impl std::fmt::Display) -> StartError {
    StartError::Component {
        name: ComponentName::Sources,
        source: format!("{what}: {error}").into(),
    }
}

/// Starts this component, and returns the links `run_with` hands to `lifecycle::start`.
///
/// # Errors
///
/// [`StartError::Component`] when a client cannot be built: no TLS provider, or a URL the
/// clients refuse.
pub async fn start(
    ctx: &StartCtx,
    cfg: &SourcesConfig,
) -> Result<(Component, SourceLinks), StartError> {
    let (mut component, stop) = Component::new(ComponentName::Sources);
    let clock = Arc::clone(&ctx.clock);
    let families = [
        DATA_API,
        DATA_API_TRADES,
        DATA_API_POSITIONS,
        GAMMA_MARKETS,
        CLOB_BOOKS,
    ];
    let budget = Arc::new(
        Budget::new(Arc::clone(&clock), families).map_err(|error| failed("the budget", error))?,
    );
    let http = HttpClient::new(ClientKind::Polymarket, Arc::clone(&clock))
        .map_err(|error| failed("the HTTP client", error))?;
    let connector = WsConnector::new(Arc::clone(&clock))
        .map_err(|error| failed("the socket connector", error))?;
    let api = DataApiClient::new(
        http.clone(),
        cfg.data_api_url.clone(),
        Arc::clone(&budget),
        Arc::clone(&clock),
    )
    .map_err(|error| failed("the Data API client", error))?;
    let gamma = GammaClient::new(
        http.clone(),
        cfg.gamma_url.clone(),
        Arc::clone(&budget),
        Arc::clone(&clock),
    )
    .map_err(|error| failed("the Gamma client", error))?;
    let resnapshots = Resnapshots::new(http, cfg.clob_url.clone(), budget, Arc::clone(&clock))
        .map_err(|error| failed("the CLOB client", error))?;

    let store = Arc::new(ctx.store.clone());
    let facts: Arc<dyn FactSink> = Arc::new(ctx.engine.clone());
    let edges: Arc<dyn EdgeSink> = Arc::new(ctx.engine.clone());
    let tokens = TokenResolver::new(api, Arc::clone(&store), Arc::clone(&clock));
    let catalogue = Catalogue::new(
        gamma,
        tokens.clone(),
        Arc::clone(&facts),
        Arc::clone(&clock),
    );
    let (market_hints, _) = broadcast::channel(HINTS);
    let (chain_resolutions, _) = broadcast::channel(RESOLUTIONS);
    let market_state = MarketState::new(MarketStateDeps {
        clock: Arc::clone(&clock),
        connector: Arc::new(connector),
        ws_url: cfg.clob_ws_url.clone(),
        resnapshots,
        edges,
        hints: market_hints.clone(),
    });

    let interest = ctx.engine.source_interest();
    let (effective, wanted) = watch::channel(Arc::clone(&interest.borrow()));
    let (reports, readings) = watch::channel(BTreeMap::new());
    let monitor = health::spawn(
        HealthDeps {
            clock: Arc::clone(&clock),
            store,
            facts,
            interest: wanted,
            off: cfg.off.clone(),
            chain: None,
            reconciler: None,
            reports: readings,
        },
        stop.clone(),
    );
    let (resolution_polls, polls) = watch::channel(Polls::default());
    let controller = Controller::new(ControllerDeps {
        clock,
        catalogue: catalogue.clone(),
        market_state,
        off: cfg.off.clone(),
        effective,
        reports,
    })
    .with_resolutions(polls);
    let controlling = stop.clone();
    component.tasks.push(Task {
        name: "controller",
        handle: tokio::spawn(async move {
            controller.run(interest, controlling).await;
            Ok(())
        }),
    });
    let checks = monitor.task;
    component.tasks.push(Task {
        name: "health",
        handle: tokio::spawn(async move {
            // The monitor also ends once the engine has stopped; the task waits for its turn.
            match checks.await {
                Ok(()) => {
                    stop.stopped().await;
                    Ok(())
                }
                Err(error) => Err(TaskError::Failed(BackendError::from(error))),
            }
        }),
    });
    component.web = WebParts {
        health: Some(Arc::new(monitor.board)),
        market_search: Some(Arc::new(catalogue.clone())),
        enrich: Some(Arc::new(tokens.clone())),
        ..WebParts::default()
    };
    let links = SourceLinks {
        tokens,
        catalogue,
        market_hints,
        chain_resolutions,
        resolution_polls,
    };
    Ok((component, links))
}
