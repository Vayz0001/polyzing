//! The sources component: the token resolver, the Gamma catalogue, the CLOB book shards and
//! lifecycle socket and the health monitor under the demand-driven controller
//! (`crate::interest`); provides the `health`, `market_search` and `enrich` web parts and the
//! [`SourceLinks`] lifecycle (U36) reads (A §3, milestone 2).
//!
//! One HTTP client, one budget and one socket connector serve every part, so the 25% budgets
//! hold per process (A §3.10). The token resolver is the ingest [`EnrichHook`] and lifecycle's
//! resolver; it calls the Data API only when a connector event names a market or a market needs
//! resolving. Market search is the catalogue, and a search is demand for it.
//!
//! The chain task (A §3.3) runs on `SourcesConfig::providers` and `::contracts`, with the token
//! resolver as its market resolver, the position tracker as its ledger (the tracker's health link
//! attached to the task's health, so its audits start) and `SourceLinks::chain_resolutions` as
//! its resolution sender. The reconciler asks it for receipts, and the failover poller watches
//! its health (A §3.8). All three follow the interest by themselves: the controller hands each
//! the rules' interest less what `POLYZING_SOURCES` switched off (`crate::interest::served`), so
//! with no rule that needs them nothing connects or reads. The failover poller runs only while
//! its interest holds S1 or a followed wallet: it counts the chain as quiet from its start, so it
//! starts with the demand rather than with the app. The health monitor reads the chain
//! task's and the reconciler's watches, and the `wallet_status` web part the tracker's wallet
//! board. The market-state task's book shards follow the detector registrations the engine
//! shares in its interest, each checked against its tenant's limits from `StartCtx::entitlements`;
//! with no detector rule no shard opens.
//!
//! Tasks: `controller` starts and stops the parts on demand, and on stop halts the catalogue and
//! closes every socket before it ends; `health` is the monitor; `chain`, `reconciler` and
//! `failover` are those parts, `failover` starting and stopping its poller as demand comes and
//! goes. None ends before its stop signal, so an engine that stops first
//! during shutdown is not taken for a failed task.
//!
//! **Shutdown order.** `run_with` stops the engine before this component, and the engine drains
//! its lanes first, so everything already sent to it is committed. Then this component's stop
//! signal ends every task at once: the failover poller and the reconciler at their next await,
//! the chain task with its jobs, which closes its provider sockets, and the controller once it
//! has halted the catalogue and closed the CLOB sockets. A chain fact sent after the engine
//! stopped is not lost: the chain cursor only moves with a committed finality step, so the next
//! start backfills and sweeps from there.
//!
//! Frozen by U00b3: the signature of `start`, the name `SourceLinks` and `BUILT`; by U2C: the
//! fields of `SourceLinks`, which lifecycle (U36) reads. `SourceLinks::resolution_polls` was
//! added by U45c with the owner's approval (2026-12-06), so health reads the resolutions poller.

use std::collections::BTreeMap;
use std::num::NonZeroUsize;
use std::sync::Arc;

use polyzing_core::clock::Clock;
use polyzing_core::rules::interest::{SourceInterest, SourcePart as Need};
use polyzing_core::seams::{EdgeSink, FactSink, SourcePart, StopSignal, stop_signal};
use polyzing_net::budget::{
    Budget, CLOB_BOOKS, DATA_API, DATA_API_POSITIONS, DATA_API_TRADES, GAMMA_MARKETS,
};
use polyzing_net::http::{ClientKind, HttpClient};
use polyzing_net::ws::WsConnector;
use polyzing_sources::chain::ChainResolution;
use polyzing_sources::chain::pipeline::{self, ChainDeps, ChainError, ChainStats};
use polyzing_sources::chain::provider::Provider;
use polyzing_sources::clob::MarketHint;
use polyzing_sources::clob::market_state::{MarketState, MarketStateDeps};
use polyzing_sources::clob::resnapshot::Resnapshots;
use polyzing_sources::data_api::MarketResolver;
use polyzing_sources::data_api::client::{DataApiClient, PageLimit};
use polyzing_sources::data_api::failover::{self, FailoverDeps};
use polyzing_sources::data_api::feeds::{LegBuilder, TradePages};
use polyzing_sources::data_api::reconcile::{self, ReconcileDeps, ReconcileStats};
use polyzing_sources::data_api::resolutions::Polls;
use polyzing_sources::data_api::tokens::TokenResolver;
use polyzing_sources::gamma::catalogue::Catalogue;
use polyzing_sources::gamma::client::GammaClient;
use polyzing_sources::health::{self, ChainWatches, HealthDeps, TrackedWallets};
use polyzing_sources::positions::tracker::{PositionTracker, WalletBoard};
use polyzing_store::error::BackendError;
use polyzing_store_sqlite::store::SqliteStore;
use tokio::sync::{broadcast, watch};
use tokio::task::{JoinError, JoinHandle};

use super::{Component, ComponentName, StartCtx, StartError, Task, TaskError, WebParts};
use crate::config::sources::SourcesConfig;
use crate::interest::{
    CHAIN_TASK, Controller, ControllerDeps, FAILOVER, RECONCILER, Served, served, still_served,
    switched_off,
};

/// Whether this component is built: `run_with` starts it only while true.
pub const BUILT: bool = true;

/// The lifecycle hints a slow receiver may fall behind by before it is told it missed some.
const HINTS: usize = 1_024;

/// The chain resolutions a slow receiver may fall behind by.
const RESOLUTIONS: usize = 1_024;

/// The heads and logs the chain feed holds for the chain task: minutes of S1 at about 11 logs a
/// second, so a slow engine marks a gap only after a long stall (A §3.9).
const FEED_CAPACITY: NonZeroUsize = NonZeroUsize::MIN.saturating_add(4_095);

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

/// What the chain parts share with the rest of the component.
struct Shared {
    clock: Arc<dyn Clock>,
    store: Arc<SqliteStore>,
    facts: Arc<dyn FactSink>,
    /// The Data API client: the tracker's OPEN positions, and the trade feeds.
    api: DataApiClient,
    /// The token resolver.
    resolver: Arc<dyn MarketResolver>,
}

/// The running chain task, reconciler and failover poller, and what the rest of the component
/// reads of them.
struct ChainParts {
    watches: ChainWatches,
    reconciler: watch::Receiver<ReconcileStats>,
    wallets: WalletBoard,
    served: Vec<Served>,
    tasks: Vec<Task>,
}

/// Starts the chain task, the reconciler and the failover poller on `cfg`'s providers and
/// contracts, each following what it serves of `interest` (see the module doc).
fn start_chain(
    shared: Shared,
    cfg: &SourcesConfig,
    sockets: &Arc<WsConnector>,
    resolutions: broadcast::Sender<ChainResolution>,
    interest: &Arc<SourceInterest>,
    stop: &StopSignal,
) -> Result<ChainParts, StartError> {
    let Shared {
        clock,
        store,
        facts,
        api,
        resolver,
    } = shared;
    let providers = cfg
        .providers
        .iter()
        .map(|config| {
            Provider::new(config.clone(), Arc::clone(&clock), Arc::clone(sockets)).map(Arc::new)
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| failed("an RPC provider", error))?;
    let builder = LegBuilder::new(&cfg.contracts, Arc::clone(&resolver))
        .map_err(|error| failed("the contracts", error))?;
    let tracker = PositionTracker::new(cfg.contracts.clone(), Arc::clone(&store), api.clone());
    let link = tracker.health_link();
    let wallets = tracker.wallet_board();
    let follow = |parts: &'static [SourcePart]| {
        let (interest, receiver) = watch::channel(served(interest, parts, &cfg.off));
        (Served { parts, interest }, receiver)
    };
    let (chain_served, chain_interest) = follow(&CHAIN_TASK);
    let (reconciler_served, reconciler_interest) = follow(&RECONCILER);
    let (failover_served, failover_interest) = follow(&FAILOVER);
    let chain = pipeline::spawn(
        ChainDeps {
            clock: Arc::clone(&clock),
            providers,
            registry: cfg.contracts.clone(),
            resolver,
            facts: Arc::clone(&facts),
            store: Arc::clone(&store),
            interest: chain_interest,
            ledger: Box::new(tracker),
            resolutions: Some(resolutions),
            feed_capacity: FEED_CAPACITY,
        },
        stop.clone(),
    );
    // Audits start only once the tracker sees the chain's health.
    if !link.attach(chain.health.clone()) {
        chain.task.abort();
        return Err(failed(
            "the position tracker",
            "its health link was attached already",
        ));
    }
    let feeds: Arc<dyn TradePages> = Arc::new(api);
    let reconciler = reconcile::spawn(
        ReconcileDeps {
            clock: Arc::clone(&clock),
            feeds: Arc::clone(&feeds),
            limit: PageLimit::MAX,
            store: Arc::clone(&store),
            facts: Arc::clone(&facts),
            interest: reconciler_interest,
            builder: builder.clone(),
        },
        &chain,
        stop.clone(),
    );
    // The poller starts with the demand, so the chain counts as quiet from then, and reads
    // nothing while idle.
    let demand = failover_interest.clone();
    let health = chain.health.clone();
    let failover = move |signal| {
        failover::spawn(
            FailoverDeps {
                clock: Arc::clone(&clock),
                health: health.clone(),
                feeds: Arc::clone(&feeds),
                limit: PageLimit::MAX,
                store: Arc::clone(&store),
                facts: Arc::clone(&facts),
                interest: failover_interest.clone(),
                builder: builder.clone(),
            },
            signal,
        )
        .task
    };
    let tasks = vec![
        Task {
            name: "chain",
            handle: chain_task(chain.task, stop.clone()),
        },
        Task {
            name: "reconciler",
            handle: until_stopped(reconciler.task, stop.clone()),
        },
        Task {
            name: "failover",
            handle: on_demand(demand, reads_trades, failover, stop.clone()),
        },
    ];
    Ok(ChainParts {
        watches: ChainWatches {
            health: chain.health,
            stats: chain.stats,
        },
        reconciler: reconciler.stats,
        wallets,
        served: vec![chain_served, reconciler_served, failover_served],
        tasks,
    })
}

/// The chain task as a component task, ending with `stop`. It also ends once the engine has
/// stopped, which during shutdown comes first; it then waits for its turn.
fn chain_task(
    task: JoinHandle<Result<(), ChainError>>,
    stop: StopSignal,
) -> JoinHandle<Result<(), TaskError>> {
    tokio::spawn(async move {
        match task.await {
            Ok(Ok(()) | Err(ChainError::EngineStopped)) => {
                stop.stopped().await;
                Ok(())
            }
            Ok(Err(error)) => Err(TaskError::Failed(Box::new(error))),
            Err(error) => Err(TaskError::Failed(BackendError::from(error))),
        }
    })
}

/// `task`, which ends on stop or once the engine has stopped, as a component task ending with
/// `stop`: during shutdown the engine stops first, and the task then waits for its turn.
fn until_stopped(task: JoinHandle<()>, stop: StopSignal) -> JoinHandle<Result<(), TaskError>> {
    tokio::spawn(async move {
        joined(task.await)?;
        stop.stopped().await;
        Ok(())
    })
}

/// Whether the failover poller has anything to read for `interest`: S1, or a followed wallet.
fn reads_trades(interest: &SourceInterest) -> bool {
    interest.parts.contains(&Need::TakerTrades)
        || (interest.parts.contains(&Need::WalletActivity) && !interest.wallets.is_empty())
}

/// A part that runs only while `interest` holds work for it (`wanted`), as a component task
/// ending with `stop`: `start` starts it, on its own stop signal, when the interest turns to
/// want it, and it is stopped and awaited once the interest no longer does. Its task ends on that
/// signal or once the engine has stopped; then it waits for its turn.
fn on_demand<F>(
    interest: watch::Receiver<Arc<SourceInterest>>,
    wanted: fn(&SourceInterest) -> bool,
    start: F,
    stop: StopSignal,
) -> JoinHandle<Result<(), TaskError>>
where
    F: FnMut(StopSignal) -> JoinHandle<()> + Send + 'static,
{
    tokio::spawn(follow_demand(interest, wanted, start, stop))
}

async fn follow_demand<F>(
    mut interest: watch::Receiver<Arc<SourceInterest>>,
    wanted: fn(&SourceInterest) -> bool,
    mut start: F,
    stop: StopSignal,
) -> Result<(), TaskError>
where
    F: FnMut(StopSignal) -> JoinHandle<()>,
{
    // Once the controller is gone the interest changes no more.
    let mut open = true;
    loop {
        while !wanted(&interest.borrow_and_update()) {
            tokio::select! {
                () = stop.stopped() => return Ok(()),
                changed = interest.changed(), if open => open = changed.is_ok(),
            }
        }
        let (halt, signal) = stop_signal();
        let mut task = start(signal);
        loop {
            tokio::select! {
                () = stop.stopped() => {
                    halt.stop();
                    return joined(task.await);
                }
                ended = &mut task => {
                    joined(ended)?;
                    stop.stopped().await;
                    return Ok(());
                }
                changed = interest.changed(), if open => {
                    open = changed.is_ok();
                    if open && !wanted(&interest.borrow_and_update()) {
                        break;
                    }
                }
            }
        }
        halt.stop();
        joined(task.await)?;
    }
}

/// A joined task's outcome as a component task's.
fn joined(outcome: Result<(), JoinError>) -> Result<(), TaskError> {
    outcome.map_err(|error| TaskError::Failed(BackendError::from(error)))
}

/// Starts this component, and returns the links `run_with` hands to `lifecycle::start`.
///
/// # Errors
///
/// [`StartError::Component`] when a client cannot be built: no TLS provider, a URL the clients
/// refuse, an RPC provider whose budget allows nothing, or a contract registry without an
/// exchange of each protocol.
pub async fn start(
    ctx: &StartCtx,
    cfg: &SourcesConfig,
) -> Result<(Component, SourceLinks), StartError> {
    let (component, links, _) = start_observed(ctx, cfg).await?;
    Ok((component, links))
}

/// As [`start`], also returning the chain task's stats watch, which `RunningApp::chain_stats`
/// hands to test harnesses and operators.
///
/// # Errors
///
/// As [`start`].
pub(crate) async fn start_observed(
    ctx: &StartCtx,
    cfg: &SourcesConfig,
) -> Result<(Component, SourceLinks, watch::Receiver<ChainStats>), StartError> {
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
    let sockets = Arc::new(
        WsConnector::new(Arc::clone(&clock))
            .map_err(|error| failed("the socket connector", error))?,
    );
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
    let tokens = TokenResolver::new(api.clone(), Arc::clone(&store), Arc::clone(&clock));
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
        connector: Arc::clone(&sockets),
        ws_url: cfg.clob_ws_url.clone(),
        resnapshots,
        edges,
        hints: market_hints.clone(),
    });

    let interest = ctx.engine.source_interest();
    catalogue.watch_markets(interest.clone());
    let initial = Arc::clone(&interest.borrow());
    let chain = start_chain(
        Shared {
            clock: Arc::clone(&clock),
            store: Arc::clone(&store),
            facts: Arc::clone(&facts),
            api,
            resolver: Arc::new(tokens.clone()),
        },
        cfg,
        &sockets,
        chain_resolutions.clone(),
        &initial,
        &stop,
    )?;
    let chain_stats = chain.watches.stats.clone();
    let (effective, wanted) = watch::channel(still_served(&initial, &cfg.off));
    let (reports, readings) = watch::channel(BTreeMap::new());
    let monitor = health::spawn(
        HealthDeps {
            clock: Arc::clone(&clock),
            store: Arc::clone(&store),
            facts,
            interest: wanted,
            off: switched_off(&cfg.off),
            chain: Some(chain.watches),
            reconciler: Some(chain.reconciler),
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
    .with_resolutions(polls)
    .with_served(chain.served)
    .with_entitlements(Arc::clone(&ctx.entitlements));
    let controlling = stop.clone();
    component.tasks.push(Task {
        name: "controller",
        handle: tokio::spawn(async move {
            controller.run(interest, controlling).await;
            Ok(())
        }),
    });
    component.tasks.push(Task {
        name: "health",
        handle: until_stopped(monitor.task, stop),
    });
    component.tasks.extend(chain.tasks);
    component.web = WebParts {
        health: Some(Arc::new(monitor.board)),
        market_search: Some(Arc::new(catalogue.clone())),
        enrich: Some(Arc::new(tokens.clone())),
        wallet_status: Some(Arc::new(TrackedWallets::new(chain.wallets, store))),
        ..WebParts::default()
    };
    let links = SourceLinks {
        tokens,
        catalogue,
        market_hints,
        chain_resolutions,
        resolution_polls,
    };
    Ok((component, links, chain_stats))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use polyzing_sources::chain::failover::FeedError;
    use tokio::sync::mpsc;

    use super::*;

    fn interest(needs: &[Need]) -> Arc<SourceInterest> {
        Arc::new(SourceInterest {
            parts: needs.iter().copied().collect(),
            ..SourceInterest::default()
        })
    }

    /// The longest a unit test waits for what it awaits, in real time, so a regression fails
    /// rather than hangs.
    const HANG: Duration = Duration::from_secs(10);

    /// `future`'s output, or a failure naming `what` after [`HANG`].
    async fn within<F: Future>(what: &str, future: F) -> F::Output {
        let outcome = tokio::time::timeout(HANG, future).await;
        assert!(outcome.is_ok(), "{what}: nothing within {HANG:?}");
        outcome.unwrap()
    }

    fn takers(interest: &SourceInterest) -> bool {
        interest.parts.contains(&Need::TakerTrades)
    }

    /// Lets every other task on this single-threaded runtime run until `done` is set, and for a
    /// while after.
    async fn settle(done: &AtomicBool) {
        for _ in 0..1_000 {
            if done.load(Ordering::SeqCst) {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(done.load(Ordering::SeqCst));
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
    }

    /// A task that ends at once with `outcome`, setting `done` as it does.
    fn ending<T: Send + 'static>(outcome: T, done: &Arc<AtomicBool>) -> JoinHandle<T> {
        let done = Arc::clone(done);
        tokio::spawn(async move {
            done.store(true, Ordering::SeqCst);
            outcome
        })
    }

    #[tokio::test]
    async fn the_chain_task_waits_for_its_turn_once_the_engine_stopped() {
        for outcome in [Ok(()), Err(ChainError::EngineStopped)] {
            let done = Arc::new(AtomicBool::new(false));
            let (stop, signal) = stop_signal();
            let task = chain_task(ending(outcome, &done), signal);
            settle(&done).await;
            assert!(!task.is_finished());
            stop.stop();
            within("the task's end", task).await.unwrap().unwrap();
        }
    }

    #[tokio::test]
    async fn the_chain_task_fails_at_once_when_its_feed_does() {
        let done = Arc::new(AtomicBool::new(false));
        let (_stop, signal) = stop_signal();
        let outcome = Err(ChainError::Feed(FeedError::SecondStandby));
        let failed = chain_task(ending(outcome, &done), signal).await.unwrap();
        assert!(matches!(failed, Err(TaskError::Failed(_))), "{failed:?}");
    }

    #[tokio::test]
    async fn a_part_that_ends_with_the_engine_waits_for_its_turn() {
        let done = Arc::new(AtomicBool::new(false));
        let (stop, signal) = stop_signal();
        let task = until_stopped(ending((), &done), signal);
        settle(&done).await;
        assert!(!task.is_finished());
        stop.stop();
        within("the task's end", task).await.unwrap().unwrap();
    }

    /// A part that says on `events` when it starts and stops.
    fn part(
        events: mpsc::UnboundedSender<&'static str>,
    ) -> impl FnMut(StopSignal) -> JoinHandle<()> + Send + 'static {
        move |signal| {
            let events = events.clone();
            events.send("started").unwrap();
            tokio::spawn(async move {
                signal.stopped().await;
                events.send("stopped").unwrap();
            })
        }
    }

    #[tokio::test]
    async fn a_part_on_demand_runs_only_while_the_interest_wants_it() {
        let (demand, receiver) = watch::channel(interest(&[Need::Catalogue]));
        let (events, mut seen) = mpsc::unbounded_channel();
        let (stop, signal) = stop_signal();
        let task = on_demand(receiver, takers, part(events), signal);
        demand.send_replace(interest(&[Need::TakerTrades]));
        assert_eq!(
            within("the part's next event", seen.recv()).await,
            Some("started")
        );
        demand.send_replace(interest(&[]));
        assert_eq!(
            within("the part's next event", seen.recv()).await,
            Some("stopped")
        );
        demand.send_replace(interest(&[Need::TakerTrades]));
        assert_eq!(
            within("the part's next event", seen.recv()).await,
            Some("started")
        );
        // More of what it wants keeps the same run.
        demand.send_replace(interest(&[Need::TakerTrades, Need::Catalogue]));
        stop.stop();
        within("the task's end", task).await.unwrap().unwrap();
        assert_eq!(
            within("the part's next event", seen.recv()).await,
            Some("stopped")
        );
        // The task dropped the part, and no run is left to report.
        assert_eq!(within("the part's next event", seen.recv()).await, None);
    }

    #[tokio::test]
    async fn a_part_never_wanted_never_starts() {
        let (demand, receiver) = watch::channel(interest(&[]));
        let (events, mut seen) = mpsc::unbounded_channel();
        let (stop, signal) = stop_signal();
        let task = on_demand(receiver, takers, part(events), signal);
        demand.send_replace(interest(&[Need::WalletActivity, Need::Catalogue]));
        drop(demand);
        stop.stop();
        within("the task's end", task).await.unwrap().unwrap();
        assert_eq!(within("the part's next event", seen.recv()).await, None);
    }

    #[tokio::test]
    async fn a_part_on_demand_that_ends_with_the_engine_waits_for_its_turn() {
        let (_demand, receiver) = watch::channel(interest(&[Need::TakerTrades]));
        let done = Arc::new(AtomicBool::new(false));
        let ended = Arc::clone(&done);
        let (stop, signal) = stop_signal();
        let task = on_demand(receiver, takers, move |_| ending((), &ended), signal);
        settle(&done).await;
        assert!(!task.is_finished());
        stop.stop();
        within("the task's end", task).await.unwrap().unwrap();
    }

    #[test]
    fn the_failover_reads_for_takers_or_a_followed_wallet() {
        assert!(!reads_trades(&interest(&[])));
        assert!(!reads_trades(&interest(&[
            Need::Resolutions,
            Need::Catalogue
        ])));
        assert!(reads_trades(&interest(&[Need::TakerTrades])));
        // Wallet activity with no wallet to follow gives it nothing to read.
        assert!(!reads_trades(&interest(&[Need::WalletActivity])));
    }
}
