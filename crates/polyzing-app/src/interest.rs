//! The demand-driven controller: starts and stops source parts from the engine's
//! `EngineHandle::source_interest`, shadow rules included (A §3.12, milestone 2).
//!
//! The engine publishes one instance-wide [`SourceInterest`], the union of every tenant's
//! compiled rules, active and shadow alike, so a shadow rule is demand like an active one, while
//! a paused or deleted rule is none. [`demanded`] turns it into source parts the way the health
//! monitor reads it ([`needed`]), plus the Gamma catalogue while a market picker searched in
//! the last [`SEARCH_DEMAND`]. [`Controller`] runs the parts it starts while they are demanded
//! and `POLYZING_SOURCES` did not switch them off: the catalogue's run and the token-less CLOB
//! lifecycle socket. With no such rule it opens no connection. The `/v2/resolutions` poller
//! runs for the app's life in the lifecycle component (U36), unless `POLYZING_SOURCES` switched
//! it off, and asks only about the markets resolution rules watch, so it follows demand by itself.
//!
//! [`NOT_WIRED`] parts do not run in this build: the chain parts, positions, the reconciler and
//! failover hang off the chain task (U45b); book shards need per-rule-version detector
//! registrations, which the engine does not share yet.
//!
//! **Health.** The controller publishes the interest health reads, the engine's plus the
//! catalogue while a picker searched, so health needs what runs. Each turn it hands the monitor
//! a reading, from evidence, for every demanded part not switched off: a [`NOT_WIRED`] part is
//! down, "not available in this build", so a rule it cannot serve fails `/readyz` and is never
//! put on `POLYZING_SOURCES`; the catalogue is healthy only while its watermarks advance (see
//! [`catalogue_reading`]); the lifecycle socket from its counters; and the resolutions poller,
//! which reports no poll results yet, stays starting. It ends only with its stop signal, after
//! stopping the catalogue and closing every socket.

use std::collections::{BTreeMap, BTreeSet};
use std::future::pending;
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::BoxFuture;
use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::rules::interest::{SourceInterest, SourcePart as Need};
use polyzing_core::seams::{
    EngineStopped, FactSink, FactsItem, SourceCursor, SourcePart, StopSignal, StopTrigger,
    stop_signal,
};
use polyzing_sources::clob::market_state::MarketState;
use polyzing_sources::clob::shards::ShardStats;
use polyzing_sources::gamma::catalogue::Catalogue;
use polyzing_sources::health::{CHECK_EVERY, Condition, Reading, needed};
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// How long a market picker's search keeps the catalogue running (A §3.12).
pub const SEARCH_DEMAND: Duration = Duration::from_secs(10 * 60);

/// How long the lifecycle socket may be connecting or reconnecting, from when it was wanted or
/// dropped, before health calls it down: a close or a reset handshake is retried within seconds
/// (A §3.11) and is no outage.
pub const RECONNECT_GRACE: Duration = Duration::from_secs(30);

/// How long the catalogue may go without advancing a watermark before health calls it stale.
/// Gamma's `updatedAt` order moves within minutes on a live catalogue, and a first sync of every
/// open market takes a few minutes.
pub const CATALOGUE_SILENT_AFTER: Duration = Duration::from_secs(10 * 60);

/// The parts this build does not run (see the module doc).
pub const NOT_WIRED: [SourcePart; 9] = [
    SourcePart::ChainTrades,
    SourcePart::ChainWalletFills,
    SourcePart::ChainWalletTransfers,
    SourcePart::ChainResolutions,
    SourcePart::ChainHeads,
    SourcePart::Positions,
    SourcePart::Reconciler,
    SourcePart::Failover,
    SourcePart::ClobBooks,
];

/// The rules' `interest`, needing the catalogue as well while `picker_open`: what health reads.
#[must_use]
pub fn effective(interest: &Arc<SourceInterest>, picker_open: bool) -> Arc<SourceInterest> {
    if !picker_open || interest.parts.contains(&Need::Catalogue) {
        return Arc::clone(interest);
    }
    let mut with_picker = SourceInterest::clone(interest);
    with_picker.parts.insert(Need::Catalogue);
    Arc::new(with_picker)
}

/// The parts of `demanded` that run: those built and not switched `off`.
#[must_use]
pub fn running(
    demanded: &BTreeSet<SourcePart>,
    off: &BTreeSet<SourcePart>,
) -> BTreeSet<SourcePart> {
    demanded
        .difference(off)
        .copied()
        .filter(|part| !NOT_WIRED.contains(part))
        .collect()
}

/// The catalogue's facts sink: passes every item on to `facts` and notes when a watermark got
/// onto the lane, the evidence of a completed sync or a poll that found newer markets.
#[derive(Clone)]
pub struct Progress {
    facts: Arc<dyn FactSink>,
    clock: Arc<dyn Clock>,
    advanced: watch::Sender<Option<UtcMillis>>,
}

impl std::fmt::Debug for Progress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Progress")
            .field("advanced", &*self.advanced.borrow())
            .finish_non_exhaustive()
    }
}

impl Progress {
    /// A sink in front of `facts`, and when it last passed on a watermark.
    #[must_use]
    pub fn new(
        facts: Arc<dyn FactSink>,
        clock: Arc<dyn Clock>,
    ) -> (Self, watch::Receiver<Option<UtcMillis>>) {
        let (advanced, receiver) = watch::channel(None);
        let sink = Self {
            facts,
            clock,
            advanced,
        };
        (sink, receiver)
    }
}

impl FactSink for Progress {
    fn send(&self, item: FactsItem) -> BoxFuture<'_, Result<(), EngineStopped>> {
        Box::pin(async move {
            let watermark = matches!(item, FactsItem::Cursor(SourceCursor::GammaWatermark { .. }));
            self.facts.send(item).await?;
            if watermark {
                self.advanced.send_replace(Some(self.clock.now()));
            }
            Ok(())
        })
    }
}

/// The catalogue's run while it is demanded.
#[derive(Debug)]
struct Syncing {
    stop: StopTrigger,
    task: JoinHandle<()>,
    /// When it started.
    started: UtcMillis,
}

impl Syncing {
    /// Stops the run and waits for it.
    async fn halt(self) {
        self.stop.stop();
        if let Err(error) = self.task.await
            && error.is_panic()
        {
            tracing::error!("the catalogue's run panicked");
        }
    }
}

/// What a [`Controller`] controls, and where it reports.
#[derive(Debug)]
pub struct ControllerDeps {
    /// The clock.
    pub clock: Arc<dyn Clock>,
    /// The catalogue, whose facts go through `progress`'s sink.
    pub catalogue: Catalogue,
    /// When the catalogue last advanced a watermark (`Progress::new`).
    pub progress: watch::Receiver<Option<UtcMillis>>,
    /// The market state, of which only the lifecycle socket runs.
    pub market_state: MarketState,
    /// The parts `POLYZING_SOURCES` switched off.
    pub off: BTreeSet<SourcePart>,
    /// The interest health reads (see [`effective`]).
    pub effective: watch::Sender<Arc<SourceInterest>>,
    /// The readings health reads.
    pub reports: watch::Sender<BTreeMap<SourcePart, Reading>>,
}

/// Starts and stops the parts it runs as demand changes; see the module doc.
#[derive(Debug)]
pub struct Controller {
    deps: ControllerDeps,
    syncing: Option<Syncing>,
    /// Since when the lifecycle socket has been wanted and not connected.
    waiting_since: Option<UtcMillis>,
}

impl Controller {
    /// A controller of `deps`, running nothing yet.
    #[must_use]
    pub const fn new(deps: ControllerDeps) -> Self {
        Self {
            deps,
            syncing: None,
            waiting_since: None,
        }
    }

    /// Follows `interest` and the catalogue's searches until `stop`, then stops what runs.
    pub async fn run(
        mut self,
        mut interest: watch::Receiver<Arc<SourceInterest>>,
        stop: StopSignal,
    ) {
        let mut searches = self.deps.catalogue.searches();
        let mut checks = self.deps.clock.interval(CHECK_EVERY);
        let (mut interest_open, mut searches_open) = (true, true);
        let stopped = stop.stopped();
        tokio::pin!(stopped);
        loop {
            let now = self.deps.clock.now();
            let picker_until = searches
                .borrow_and_update()
                .map(|at| at.saturating_add(SEARCH_DEMAND))
                .filter(|until| *until > now);
            let engine = Arc::clone(&interest.borrow_and_update());
            let wanted = effective(&engine, picker_until.is_some());
            let demanded = needed(&wanted);
            self.publish(wanted);
            let running = running(&demanded, &self.deps.off);
            self.apply(&running).await;
            self.report(&demanded, &running, self.deps.clock.now());
            let expiry = picker_until.map(|until| self.deps.clock.sleep_until(until));
            tokio::select! {
                () = &mut stopped => break,
                changed = interest.changed(), if interest_open => interest_open = changed.is_ok(),
                changed = searches.changed(), if searches_open => searches_open = changed.is_ok(),
                () = async {
                    match expiry {
                        Some(expiry) => expiry.await,
                        None => pending().await,
                    }
                } => {}
                _ = checks.tick() => {}
            }
        }
        if let Some(syncing) = self.syncing.take() {
            syncing.halt().await;
        }
        self.deps.market_state.shutdown().await;
    }

    /// Hands health `wanted` when it differs from what health has.
    fn publish(&self, wanted: Arc<SourceInterest>) {
        self.deps.effective.send_if_modified(|current| {
            let changed = !Arc::ptr_eq(current, &wanted) && **current != *wanted;
            if changed {
                *current = wanted;
            }
            changed
        });
    }

    /// Starts what `running` holds and stops the rest.
    async fn apply(&mut self, running: &BTreeSet<SourcePart>) {
        let catalogue = running.contains(&SourcePart::GammaCatalogue);
        if catalogue && self.syncing.is_none() {
            let (stop, signal) = stop_signal();
            let runner = self.deps.catalogue.clone();
            let task = tokio::spawn(async move { runner.run(signal).await });
            let started = self.deps.clock.now();
            self.syncing = Some(Syncing {
                stop,
                task,
                started,
            });
        } else if !catalogue && let Some(syncing) = self.syncing.take() {
            syncing.halt().await;
        }
        let lifecycle = running.contains(&SourcePart::ClobLifecycle);
        self.deps.market_state.set_lifecycle(lifecycle);
        if !lifecycle {
            self.waiting_since = None;
        }
    }

    /// Hands the health monitor a reading for every part of `demanded` not switched off.
    fn report(
        &mut self,
        demanded: &BTreeSet<SourcePart>,
        running: &BTreeSet<SourcePart>,
        now: UtcMillis,
    ) {
        let mut readings: BTreeMap<SourcePart, Reading> = demanded
            .iter()
            .filter(|part| NOT_WIRED.contains(part) && !self.deps.off.contains(part))
            .map(|part| (*part, unwired(*part)))
            .collect();
        if let Some(syncing) = &self.syncing {
            let progress = *self.deps.progress.borrow();
            let reading = if syncing.task.is_finished() {
                noted(Condition::Down, "the catalogue stopped: the engine is gone")
            } else {
                catalogue_reading(syncing.started, progress, now)
            };
            readings.insert(SourcePart::GammaCatalogue, reading);
        }
        if running.contains(&SourcePart::ClobLifecycle) {
            let stats = self.deps.market_state.stats();
            let reading = lifecycle_reading(stats, &mut self.waiting_since, now);
            readings.insert(SourcePart::ClobLifecycle, reading);
        }
        if running.contains(&SourcePart::Resolutions) {
            // The poller (U36) exports no poll result, so nothing shows it serving.
            readings.insert(
                SourcePart::Resolutions,
                noted(
                    Condition::Starting,
                    "the resolutions poller reports no poll results to health yet",
                ),
            );
        }
        self.deps.reports.send_if_modified(|current| {
            let changed = *current != readings;
            if changed {
                *current = readings;
            }
            changed
        });
    }
}

/// A demanded [`NOT_WIRED`] part's reading: down, since nothing serves it.
fn unwired(part: SourcePart) -> Reading {
    let why = if part == SourcePart::ClobBooks {
        "not available in this build: book shards are not wired yet"
    } else {
        "not available in this build: the chain source is not wired yet"
    };
    noted(Condition::Down, why)
}

/// The running catalogue's reading at `now`, from when it `started` and when a watermark last
/// got onto the facts lane (`progress`): healthy within [`CATALOGUE_SILENT_AFTER`] of an advance
/// since it started, starting until its first, and stale once it has gone that long without one,
/// as when every round fails.
fn catalogue_reading(started: UtcMillis, progress: Option<UtcMillis>, now: UtcMillis) -> Reading {
    let advanced = progress.filter(|at| *at >= started);
    let quiet = now.saturating_duration_since(advanced.unwrap_or(started));
    if quiet < CATALOGUE_SILENT_AFTER {
        return match advanced {
            Some(_) => Reading::from(Condition::Healthy),
            None => noted(Condition::Starting, "syncing"),
        };
    }
    let seconds = quiet.as_secs();
    let note = match advanced {
        Some(_) => format!("no catalogue progress for {seconds} s"),
        None => format!("no catalogue progress in the {seconds} s since it started"),
    };
    noted(Condition::Stale, &note)
}

/// The lifecycle socket's reading from its counters at `now`: connected, or waiting since
/// `waiting_since` (wanted and not connected yet, or dropped), which is down after
/// [`RECONNECT_GRACE`].
fn lifecycle_reading(
    stats: ShardStats,
    waiting_since: &mut Option<UtcMillis>,
    now: UtcMillis,
) -> Reading {
    if stats.connects > stats.disconnects {
        *waiting_since = None;
        return Reading::from(Condition::Healthy);
    }
    let doing = if stats.connects == 0 {
        "connecting"
    } else {
        "reconnecting"
    };
    let since = *waiting_since.get_or_insert(now);
    let for_long = now.saturating_duration_since(since);
    if for_long < RECONNECT_GRACE {
        noted(Condition::Starting, doing)
    } else {
        noted(
            Condition::Down,
            &format!("{doing} for {} s", for_long.as_secs()),
        )
    }
}

fn noted(condition: Condition, note: &str) -> Reading {
    Reading {
        note: Some(note.to_owned()),
        ..Reading::from(condition)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use polyzing_core::seams::GammaOrder;

    use super::*;

    fn interest(parts: &[Need]) -> Arc<SourceInterest> {
        Arc::new(SourceInterest {
            parts: parts.iter().copied().collect(),
            ..SourceInterest::default()
        })
    }

    fn set(parts: &[SourcePart]) -> BTreeSet<SourcePart> {
        parts.iter().copied().collect()
    }

    fn demanded(interest: &Arc<SourceInterest>, picker_open: bool) -> BTreeSet<SourcePart> {
        needed(&effective(interest, picker_open))
    }

    fn at(seconds: i64) -> UtcMillis {
        UtcMillis::from_millis(1_000_000 + seconds * 1_000)
    }

    #[test]
    fn no_rule_runs_nothing_and_a_picker_runs_only_the_catalogue() {
        let none = BTreeSet::new();
        let idle = interest(&[]);
        assert!(running(&demanded(&idle, false), &none).is_empty());
        assert_eq!(
            running(&demanded(&idle, true), &none),
            set(&[SourcePart::GammaCatalogue])
        );
    }

    #[test]
    fn health_reads_the_picker_as_catalogue_demand() {
        let rules = interest(&[Need::Lifecycle]);
        assert!(Arc::ptr_eq(&effective(&rules, false), &rules));
        let wanted = effective(&rules, true);
        assert_eq!(
            wanted.parts,
            [Need::Lifecycle, Need::Catalogue].into_iter().collect()
        );
        // A rule that needs the catalogue already is left as it is.
        let catalogue = interest(&[Need::Catalogue]);
        assert!(Arc::ptr_eq(&effective(&catalogue, true), &catalogue));
    }

    #[test]
    fn only_wired_parts_run() {
        let none = BTreeSet::new();
        let every = interest(&[
            Need::TakerTrades,
            Need::WalletActivity,
            Need::Resolutions,
            Need::BookShards,
            Need::Lifecycle,
            Need::Catalogue,
        ]);
        assert_eq!(
            running(&demanded(&every, false), &none),
            set(&[
                SourcePart::Resolutions,
                SourcePart::GammaCatalogue,
                SourcePart::ClobLifecycle,
            ])
        );
        // A wallet rule alone needs nothing this build runs.
        let wallets = interest(&[Need::WalletActivity]);
        assert!(!demanded(&wallets, false).is_empty());
        assert!(running(&demanded(&wallets, false), &none).is_empty());
    }

    #[test]
    fn unwired_parts_read_down_with_why() {
        for part in NOT_WIRED {
            let reading = unwired(part);
            assert_eq!(reading.condition, Condition::Down, "{part}");
            assert!(
                reading
                    .note
                    .as_deref()
                    .is_some_and(|note| note.starts_with("not available in this build")),
                "{part}"
            );
        }
    }

    #[test]
    fn switched_off_parts_never_run_whatever_the_demand() {
        let off = set(&[SourcePart::GammaCatalogue]);
        let new_markets = interest(&[Need::Lifecycle, Need::Catalogue]);
        assert_eq!(
            running(&demanded(&new_markets, true), &off),
            set(&[SourcePart::ClobLifecycle])
        );
    }

    #[test]
    fn the_catalogue_is_healthy_only_while_its_watermarks_advance() {
        let started = at(0);
        let condition = |progress, now| catalogue_reading(started, progress, now).condition;
        assert_eq!(condition(None, at(0)), Condition::Starting);
        assert_eq!(condition(None, at(599)), Condition::Starting);
        let never = catalogue_reading(started, None, at(600));
        assert_eq!(never.condition, Condition::Stale);
        assert_eq!(
            never.note.as_deref(),
            Some("no catalogue progress in the 600 s since it started")
        );
        assert_eq!(condition(Some(at(5)), at(5)), Condition::Healthy);
        assert_eq!(condition(Some(at(5)), at(604)), Condition::Healthy);
        let silent = catalogue_reading(started, Some(at(5)), at(605));
        assert_eq!(silent.condition, Condition::Stale);
        assert_eq!(
            silent.note.as_deref(),
            Some("no catalogue progress for 600 s")
        );
        // Progress from a run before this one is no evidence for it.
        assert_eq!(
            catalogue_reading(at(100), Some(at(5)), at(101)).condition,
            Condition::Starting
        );
    }

    /// A facts lane that keeps what it takes, or refuses everything once the engine stopped.
    struct Lane {
        taken: Mutex<Vec<FactsItem>>,
        stopped: bool,
    }

    impl FactSink for Lane {
        fn send(&self, item: FactsItem) -> BoxFuture<'_, Result<(), EngineStopped>> {
            Box::pin(async move {
                if self.stopped {
                    return Err(EngineStopped);
                }
                self.taken.lock().unwrap().push(item);
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn progress_is_a_watermark_the_lane_took() {
        let manual = polyzing_testkit::clock::ManualClock::new(at(0));
        let clock: Arc<dyn Clock> = Arc::new(manual.clone());
        let watermark = || {
            FactsItem::Cursor(SourceCursor::GammaWatermark {
                order: GammaOrder::UpdatedAt,
                newest: at(-60),
            })
        };
        let lane = Arc::new(Lane {
            taken: Mutex::new(Vec::new()),
            stopped: false,
        });
        let (sink, progress) = Progress::new(lane.clone(), Arc::clone(&clock));
        manual.advance(Duration::from_secs(7));
        sink.send(watermark()).await.unwrap();
        assert_eq!(*progress.borrow(), Some(at(7)));
        assert_eq!(lane.taken.lock().unwrap().len(), 1);

        let gone = Arc::new(Lane {
            taken: Mutex::new(Vec::new()),
            stopped: true,
        });
        let (sink, progress) = Progress::new(gone, clock);
        assert_eq!(sink.send(watermark()).await, Err(EngineStopped));
        assert_eq!(*progress.borrow(), None);
    }

    #[test]
    fn a_lifecycle_socket_that_never_connects_is_down_after_the_grace() {
        let mut since = None;
        let never = ShardStats::default();
        assert_eq!(
            lifecycle_reading(never, &mut since, at(0)).condition,
            Condition::Starting
        );
        assert_eq!(
            lifecycle_reading(never, &mut since, at(29)).condition,
            Condition::Starting
        );
        let down = lifecycle_reading(never, &mut since, at(30));
        assert_eq!(down.condition, Condition::Down);
        assert_eq!(down.note.as_deref(), Some("connecting for 30 s"));
    }

    #[test]
    fn a_dropped_lifecycle_socket_is_down_only_after_the_grace() {
        let mut since = None;
        let stats = |connects, disconnects| ShardStats {
            connects,
            disconnects,
            ..ShardStats::default()
        };
        let condition = |reading: Reading| reading.condition;
        assert_eq!(
            condition(lifecycle_reading(stats(0, 0), &mut since, at(0))),
            Condition::Starting
        );
        assert_eq!(
            condition(lifecycle_reading(stats(1, 0), &mut since, at(1))),
            Condition::Healthy
        );
        assert_eq!(
            condition(lifecycle_reading(stats(1, 1), &mut since, at(2))),
            Condition::Starting
        );
        assert_eq!(
            condition(lifecycle_reading(stats(1, 1), &mut since, at(31))),
            Condition::Starting
        );
        let down = lifecycle_reading(stats(1, 1), &mut since, at(32));
        assert_eq!(down.condition, Condition::Down);
        assert_eq!(down.note.as_deref(), Some("reconnecting for 30 s"));
        // Reconnected: the next drop gets the whole grace again.
        assert_eq!(
            condition(lifecycle_reading(stats(2, 1), &mut since, at(33))),
            Condition::Healthy
        );
        assert_eq!(
            condition(lifecycle_reading(stats(2, 2), &mut since, at(60))),
            Condition::Starting
        );
    }
}
