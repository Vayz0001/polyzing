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
//! put on `POLYZING_SOURCES`; the catalogue from the results of its rounds (see
//! [`catalogue_reading`]); the lifecycle socket from its counters; and the resolutions poller
//! from the polls it reports (see [`resolutions_reading`]) once given their watch
//! ([`Controller::with_resolutions`]), and as starting without one. It ends only with its stop
//! signal, after stopping the catalogue and closing every socket.

use std::collections::{BTreeMap, BTreeSet};
use std::future::pending;
use std::sync::Arc;
use std::time::Duration;

use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::rules::interest::{SourceInterest, SourcePart as Need};
use polyzing_core::seams::{SourcePart, StopSignal, StopTrigger, stop_signal};
use polyzing_sources::clob::market_state::MarketState;
use polyzing_sources::clob::shards::ShardStats;
use polyzing_sources::data_api::resolutions::Polls;
use polyzing_sources::gamma::catalogue::{Catalogue, Rounds};
use polyzing_sources::health::{CHECK_EVERY, Condition, Reading, needed};
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// How long a market picker's search keeps the catalogue running (A §3.12).
pub const SEARCH_DEMAND: Duration = Duration::from_secs(10 * 60);

/// How long the lifecycle socket may be connecting or reconnecting, from when it was wanted or
/// dropped, before health calls it down: a close or a reset handshake is retried within seconds
/// (A §3.11) and is no outage.
pub const RECONNECT_GRACE: Duration = Duration::from_secs(30);

/// How long the catalogue may go without a complete round before health calls it stale: a round
/// runs every 10 s, but the first sync of every open market takes a few minutes.
pub const CATALOGUE_SILENT_AFTER: Duration = Duration::from_secs(10 * 60);

/// The catalogue rounds that may fail in a row, 10 s apart, before health calls it stale: one
/// failed read is retried at the next tick and is no outage.
pub const CATALOGUE_FAILED_ROUNDS: u32 = 3;

/// How long the resolutions poller may go without a successful poll before health calls it
/// stale: it polls every 30 s, so this is ten polls.
pub const RESOLUTIONS_SILENT_AFTER: Duration = Duration::from_secs(5 * 60);

/// The resolutions polls that may fail in a row, 30 s apart, before health calls it stale: one
/// failed poll is retried at the next tick and is no outage.
pub const RESOLUTIONS_FAILED_POLLS: u32 = 3;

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

/// The catalogue's run while it is demanded.
#[derive(Debug)]
struct Syncing {
    stop: StopTrigger,
    task: JoinHandle<()>,
    /// When it started.
    started: UtcMillis,
    /// Its number in `Rounds::run`: the controller is the catalogue's only runner, so the run
    /// it starts is the one after the latest the catalogue reported.
    run: u64,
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

/// The resolutions poller's run health reads, from when the controller first read it.
#[derive(Clone, Copy, Debug)]
struct Polling {
    /// When the controller first read this run, while the poller was demanded.
    since: UtcMillis,
    /// Its number in `Polls::run`.
    run: u64,
}

/// What a [`Controller`] controls, and where it reports.
#[derive(Debug)]
pub struct ControllerDeps {
    /// The clock.
    pub clock: Arc<dyn Clock>,
    /// The catalogue.
    pub catalogue: Catalogue,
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
    /// How the resolutions poller's polls go, when it reports them.
    resolutions: Option<watch::Receiver<Polls>>,
    /// The poller's run health reads, while it is demanded.
    polling: Option<Polling>,
}

impl Controller {
    /// A controller of `deps`, running nothing yet.
    #[must_use]
    pub const fn new(deps: ControllerDeps) -> Self {
        Self {
            deps,
            syncing: None,
            waiting_since: None,
            resolutions: None,
            polling: None,
        }
    }

    /// The controller reading the resolutions poller's health from `polls`, the watch the
    /// poller reports on ([`ResolutionsPoller::with_polls`]).
    ///
    /// [`ResolutionsPoller::with_polls`]: polyzing_sources::data_api::resolutions::ResolutionsPoller::with_polls
    #[must_use]
    pub fn with_resolutions(mut self, polls: watch::Receiver<Polls>) -> Self {
        self.resolutions = Some(polls);
        self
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
            let run = self.deps.catalogue.rounds().borrow().run.saturating_add(1);
            let runner = self.deps.catalogue.clone();
            let task = tokio::spawn(async move { runner.run(signal).await });
            let started = self.deps.clock.now();
            self.syncing = Some(Syncing {
                stop,
                task,
                started,
                run,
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
            let rounds = *self.deps.catalogue.rounds().borrow();
            let reading = if syncing.task.is_finished() {
                noted(Condition::Down, "the catalogue stopped: the engine is gone")
            } else {
                catalogue_reading(syncing.started, syncing.run, rounds, now)
            };
            readings.insert(SourcePart::GammaCatalogue, reading);
        }
        if running.contains(&SourcePart::ClobLifecycle) {
            let stats = self.deps.market_state.stats();
            let reading = lifecycle_reading(stats, &mut self.waiting_since, now);
            readings.insert(SourcePart::ClobLifecycle, reading);
        }
        if running.contains(&SourcePart::Resolutions) {
            readings.insert(SourcePart::Resolutions, self.resolutions_now(now));
        } else {
            self.polling = None;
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

impl Controller {
    /// The demanded resolutions poller's reading at `now`. Without a watch nothing shows it
    /// serving, so it stays starting. A run the controller has not read before is read from
    /// `now` on.
    fn resolutions_now(&mut self, now: UtcMillis) -> Reading {
        let Some(polls) = &self.resolutions else {
            return noted(
                Condition::Starting,
                "the resolutions poller reports no poll results to health yet",
            );
        };
        let polls = *polls.borrow();
        let polling = match self.polling {
            Some(polling) if polling.run >= polls.run => polling,
            _ => Polling {
                since: now,
                run: polls.run.max(1),
            },
        };
        self.polling = Some(polling);
        resolutions_reading(polling.since, polling.run, polls, now)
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

/// The running catalogue's reading at `now`, from when it `started` and how its `rounds` went:
/// stale once [`CATALOGUE_FAILED_ROUNDS`] rounds failed in a row, or once it has gone
/// [`CATALOGUE_SILENT_AFTER`] without a complete round; otherwise healthy after a complete round
/// in this run, a round that found nothing new included, and starting before its first. `rounds`
/// of an earlier run than `run`, which has not begun yet, say nothing about it.
fn catalogue_reading(started: UtcMillis, run: u64, rounds: Rounds, now: UtcMillis) -> Reading {
    let rounds = if rounds.run == run {
        rounds
    } else {
        Rounds {
            run,
            ..Rounds::default()
        }
    };
    if rounds.failed_in_a_row >= CATALOGUE_FAILED_ROUNDS {
        return noted(
            Condition::Stale,
            &format!(
                "{} catalogue rounds in a row failed",
                rounds.failed_in_a_row
            ),
        );
    }
    let complete = rounds.last_complete;
    let quiet = now.saturating_duration_since(complete.unwrap_or(started));
    if quiet < CATALOGUE_SILENT_AFTER {
        return match complete {
            Some(_) => Reading::from(Condition::Healthy),
            None => noted(Condition::Starting, "syncing"),
        };
    }
    let seconds = quiet.as_secs();
    let note = match complete {
        Some(_) => format!("no complete catalogue round for {seconds} s"),
        None => format!("no complete catalogue round in the {seconds} s since it started"),
    };
    noted(Condition::Stale, &note)
}

/// The demanded resolutions poller's reading at `now`, from `since`, when health began to read
/// its run `run`, and how its `polls` went: stale once [`RESOLUTIONS_FAILED_POLLS`] polls
/// failed in a row, or once it has gone [`RESOLUTIONS_SILENT_AFTER`] without a successful poll;
/// otherwise healthy after a successful poll since `since`, and starting before its first.
/// `polls` of an earlier run than `run` say nothing about it, nor does a poll that ended by
/// `since`, which may have asked about no market yet.
fn resolutions_reading(since: UtcMillis, run: u64, polls: Polls, now: UtcMillis) -> Reading {
    let polls = if polls.run >= run {
        polls
    } else {
        Polls {
            run,
            ..Polls::default()
        }
    };
    if polls.failed_in_a_row >= RESOLUTIONS_FAILED_POLLS {
        return noted(
            Condition::Stale,
            &format!(
                "{} resolutions polls in a row failed",
                polls.failed_in_a_row
            ),
        );
    }
    let success = polls.last_success.filter(|at| *at > since);
    let quiet = now.saturating_duration_since(success.unwrap_or(since));
    if quiet < RESOLUTIONS_SILENT_AFTER {
        return match success {
            Some(_) => Reading::from(Condition::Healthy),
            None => noted(Condition::Starting, "waiting for the first poll"),
        };
    }
    let seconds = quiet.as_secs();
    let note = match success {
        Some(_) => format!("no successful resolutions poll for {seconds} s"),
        None => format!("no successful resolutions poll in the {seconds} s since it was needed"),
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
    fn the_catalogue_reads_from_the_results_of_its_rounds() {
        let started = at(0);
        let rounds = |last: Option<i64>, failed| Rounds {
            run: 2,
            last_complete: last.map(at),
            failed_in_a_row: failed,
        };
        let reading = |rounds, now| catalogue_reading(started, 2, rounds, now);
        let condition = |last, failed, now| reading(rounds(last, failed), now).condition;
        assert_eq!(condition(None, 0, at(0)), Condition::Starting);
        assert_eq!(condition(None, 2, at(30)), Condition::Starting);
        assert_eq!(condition(None, 0, at(599)), Condition::Starting);
        let never = reading(rounds(None, 0), at(600));
        assert_eq!(never.condition, Condition::Stale);
        assert_eq!(
            never.note.as_deref(),
            Some("no complete catalogue round in the 600 s since it started")
        );
        // Rounds that find nothing new still complete: healthy for as long as they do.
        assert_eq!(condition(Some(5), 0, at(5)), Condition::Healthy);
        assert_eq!(condition(Some(3_600), 0, at(3_601)), Condition::Healthy);
        // One failed round is retried at the next tick; three in a row are an outage, even
        // with a recent complete round.
        assert_eq!(condition(Some(5), 2, at(30)), Condition::Healthy);
        let failing = reading(rounds(Some(5), 3), at(40));
        assert_eq!(failing.condition, Condition::Stale);
        assert_eq!(
            failing.note.as_deref(),
            Some("3 catalogue rounds in a row failed")
        );
        let hung = reading(rounds(Some(5), 0), at(605));
        assert_eq!(hung.condition, Condition::Stale);
        assert_eq!(
            hung.note.as_deref(),
            Some("no complete catalogue round for 600 s")
        );
    }

    #[test]
    fn an_earlier_runs_rounds_say_nothing_about_a_new_run() {
        let earlier = Rounds {
            run: 1,
            last_complete: Some(at(5)),
            failed_in_a_row: 5,
        };
        let reading = catalogue_reading(at(100), 2, earlier, at(100));
        assert_eq!(reading.condition, Condition::Starting);
        assert_eq!(reading.note.as_deref(), Some("syncing"));
    }

    #[test]
    fn resolutions_read_healthy_after_a_poll_and_stale_on_failures_or_silence() {
        let since = at(0);
        let polls = |last: Option<i64>, failed| Polls {
            run: 1,
            last_success: last.map(at),
            failed_in_a_row: failed,
        };
        let reading = |polls, now| resolutions_reading(since, 1, polls, now);
        let condition = |last, failed, now| reading(polls(last, failed), now).condition;
        let waiting = reading(polls(None, 0), at(0));
        assert_eq!(waiting.condition, Condition::Starting);
        assert_eq!(waiting.note.as_deref(), Some("waiting for the first poll"));
        assert_eq!(condition(None, 2, at(60)), Condition::Starting);
        assert_eq!(condition(None, 0, at(299)), Condition::Starting);
        let never = reading(polls(None, 0), at(300));
        assert_eq!(never.condition, Condition::Stale);
        assert_eq!(
            never.note.as_deref(),
            Some("no successful resolutions poll in the 300 s since it was needed")
        );
        assert_eq!(condition(Some(1), 0, at(1)), Condition::Healthy);
        assert_eq!(condition(Some(3_600), 0, at(3_899)), Condition::Healthy);
        // One or two failed polls are retried; three in a row are an outage, even with a recent
        // successful poll.
        assert_eq!(condition(Some(1), 2, at(61)), Condition::Healthy);
        let failing = reading(polls(Some(1), 3), at(91));
        assert_eq!(failing.condition, Condition::Stale);
        assert_eq!(
            failing.note.as_deref(),
            Some("3 resolutions polls in a row failed")
        );
        assert_eq!(condition(None, 3, at(90)), Condition::Stale);
        let hung = reading(polls(Some(1), 0), at(301));
        assert_eq!(hung.condition, Condition::Stale);
        assert_eq!(
            hung.note.as_deref(),
            Some("no successful resolutions poll for 300 s")
        );
    }

    #[test]
    fn a_poll_from_before_the_demand_says_nothing_about_it() {
        let before = Polls {
            run: 1,
            last_success: Some(at(10)),
            failed_in_a_row: 0,
        };
        let reading = resolutions_reading(at(10), 1, before, at(20));
        assert_eq!(reading.condition, Condition::Starting);
        let after = Polls {
            last_success: Some(at(11)),
            ..before
        };
        assert_eq!(
            resolutions_reading(at(10), 1, after, at(20)).condition,
            Condition::Healthy
        );
    }

    #[test]
    fn an_earlier_runs_polls_say_nothing_about_a_new_run() {
        let earlier = Polls {
            run: 1,
            last_success: Some(at(5)),
            failed_in_a_row: 5,
        };
        let reading = resolutions_reading(at(100), 2, earlier, at(100));
        assert_eq!(reading.condition, Condition::Starting);
        assert_eq!(reading.note.as_deref(), Some("waiting for the first poll"));
    }

    /// A controller over clients that reach nothing, which only resolution demand never calls.
    mod running {
        use polyzing_core::seams::stop_signal;
        use polyzing_engine::engine::Engine;
        use polyzing_net::budget::{Budget, CLOB_BOOKS, DATA_API, GAMMA_MARKETS};
        use polyzing_net::http::{ClientKind, HttpClient};
        use polyzing_net::ws::WsConnector;
        use polyzing_sources::clob::market_state::MarketStateDeps;
        use polyzing_sources::clob::resnapshot::Resnapshots;
        use polyzing_sources::data_api::client::DataApiClient;
        use polyzing_sources::data_api::tokens::TokenResolver;
        use polyzing_sources::gamma::client::GammaClient;
        use polyzing_store_sqlite::store::SqliteStore;
        use polyzing_testkit::clock::ManualClock;
        use polyzing_testkit::tempdir::TempDir;
        use tokio::sync::broadcast;
        use url::Url;

        use super::*;

        const UNREACHABLE: &str = "http://127.0.0.1:9";
        const START: UtcMillis = UtcMillis::from_millis(1_796_181_499_946);

        type Readings = watch::Receiver<BTreeMap<SourcePart, Reading>>;

        /// Steps the clock a check at a time until the resolutions reading is `condition`, and
        /// returns it.
        async fn until(
            clock: &ManualClock,
            readings: &mut Readings,
            condition: Condition,
        ) -> Reading {
            for _ in 0..300 {
                let reached = tokio::time::timeout(
                    Duration::from_millis(100),
                    readings.wait_for(|readings| {
                        readings
                            .get(&SourcePart::Resolutions)
                            .is_some_and(|reading| reading.condition == condition)
                    }),
                )
                .await;
                if let Ok(Ok(readings)) = reached {
                    return readings[&SourcePart::Resolutions].clone();
                }
                clock.advance(CHECK_EVERY);
            }
            let last = readings.borrow().get(&SourcePart::Resolutions).cloned();
            assert_eq!(
                last.as_ref().map(|reading| reading.condition),
                Some(condition),
                "{last:?}"
            );
            last.unwrap()
        }

        #[tokio::test]
        async fn a_demanded_resolutions_poller_is_healthy_after_a_poll_and_stale_on_failures() {
            let clock = ManualClock::new(START);
            let shared: Arc<dyn Clock> = Arc::new(clock.clone());
            let dir = TempDir::new().unwrap();
            let store = SqliteStore::open(&dir.path().join("polyzing.db"), Arc::clone(&shared))
                .await
                .unwrap();
            let (_engine, handle) = Engine::new();
            let families = [DATA_API, GAMMA_MARKETS, CLOB_BOOKS];
            let budget = Arc::new(Budget::new(Arc::clone(&shared), families).unwrap());
            let http = HttpClient::new(ClientKind::Polymarket, Arc::clone(&shared)).unwrap();
            let origin = Url::parse(UNREACHABLE).unwrap();
            let api = DataApiClient::new(
                http.clone(),
                origin.clone(),
                Arc::clone(&budget),
                Arc::clone(&shared),
            )
            .unwrap();
            let tokens = TokenResolver::new(api, Arc::new(store), Arc::clone(&shared));
            let gamma = GammaClient::new(
                http.clone(),
                origin.clone(),
                Arc::clone(&budget),
                Arc::clone(&shared),
            )
            .unwrap();
            let catalogue =
                Catalogue::new(gamma, tokens, Arc::new(handle.clone()), Arc::clone(&shared));
            let market_state = MarketState::new(MarketStateDeps {
                clock: Arc::clone(&shared),
                connector: Arc::new(WsConnector::new(Arc::clone(&shared)).unwrap()),
                ws_url: Url::parse("ws://127.0.0.1:9").unwrap(),
                resnapshots: Resnapshots::new(http, origin, budget, Arc::clone(&shared)).unwrap(),
                edges: Arc::new(handle),
                hints: broadcast::channel(4).0,
            });
            let wanted = interest(&[Need::Resolutions]);
            let (effective, _) = watch::channel(Arc::clone(&wanted));
            let (reports, mut readings) = watch::channel(BTreeMap::new());
            let (polls, watched) = watch::channel(Polls::default());
            let controller = Controller::new(ControllerDeps {
                clock: shared,
                catalogue,
                market_state,
                off: BTreeSet::new(),
                effective,
                reports,
            })
            .with_resolutions(watched);
            let (_interest, interest_rx) = watch::channel(wanted);
            let (stop, signal) = stop_signal();
            let task = tokio::spawn(controller.run(interest_rx, signal));

            let waiting = until(&clock, &mut readings, Condition::Starting).await;
            assert_eq!(waiting.note.as_deref(), Some("waiting for the first poll"));
            clock.advance(CHECK_EVERY);
            polls.send_replace(Polls {
                run: 1,
                last_success: Some(clock.now()),
                failed_in_a_row: 0,
            });
            until(&clock, &mut readings, Condition::Healthy).await;
            polls.send_modify(|polls| polls.failed_in_a_row = RESOLUTIONS_FAILED_POLLS);
            let failing = until(&clock, &mut readings, Condition::Stale).await;
            assert_eq!(
                failing.note.as_deref(),
                Some("3 resolutions polls in a row failed")
            );
            // A restarted poller's run starts afresh: the earlier run's failures are not its own.
            polls.send_replace(Polls {
                run: 2,
                ..Polls::default()
            });
            until(&clock, &mut readings, Condition::Starting).await;

            stop.stop();
            tokio::time::timeout(Duration::from_secs(30), task)
                .await
                .unwrap()
                .unwrap();
        }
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
