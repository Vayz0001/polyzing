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
//! The chain task, the reconciler and the failover poller follow the interest by themselves: the
//! controller hands each one the engine's interest less the needs `POLYZING_SOURCES` switched
//! off for it ([`served`]), given their watches ([`Controller::with_served`]). With no rule
//! that needs them they read nothing and open no connection.
//!
//! **Book shards.** The engine's interest carries every detector rule version's registrations,
//! one per token ([`SourceInterest::detectors`]). While book shards are demanded and not switched
//! off, the controller keeps the market state's registrations equal to them: at each change of
//! the interest it registers what is new first, then unregisters the versions that went, the order
//! `Registry::register` asks for, so an edit that keeps its keys keeps their observations and
//! its socket. A version that stays lets go of only the tokens it lost, so its other tokens keep
//! their books and open incidents. A key refused for a limit is tried again once the lost keys
//! have let go of their detectors, which they do while still holding their tokens, so an edit
//! that swaps one key for another at the limit fits and a token wanted throughout keeps its
//! socket and book; only then do the lost keys let go of their tokens. A registration is checked against its
//! tenant's limits ([`Controller::with_entitlements`]); a refused one is logged, counted
//! (`clob_book_registrations_refused_total`) and tried again at the next change of the interest,
//! and the controller goes on. Registrations name no market, so tokens share sockets in the order
//! they come. With no detector rule no shard opens and nothing connects.
//!
//! [`NOT_WIRED`] parts do not run in this build; there is none left.
//!
//! **Health.** The controller publishes the interest health reads, the engine's less the needs
//! no source serves ([`still_served`]) plus the catalogue while a picker searched, so health
//! needs what runs. Health reads off what `POLYZING_SOURCES` switched off and each part that
//! serves only needs it took from its source ([`switched_off`]). Each turn it hands the monitor
//! a reading, from evidence, for every demanded part not switched off: a [`NOT_WIRED`] part is
//! down, "not available in this build", so a rule it cannot serve fails `/readyz` and is never
//! put on `POLYZING_SOURCES`; the chain parts, positions, the reconciler and failover have none
//! from it, since the monitor reads those from the chain task's and the reconciler's watches; the
//! catalogue from the results of its rounds (see
//! [`catalogue_reading`]); the lifecycle socket from its counters; book shards from the counters
//! of every CLOB socket and the registrations refused (see [`books_reading`]); and the
//! resolutions poller from the polls it reports (see [`resolutions_reading`]) once given their
//! watch ([`Controller::with_resolutions`]), and as starting without one. It ends only with its stop
//! signal, after stopping the catalogue and closing every socket.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::pending;
use std::sync::Arc;
use std::time::Duration;

use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::detect::registry::{RegisterError, Registration};
use polyzing_core::entitlements::{Entitlements, Limits};
use polyzing_core::ids::{RuleId, RuleVersion, TenantId, TokenId};
use polyzing_core::rules::interest::{SourceInterest, SourcePart as Need};
use polyzing_core::seams::{SourcePart, StopSignal, StopTrigger, stop_signal};
use polyzing_sources::clob::market_state::{MarketState, WatchError};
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
/// runs every 30 s, but the first sync of every open market takes a few minutes.
pub const CATALOGUE_SILENT_AFTER: Duration = Duration::from_secs(10 * 60);

/// The catalogue rounds that may fail in a row, 30 s apart (about 90 s), before health calls it
/// stale: one failed read is retried at the next tick and is no outage.
pub const CATALOGUE_FAILED_ROUNDS: u32 = 3;

/// How long the resolutions poller may go without a successful poll before health calls it
/// stale: it polls every 30 s, so this is ten polls.
pub const RESOLUTIONS_SILENT_AFTER: Duration = Duration::from_secs(5 * 60);

/// The resolutions polls that may fail in a row, 30 s apart, before health calls it stale: one
/// failed poll is retried at the next tick and is no outage.
pub const RESOLUTIONS_FAILED_POLLS: u32 = 3;

/// The parts this build does not run (see the module doc).
pub const NOT_WIRED: [SourcePart; 0] = [];

/// The parts the chain task serves itself: its subscriptions, and the positions it tracks.
pub const CHAIN_TASK: [SourcePart; 6] = [
    SourcePart::ChainTrades,
    SourcePart::ChainWalletFills,
    SourcePart::ChainWalletTransfers,
    SourcePart::ChainResolutions,
    SourcePart::ChainHeads,
    SourcePart::Positions,
];

/// The parts the reconciler serves: its own, and the chain task's, whose receipts and cursor it
/// reads.
pub const RECONCILER: [SourcePart; 7] = [
    SourcePart::ChainTrades,
    SourcePart::ChainWalletFills,
    SourcePart::ChainWalletTransfers,
    SourcePart::ChainResolutions,
    SourcePart::ChainHeads,
    SourcePart::Positions,
    SourcePart::Reconciler,
];

/// The parts the failover poller serves: its own, and the chain task's, whose health it
/// watches.
pub const FAILOVER: [SourcePart; 7] = [
    SourcePart::ChainTrades,
    SourcePart::ChainWalletFills,
    SourcePart::ChainWalletTransfers,
    SourcePart::ChainResolutions,
    SourcePart::ChainHeads,
    SourcePart::Positions,
    SourcePart::Failover,
];

/// The sources that follow the interest by themselves: the parts health reads of each, and the
/// parts it serves (see [`served`]).
const FOLLOWERS: [(&[SourcePart], &[SourcePart]); 3] = [
    (&CHAIN_TASK, &CHAIN_TASK),
    (&[SourcePart::Reconciler], &RECONCILER),
    (&[SourcePart::Failover], &FAILOVER),
];

/// Every need.
const NEEDS: [Need; 6] = [
    Need::TakerTrades,
    Need::WalletActivity,
    Need::Resolutions,
    Need::BookShards,
    Need::Lifecycle,
    Need::Catalogue,
];

/// `need`'s place in [`NEEDS`]. The match names every need, so a new one does not compile until
/// it is listed there too.
const fn need_index(need: Need) -> usize {
    match need {
        Need::TakerTrades => 0,
        Need::WalletActivity => 1,
        Need::Resolutions => 2,
        Need::BookShards => 3,
        Need::Lifecycle => 4,
        Need::Catalogue => 5,
    }
}

const _: () = {
    let mut index = 0;
    while index < NEEDS.len() {
        assert!(need_index(NEEDS[index]) == index);
        index += 1;
    }
};

/// The parts `need` alone needs.
fn parts_of(need: Need) -> BTreeSet<SourcePart> {
    needed(&SourceInterest {
        parts: BTreeSet::from([need]),
        ..SourceInterest::default()
    })
}

/// Whether `off` takes `need` from a source serving `parts`: one of them that `need` needs is
/// off.
fn takes(need: Need, parts: &[SourcePart], off: &BTreeSet<SourcePart>) -> bool {
    parts_of(need)
        .iter()
        .any(|part| parts.contains(part) && off.contains(part))
}

/// `interest` less every need that a part of `parts` serves while it is switched `off`: what
/// a source that follows the interest by itself is handed, so `POLYZING_SOURCES` stops it as it
/// stops the controller's own parts. A need goes whole: the chain task follows a wallet on S2
/// and S3 together, so switching either off stops both.
#[must_use]
pub fn served(
    interest: &Arc<SourceInterest>,
    parts: &[SourcePart],
    off: &BTreeSet<SourcePart>,
) -> Arc<SourceInterest> {
    without(interest, |need| takes(need, parts, off))
}

/// `interest` less the needs `dropped` holds for.
fn without(interest: &Arc<SourceInterest>, dropped: impl Fn(Need) -> bool) -> Arc<SourceInterest> {
    if !interest.parts.iter().any(|need| dropped(*need)) {
        return Arc::clone(interest);
    }
    let mut kept = SourceInterest::clone(interest);
    kept.parts.retain(|need| !dropped(*need));
    Arc::new(kept)
}

/// The parts health reads as off: those `off` names, and each part of a source that follows the
/// interest whose every need `off` takes from that source (see [`served`]). Switching S2 off stops
/// S3 and positions as well, since they serve only the followed wallets.
#[must_use]
pub fn switched_off(off: &BTreeSet<SourcePart>) -> BTreeSet<SourcePart> {
    let mut all = off.clone();
    for (reads, serves) in FOLLOWERS {
        for part in reads {
            let mut needs = NEEDS
                .into_iter()
                .filter(|need| parts_of(*need).contains(part))
                .peekable();
            if needs.peek().is_some() && needs.all(|need| takes(need, serves, off)) {
                all.insert(*part);
            }
        }
    }
    all
}

/// `interest` less each need no source serves or acts on: wallet activity with no wallet to
/// follow, which starts nothing; and a need the chain task does not serve, so neither do the
/// reconciler and failover, that no part outside them that is on serves. Health reads it, so the
/// parts such a need shares with others, heads, the reconciler and failover, read idle rather
/// than from sources that do not serve it.
#[must_use]
pub fn still_served(
    interest: &Arc<SourceInterest>,
    off: &BTreeSet<SourcePart>,
) -> Arc<SourceInterest> {
    let followed = |part: &SourcePart| FOLLOWERS.iter().any(|(_, serves)| serves.contains(part));
    without(interest, |need| {
        let nothing_to_do = need == Need::WalletActivity && interest.wallets.is_empty();
        let unserved = takes(need, &CHAIN_TASK, off)
            && parts_of(need)
                .iter()
                .all(|part| followed(part) || off.contains(part));
        nothing_to_do || unserved
    })
}

/// A source that follows the interest by itself, such as the chain task: the parts it serves,
/// and the watch it follows, on which the controller hands it what it serves (see [`served`]).
#[derive(Debug)]
pub struct Served {
    /// The parts it serves.
    pub parts: &'static [SourcePart],
    /// Its interest.
    pub interest: watch::Sender<Arc<SourceInterest>>,
}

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

/// How health reads the resolutions poller while it is demanded.
#[derive(Clone, Copy, Debug)]
struct Polling {
    /// When the demand began: the controller's first report of it.
    since: UtcMillis,
    /// The poller's polls then. Those polls, and any of an earlier run, say nothing about the
    /// demand.
    base: Polls,
    /// The newest run the controller has read since then.
    run: u64,
    /// When the controller first read that run; `since` for the run of `base`.
    run_seen: UtcMillis,
}

/// What a [`Controller`] controls, and where it reports.
#[derive(Debug)]
pub struct ControllerDeps {
    /// The clock.
    pub clock: Arc<dyn Clock>,
    /// The catalogue.
    pub catalogue: Catalogue,
    /// The market state: book shards and the lifecycle socket.
    pub market_state: MarketState,
    /// The parts `POLYZING_SOURCES` switched off.
    pub off: BTreeSet<SourcePart>,
    /// The interest health reads (see [`effective`]).
    pub effective: watch::Sender<Arc<SourceInterest>>,
    /// The readings health reads.
    pub reports: watch::Sender<BTreeMap<SourcePart, Reading>>,
}

/// A detector registration as the market state knows it: its rule version and token.
type BookKey = (RuleId, RuleVersion, TokenId);

const fn book_key(registration: &Registration) -> BookKey {
    (
        registration.rule_id,
        registration.rule_version,
        registration.token,
    )
}

/// The tenant limits detector registrations are checked against.
#[derive(Clone)]
struct TenantLimits(Arc<dyn Entitlements>);

impl fmt::Debug for TenantLimits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TenantLimits")
    }
}

/// The book shards' detector registrations, as the market state holds them.
#[derive(Debug)]
struct Books {
    /// The registrations the market state took.
    held: BTreeSet<BookKey>,
    /// The registrations wanted at the last sync that it did not take.
    unheld: usize,
    /// The engine's interest at the last sync, and whether book shards ran then. A turn that
    /// finds both unchanged registers nothing, so a refused registration is tried again only
    /// once the interest changes.
    synced: Option<(Arc<SourceInterest>, bool)>,
    /// The registrations refused since the controller started.
    refused: u64,
    /// Since when the CLOB sockets have been wanted and not all connected.
    waiting_since: Option<UtcMillis>,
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
    /// The sources that follow the interest by themselves.
    served: Vec<Served>,
    /// The tenant limits; without them every tenant has the self-host defaults.
    entitlements: Option<TenantLimits>,
    /// The book shards' registrations.
    books: Books,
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
            served: Vec::new(),
            entitlements: None,
            books: Books {
                held: BTreeSet::new(),
                unheld: 0,
                synced: None,
                refused: 0,
                waiting_since: None,
            },
        }
    }

    /// The controller checking each detector registration against its tenant's limits from
    /// `entitlements`.
    #[must_use]
    pub fn with_entitlements(mut self, entitlements: Arc<dyn Entitlements>) -> Self {
        self.entitlements = Some(TenantLimits(entitlements));
        self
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

    /// The controller handing each of `served` the interest it serves, at each turn.
    #[must_use]
    pub fn with_served(mut self, served: Vec<Served>) -> Self {
        self.served = served;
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
            self.serve(&engine);
            let wanted = effective(
                &still_served(&engine, &self.deps.off),
                picker_until.is_some(),
            );
            let demanded = needed(&wanted);
            self.publish(wanted);
            let running = running(&demanded, &self.deps.off);
            self.apply(&engine, &running).await;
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

    /// Hands each served source what it serves of the engine's interest, when that changed.
    fn serve(&self, engine: &Arc<SourceInterest>) {
        for source in &self.served {
            let kept = served(engine, source.parts, &self.deps.off);
            source.interest.send_if_modified(|current| {
                let changed = !Arc::ptr_eq(current, &kept) && **current != *kept;
                if changed {
                    *current = kept;
                }
                changed
            });
        }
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

    /// Starts what `running` holds and stops the rest; book shards follow `engine`'s detector
    /// registrations.
    async fn apply(&mut self, engine: &Arc<SourceInterest>, running: &BTreeSet<SourcePart>) {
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
        let books = running.contains(&SourcePart::ClobBooks);
        self.sync_books(engine, books).await;
    }

    /// Brings the market state's registrations to `engine`'s while book shards `run`, and to
    /// none otherwise; see the module doc.
    async fn sync_books(&mut self, engine: &Arc<SourceInterest>, run: bool) {
        let unchanged = self
            .books
            .synced
            .as_ref()
            .is_some_and(|(synced, ran)| *ran == run && Arc::ptr_eq(synced, engine));
        if unchanged {
            return;
        }
        self.books.synced = Some((Arc::clone(engine), run));
        let wanted: BTreeMap<BookKey, Registration> = if run {
            engine
                .detectors
                .iter()
                .map(|registration| (book_key(registration), *registration))
                .collect()
        } else {
            BTreeMap::new()
        };
        let lost: Vec<BookKey> = self
            .books
            .held
            .iter()
            .filter(|key| !wanted.contains_key(key))
            .copied()
            .collect();
        // New keys first, so a version that keeps an old version's keys takes their observations
        // over before the old version lets them go. A key refused for a limit is decided once
        // the lost keys have made room: an edit that swaps one key for another at the limit fits
        // then.
        let mut over_limit = Vec::new();
        for (key, registration) in &wanted {
            if !self.books.held.contains(key) {
                match self.try_register(*registration).await {
                    Err(WatchError::Register(RegisterError::Limit(_))) if !lost.is_empty() => {
                        over_limit.push(*registration);
                    }
                    outcome => self.settle(registration, outcome),
                }
            }
        }
        // The lost keys let go of their detectors but keep holding their tokens while the
        // refused keys are tried again, so a token wanted throughout keeps its socket and book.
        // Only then do they let go of the tokens; a version that stays keeps its other tokens'
        // books, windows and open incidents, and a shard left with no token closes.
        for (rule, version, token) in &lost {
            self.deps.market_state.detach(*rule, *version, token);
        }
        for registration in &over_limit {
            let outcome = self.try_register(*registration).await;
            self.settle(registration, outcome);
        }
        for key in &lost {
            let (rule, version, token) = key;
            self.deps
                .market_state
                .unregister_token(*rule, *version, token);
            self.books.held.remove(key);
        }
        self.books.unheld = wanted.len().saturating_sub(self.books.held.len());
    }

    /// Registers `registration` under its tenant's limits.
    async fn try_register(&mut self, registration: Registration) -> Result<(), WatchError> {
        let limits = self.limits(registration.tenant);
        self.deps
            .market_state
            .register(registration, &limits, None)
            .await
    }

    /// `tenant`'s limits; the self-host defaults without entitlements.
    fn limits(&self, tenant: TenantId) -> Limits {
        self.entitlements
            .as_ref()
            .map_or_else(Limits::default, |entitlements| {
                entitlements.0.limits(tenant)
            })
    }

    /// Records how registering `registration` ended: held, or refused, which is logged and
    /// counted and leaves it unheld until the interest changes.
    fn settle(&mut self, registration: &Registration, outcome: Result<(), WatchError>) {
        match outcome {
            Ok(()) => {
                self.books.held.insert(book_key(registration));
            }
            Err(error) => {
                self.books.refused = self.books.refused.saturating_add(1);
                metrics::counter!("clob_book_registrations_refused_total").increment(1);
                tracing::warn!(
                    rule = %registration.rule_id,
                    version = registration.rule_version.get(),
                    token = %registration.token,
                    %error,
                    "the market state refused a detector registration"
                );
            }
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
        let stats = self.deps.market_state.stats();
        let lifecycle = running.contains(&SourcePart::ClobLifecycle);
        if lifecycle {
            let reading = lifecycle_reading(stats, &mut self.waiting_since, now);
            readings.insert(SourcePart::ClobLifecycle, reading);
        }
        if running.contains(&SourcePart::ClobBooks) {
            // A shard count past u64::MAX cannot happen; saturating keeps the reading honest.
            let shards = u64::try_from(self.deps.market_state.shard_count()).unwrap_or(u64::MAX);
            let sockets = shards.saturating_add(u64::from(lifecycle));
            let reading = books_reading(stats, sockets, &mut self.books, now);
            readings.insert(SourcePart::ClobBooks, reading);
        } else {
            self.books.waiting_since = None;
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
    /// serving, so it stays starting. A demand that was not there at the last report begins
    /// `now`, with the polls as they are now.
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
            Some(polling) => Polling {
                run: polls.run,
                run_seen: now,
                ..polling
            },
            None => Polling {
                since: now,
                base: polls,
                run: polls.run,
                run_seen: now,
            },
        };
        self.polling = Some(polling);
        resolutions_reading(polling, polls, now)
    }
}

/// A demanded [`NOT_WIRED`] part's reading: down, since nothing serves it.
fn unwired(part: SourcePart) -> Reading {
    noted(
        Condition::Down,
        &format!("not available in this build: {part} is not wired yet"),
    )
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

/// The demanded resolutions poller's reading at `now` from its `polls`, counting only the polls
/// that ended since the demand of `polling` began: stale once [`RESOLUTIONS_FAILED_POLLS`] of
/// them failed in a row, or once it has gone [`RESOLUTIONS_SILENT_AFTER`] without a successful
/// one, from the demand or from when the controller first read a later run; otherwise healthy
/// after a successful one, and starting before.
fn resolutions_reading(polling: Polling, polls: Polls, now: UtcMillis) -> Reading {
    // A later run's polls all ended since the demand began; of the demand's own run, those past
    // the count it had then. Within one millisecond only the count tells them apart.
    let ended = if polls.run > polling.base.run {
        polls.ended
    } else {
        polls.ended.saturating_sub(polling.base.ended)
    };
    let failed = u64::from(polls.failed_in_a_row).min(ended);
    if failed >= u64::from(RESOLUTIONS_FAILED_POLLS) {
        return noted(
            Condition::Stale,
            &format!("{failed} resolutions polls in a row failed"),
        );
    }
    // Every poll succeeds or fails: when more polls ended since the demand began than failed in
    // a row, the latest success is one of them.
    let success = polls.last_success.filter(|_| ended > failed);
    let quiet = now.saturating_duration_since(success.unwrap_or(polling.run_seen));
    if quiet < RESOLUTIONS_SILENT_AFTER {
        return match success {
            Some(_) => Reading::from(Condition::Healthy),
            None => noted(Condition::Starting, "waiting for the first poll"),
        };
    }
    let seconds = quiet.as_secs();
    let note = match success {
        Some(_) => format!("no successful resolutions poll for {seconds} s"),
        None if polling.run_seen == polling.since => {
            format!("no successful resolutions poll in the {seconds} s since it was needed")
        }
        None => format!("no successful resolutions poll in the {seconds} s since its run began"),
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
    sockets_reading(stats, 1, waiting_since, now)
}

/// The book shards' reading at `now`: down while the market state took none of the wanted
/// registrations; otherwise read from `stats`, the counters of every CLOB socket summed, with
/// `sockets` of them open when all are connected (see [`sockets_reading`]), and degraded
/// while connected with some registrations refused. The market state sums its sockets'
/// counters, so the lifecycle socket reads connected while any CLOB socket is, and book shards
/// once every one is.
fn books_reading(stats: ShardStats, sockets: u64, books: &mut Books, now: UtcMillis) -> Reading {
    if books.held.is_empty() && books.unheld > 0 {
        books.waiting_since = None;
        return noted(
            Condition::Down,
            &format!("every detector registration was refused ({})", books.unheld),
        );
    }
    let reading = sockets_reading(stats, sockets, &mut books.waiting_since, now);
    if books.unheld > 0 && reading.condition == Condition::Healthy {
        return noted(
            Condition::Degraded,
            &format!("{} detector registrations refused", books.unheld),
        );
    }
    reading
}

/// The reading of `sockets` CLOB sockets from their summed counters at `now`: every one
/// connected, or waiting since `waiting_since` (wanted and not connected yet, or dropped), which
/// is down after [`RECONNECT_GRACE`].
fn sockets_reading(
    stats: ShardStats,
    sockets: u64,
    waiting_since: &mut Option<UtcMillis>,
    now: UtcMillis,
) -> Reading {
    if stats.connects.saturating_sub(stats.disconnects) >= sockets {
        *waiting_since = None;
        return Reading::from(Condition::Healthy);
    }
    let doing = if stats.connects < sockets {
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
    use polyzing_core::ids::Wallet;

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
        let all: BTreeSet<SourcePart> = SourcePart::ALL.into_iter().collect();
        assert_eq!(running(&demanded(&every, false), &none), all);
        // A wallet rule alone runs the chain parts that follow wallets.
        let wallets = interest(&[Need::WalletActivity]);
        assert_eq!(
            running(&demanded(&wallets, false), &none),
            set(&[
                SourcePart::ChainWalletFills,
                SourcePart::ChainWalletTransfers,
                SourcePart::ChainHeads,
                SourcePart::Positions,
                SourcePart::Reconciler,
                SourcePart::Failover,
            ])
        );
    }

    #[test]
    fn a_part_reads_off_once_every_need_it_serves_is_taken_from_its_source() {
        use SourcePart::*;
        assert!(switched_off(&BTreeSet::new()).is_empty());
        // S3 and positions serve only the followed wallets, which S2 off takes.
        assert_eq!(
            switched_off(&set(&[ChainWalletFills])),
            set(&[ChainWalletFills, ChainWalletTransfers, Positions])
        );
        assert_eq!(
            switched_off(&set(&[Positions])),
            set(&[ChainWalletFills, ChainWalletTransfers, Positions])
        );
        // Heads serve every chain need, so the reconciler and failover have nothing left.
        let mut everything = set(&CHAIN_TASK);
        everything.extend([Reconciler, Failover]);
        assert_eq!(switched_off(&set(&[ChainHeads])), everything);
        // The reconciler and failover still serve the wallets without S1; heads still serve
        // S1 to S3 without S4.
        for alone in [ChainTrades, ChainResolutions, Reconciler, Failover] {
            assert_eq!(switched_off(&set(&[alone])), set(&[alone]), "{alone}");
        }
        // Parts outside the chain sources take nothing from them.
        let outside = set(&[Resolutions, GammaCatalogue, ClobBooks, ClobLifecycle]);
        assert_eq!(switched_off(&outside), outside);
    }

    #[test]
    fn health_reads_only_the_needs_some_source_serves() {
        use SourcePart::*;
        let mut following = SourceInterest::clone(&interest(&[
            Need::WalletActivity,
            Need::Resolutions,
            Need::Catalogue,
        ]));
        following.wallets.insert(Wallet::from_bytes([0x11; 20]), 1);
        let wallet_rule = Arc::new(following);
        assert!(Arc::ptr_eq(
            &still_served(&wallet_rule, &BTreeSet::new()),
            &wallet_rule
        ));
        // Without S2 nothing follows the wallet; S4 still serves the resolutions.
        assert_eq!(
            still_served(&wallet_rule, &set(&[ChainWalletFills])).parts,
            [Need::Resolutions, Need::Catalogue].into_iter().collect()
        );
        // Without S4 the poller serves resolutions, until it is off as well.
        assert_eq!(
            still_served(&wallet_rule, &set(&[ChainResolutions])).parts,
            wallet_rule.parts
        );
        assert_eq!(
            still_served(&wallet_rule, &set(&[ChainResolutions, Resolutions])).parts,
            [Need::WalletActivity, Need::Catalogue]
                .into_iter()
                .collect()
        );
        // The reconciler or failover off leaves the chain task serving every need.
        for off in [Reconciler, Failover] {
            assert!(Arc::ptr_eq(
                &still_served(&wallet_rule, &set(&[off])),
                &wallet_rule
            ));
        }
        let trades = interest(&[Need::TakerTrades]);
        assert!(still_served(&trades, &set(&[ChainTrades])).parts.is_empty());
    }

    #[test]
    fn wallet_activity_with_no_wallet_needs_nothing_of_health() {
        let none = BTreeSet::new();
        let empty_list = interest(&[Need::WalletActivity, Need::Catalogue]);
        assert_eq!(
            still_served(&empty_list, &none).parts,
            [Need::Catalogue].into_iter().collect()
        );
        // A wallet on the list makes it wallet activity again.
        let mut one = SourceInterest::clone(&empty_list);
        one.wallets.insert(Wallet::from_bytes([0x11; 20]), 1);
        let one = Arc::new(one);
        assert!(Arc::ptr_eq(&still_served(&one, &none), &one));
    }

    #[test]
    fn served_sources_follow_the_interest_unchanged_while_nothing_is_switched_off() {
        let every = interest(&[
            Need::TakerTrades,
            Need::WalletActivity,
            Need::Resolutions,
            Need::Catalogue,
        ]);
        let none = BTreeSet::new();
        assert!(Arc::ptr_eq(&served(&every, &CHAIN_TASK, &none), &every));
        // A part the source does not serve leaves it alone.
        let catalogue_off = set(&[SourcePart::GammaCatalogue, SourcePart::Reconciler]);
        assert!(Arc::ptr_eq(
            &served(&every, &CHAIN_TASK, &catalogue_off),
            &every
        ));
        let idle = interest(&[]);
        assert!(
            served(&idle, &CHAIN_TASK, &set(&SourcePart::ALL))
                .parts
                .is_empty()
        );
    }

    #[test]
    fn a_switched_off_part_takes_every_need_it_serves_from_the_source() {
        let every = interest(&[
            Need::TakerTrades,
            Need::WalletActivity,
            Need::Resolutions,
            Need::Catalogue,
        ]);
        let parts = |off: &[SourcePart], serves: &[SourcePart]| {
            served(&every, serves, &set(off)).parts.clone()
        };
        let all = |needs: &[Need]| needs.iter().copied().collect::<BTreeSet<Need>>();
        // Heads serve every chain need: only the catalogue is left.
        assert_eq!(
            parts(&[SourcePart::ChainHeads], &CHAIN_TASK),
            all(&[Need::Catalogue])
        );
        // Either wallet stream takes the followed wallets, S2 and S3 together.
        assert_eq!(
            parts(&[SourcePart::ChainWalletTransfers], &CHAIN_TASK),
            all(&[Need::TakerTrades, Need::Resolutions, Need::Catalogue])
        );
        assert_eq!(
            parts(&[SourcePart::ChainTrades], &CHAIN_TASK),
            all(&[Need::WalletActivity, Need::Resolutions, Need::Catalogue])
        );
        // The reconciler switched off keeps the chain following wallets, and stops itself.
        let reconciler = [&CHAIN_TASK[..], &[SourcePart::Reconciler]].concat();
        assert_eq!(
            parts(&[SourcePart::Reconciler], &CHAIN_TASK),
            all(&[
                Need::TakerTrades,
                Need::WalletActivity,
                Need::Resolutions,
                Need::Catalogue,
            ])
        );
        assert_eq!(
            parts(&[SourcePart::Reconciler], &reconciler),
            all(&[Need::Resolutions, Need::Catalogue])
        );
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

    /// Health's reading of a demand that began at `since`, when the poller had `base`.
    fn polling(since: UtcMillis, base: Polls) -> Polling {
        Polling {
            since,
            base,
            run: base.run,
            run_seen: since,
        }
    }

    #[test]
    fn resolutions_read_healthy_after_a_poll_and_stale_on_failures_or_silence() {
        let demand = polling(
            at(0),
            Polls {
                run: 1,
                ..Polls::default()
            },
        );
        let polls = |last: Option<i64>, failed| Polls {
            run: 1,
            ended: u64::from(failed) + u64::from(last.is_some()),
            last_success: last.map(at),
            failed_in_a_row: failed,
        };
        let reading = |polls, now| resolutions_reading(demand, polls, now);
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
    fn polls_that_ended_before_the_demand_say_nothing_about_it() {
        let before = Polls {
            run: 1,
            ended: 4,
            last_success: Some(at(10)),
            failed_in_a_row: 3,
        };
        let demand = polling(at(10), before);
        let reading = resolutions_reading(demand, before, at(20));
        assert_eq!(reading.condition, Condition::Starting);
        // A poll that ends in the millisecond the demand began is after it: the count says so.
        let succeeded = Polls {
            ended: 5,
            failed_in_a_row: 0,
            ..before
        };
        assert_eq!(
            resolutions_reading(demand, succeeded, at(20)).condition,
            Condition::Healthy
        );
        // The failures before the demand are not counted with the ones after it.
        let failed = Polls {
            ended: 6,
            failed_in_a_row: 5,
            ..before
        };
        assert_eq!(
            resolutions_reading(demand, failed, at(20)).condition,
            Condition::Starting
        );
        let failing = Polls {
            ended: 7,
            failed_in_a_row: 6,
            ..before
        };
        assert_eq!(
            resolutions_reading(demand, failing, at(20)).note.as_deref(),
            Some("3 resolutions polls in a row failed")
        );
    }

    #[test]
    fn a_later_run_is_read_whole_and_its_silence_from_when_it_was_seen() {
        let earlier = Polls {
            run: 1,
            ended: 6,
            last_success: Some(at(5)),
            failed_in_a_row: 5,
        };
        let restarted = Polling {
            run: 2,
            run_seen: at(400),
            ..polling(at(0), earlier)
        };
        let fresh = Polls {
            run: 2,
            ..Polls::default()
        };
        let reading = resolutions_reading(restarted, fresh, at(400));
        assert_eq!(reading.condition, Condition::Starting);
        assert_eq!(reading.note.as_deref(), Some("waiting for the first poll"));
        let silent = resolutions_reading(restarted, fresh, at(700));
        assert_eq!(
            silent.note.as_deref(),
            Some("no successful resolutions poll in the 300 s since its run began")
        );
        // Its first poll succeeded before the controller saw the run.
        let succeeded = Polls {
            ended: 1,
            last_success: Some(at(399)),
            ..fresh
        };
        assert_eq!(
            resolutions_reading(restarted, succeeded, at(400)).condition,
            Condition::Healthy
        );
    }

    /// A controller over clients that reach nothing, which only resolution demand never calls.
    mod running {
        use polyzing_core::seams::{StopTrigger, stop_signal};
        use polyzing_engine::engine::{Engine, EngineHandle};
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

        /// The longest, in real time, the controller may take to make a check.
        const PATIENCE: Duration = Duration::from_secs(30);

        type Readings = watch::Receiver<BTreeMap<SourcePart, Reading>>;

        /// A running controller reading a hand-fed `Polls` watch, and the demand it follows. The
        /// controller is the clock's only sleeper: it waits for its next check once it has
        /// reported the last, so each step's reading is the controller's at the new time.
        struct Harness {
            clock: ManualClock,
            readings: Readings,
            polls: watch::Sender<Polls>,
            demand: watch::Sender<Arc<SourceInterest>>,
            stop: StopTrigger,
            task: JoinHandle<()>,
            _engine: (Engine, EngineHandle),
            _dir: TempDir,
        }

        /// The interest of a resolution rule when `on`, else of no rule.
        fn demand(on: bool) -> Arc<SourceInterest> {
            interest(if on { &[Need::Resolutions] } else { &[] })
        }

        /// The polls of `run` after `ended` polls, the last `failed` of them failed.
        fn polls(run: u64, ended: u64, last_success: Option<UtcMillis>, failed: u32) -> Polls {
            Polls {
                run,
                ended,
                last_success,
                failed_in_a_row: failed,
            }
        }

        impl Harness {
            async fn start(demanded: bool) -> Self {
                let clock = ManualClock::new(START);
                let shared: Arc<dyn Clock> = Arc::new(clock.clone());
                let dir = TempDir::new().unwrap();
                let store = SqliteStore::open(&dir.path().join("polyzing.db"), Arc::clone(&shared))
                    .await
                    .unwrap();
                let (engine, handle) = Engine::new();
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
                    resnapshots: Resnapshots::new(http, origin, budget, Arc::clone(&shared))
                        .unwrap(),
                    edges: Arc::new(handle.clone()),
                    hints: broadcast::channel(4).0,
                });
                let wanted = demand(demanded);
                let (effective, _) = watch::channel(Arc::clone(&wanted));
                let (reports, readings) = watch::channel(BTreeMap::new());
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
                let (demand, interest_rx) = watch::channel(wanted);
                let (stop, signal) = stop_signal();
                let task = tokio::spawn(controller.run(interest_rx, signal));
                let harness = Self {
                    clock,
                    readings,
                    polls,
                    demand,
                    stop,
                    task,
                    _engine: (engine, handle),
                    _dir: dir,
                };
                harness.settled().await;
                harness
            }

            /// Waits until the controller waits for its next check, every check before reported.
            async fn settled(&self) {
                tokio::time::timeout(PATIENCE, self.clock.wait_for_sleepers(1))
                    .await
                    .unwrap();
            }

            /// The resolutions reading last reported.
            fn reading(&self) -> Option<Reading> {
                self.readings
                    .borrow()
                    .get(&SourcePart::Resolutions)
                    .cloned()
            }

            /// The condition of the resolutions reading last reported.
            fn condition(&self) -> Option<Condition> {
                self.reading().map(|reading| reading.condition)
            }

            /// Moves the clock by `by`, waits for the controller's check at the new time, and
            /// returns its resolutions reading.
            async fn step(&self, by: Duration) -> Option<Reading> {
                self.clock.advance(by);
                self.settled().await;
                self.reading()
            }

            /// Sets the demand, waits for the controller's check of it, and returns its
            /// resolutions reading: `None` once it is not demanded.
            async fn demand(&mut self, on: bool) -> Option<Reading> {
                self.demand.send_replace(demand(on));
                tokio::time::timeout(
                    PATIENCE,
                    self.readings
                        .wait_for(|readings| readings.contains_key(&SourcePart::Resolutions) == on),
                )
                .await
                .unwrap()
                .unwrap();
                self.settled().await;
                self.reading()
            }

            async fn stop(self) {
                self.stop.stop();
                tokio::time::timeout(Duration::from_secs(30), self.task)
                    .await
                    .unwrap()
                    .unwrap();
            }
        }

        #[tokio::test]
        async fn a_demanded_resolutions_poller_is_healthy_after_a_poll_and_stale_on_failures() {
            let h = Harness::start(true).await;
            let waiting = h.reading().unwrap();
            assert_eq!(waiting.condition, Condition::Starting);
            assert_eq!(waiting.note.as_deref(), Some("waiting for the first poll"));
            h.step(CHECK_EVERY).await;
            h.polls.send_replace(polls(1, 1, Some(h.clock.now()), 0));
            h.step(CHECK_EVERY).await;
            assert_eq!(h.condition(), Some(Condition::Healthy));
            h.polls.send_modify(|polls| {
                polls.ended += u64::from(RESOLUTIONS_FAILED_POLLS);
                polls.failed_in_a_row = RESOLUTIONS_FAILED_POLLS;
            });
            let failing = h.step(CHECK_EVERY).await.unwrap();
            assert_eq!(failing.condition, Condition::Stale);
            assert_eq!(
                failing.note.as_deref(),
                Some("3 resolutions polls in a row failed")
            );
            // A restarted poller's run starts afresh: the earlier run's failures are not its own.
            h.polls.send_replace(polls(2, 0, None, 0));
            h.step(CHECK_EVERY).await;
            assert_eq!(h.condition(), Some(Condition::Starting));
            h.stop().await;
        }

        #[tokio::test]
        async fn a_restart_that_succeeds_between_two_checks_reads_healthy() {
            let h = Harness::start(true).await;
            h.step(CHECK_EVERY).await;
            h.polls.send_replace(polls(1, 3, None, 3));
            h.step(CHECK_EVERY).await;
            assert_eq!(h.condition(), Some(Condition::Stale));
            // Run 2 starts and its first poll succeeds before the controller looks again.
            h.polls.send_replace(polls(2, 1, Some(h.clock.now()), 0));
            h.step(CHECK_EVERY).await;
            assert_eq!(h.condition(), Some(Condition::Healthy));
            h.stop().await;
        }

        #[tokio::test]
        async fn a_success_in_the_millisecond_demand_began_counts_and_an_older_one_does_not() {
            let mut h = Harness::start(false).await;
            h.polls.send_replace(polls(1, 1, Some(START), 0));
            assert_eq!(h.step(CHECK_EVERY).await, None);
            let began = h.clock.now();
            let entered = h.demand(true).await;
            assert_eq!(
                entered.map(|reading| reading.condition),
                Some(Condition::Starting)
            );
            // The next poll ends in the very millisecond the demand began.
            h.polls.send_replace(polls(1, 2, Some(began), 0));
            h.step(CHECK_EVERY).await;
            assert_eq!(h.condition(), Some(Condition::Healthy));
            h.stop().await;
        }

        #[tokio::test]
        async fn failures_from_before_the_demand_do_not_follow_it_back() {
            let mut h = Harness::start(true).await;
            h.polls.send_replace(polls(1, 3, None, 3));
            h.step(CHECK_EVERY).await;
            assert_eq!(h.condition(), Some(Condition::Stale));
            assert_eq!(h.demand(false).await, None);
            let back = h.demand(true).await;
            assert_eq!(
                back.map(|reading| reading.condition),
                Some(Condition::Starting)
            );
            // Two new failures are retried; the third is an outage.
            h.polls.send_replace(polls(1, 5, None, 5));
            h.step(CHECK_EVERY).await;
            assert_eq!(h.condition(), Some(Condition::Starting));
            h.polls.send_replace(polls(1, 6, None, 6));
            let failing = h.step(CHECK_EVERY).await.unwrap();
            assert_eq!(failing.condition, Condition::Stale);
            assert_eq!(
                failing.note.as_deref(),
                Some("3 resolutions polls in a row failed")
            );
            h.stop().await;
        }

        #[tokio::test]
        async fn renewed_demand_without_a_poll_goes_stale_only_after_the_silence() {
            let mut h = Harness::start(true).await;
            h.polls.send_replace(polls(1, 3, None, 3));
            h.step(CHECK_EVERY).await;
            assert_eq!(h.condition(), Some(Condition::Stale));
            assert_eq!(h.demand(false).await, None);
            h.step(CHECK_EVERY).await;
            h.demand(true).await;
            h.step(RESOLUTIONS_SILENT_AFTER.saturating_sub(CHECK_EVERY))
                .await;
            assert_eq!(h.condition(), Some(Condition::Starting));
            let silent = h.step(CHECK_EVERY).await.unwrap();
            assert_eq!(silent.condition, Condition::Stale);
            assert_eq!(
                silent.note.as_deref(),
                Some("no successful resolutions poll in the 300 s since it was needed")
            );
            h.stop().await;
        }

        #[tokio::test]
        async fn a_success_while_not_demanded_says_nothing_about_renewed_demand() {
            let mut h = Harness::start(true).await;
            assert_eq!(h.condition(), Some(Condition::Starting));
            assert_eq!(h.demand(false).await, None);
            h.polls.send_replace(polls(1, 1, Some(h.clock.now()), 0));
            h.step(CHECK_EVERY).await;
            let back = h.demand(true).await;
            assert_eq!(
                back.map(|reading| reading.condition),
                Some(Condition::Starting)
            );
            h.stop().await;
        }

        #[tokio::test]
        async fn a_restart_long_after_the_demand_began_reads_starting_not_stale() {
            let h = Harness::start(true).await;
            h.step(CHECK_EVERY).await;
            h.polls.send_replace(polls(1, 1, Some(h.clock.now()), 0));
            h.step(CHECK_EVERY).await;
            assert_eq!(h.condition(), Some(Condition::Healthy));
            // 299 s after that success: healthy still, the demand itself 300 s old.
            h.step(RESOLUTIONS_SILENT_AFTER.saturating_sub(CHECK_EVERY * 2))
                .await;
            assert_eq!(h.condition(), Some(Condition::Healthy));
            h.polls.send_replace(polls(1, 2, Some(h.clock.now()), 0));
            h.step(CHECK_EVERY).await;
            assert_eq!(h.condition(), Some(Condition::Healthy));
            // The poller restarts more than the silence after the demand began, its first poll
            // not ended yet.
            h.polls.send_replace(polls(2, 0, None, 0));
            h.step(CHECK_EVERY).await;
            assert_eq!(h.condition(), Some(Condition::Starting));
            h.stop().await;
        }
    }

    fn book_key_of(rule: u32, token: &str) -> BookKey {
        (
            format!("rul_{rule:032x}").parse().unwrap(),
            RuleVersion::new(1).unwrap(),
            token.parse().unwrap(),
        )
    }

    /// Book shards holding `held` registrations, with `unheld` refused.
    fn holding(held: u32, unheld: usize) -> Books {
        Books {
            held: (0..held).map(|rule| book_key_of(rule, "1001")).collect(),
            unheld,
            synced: None,
            refused: 0,
            waiting_since: None,
        }
    }

    fn open(connects: u64, disconnects: u64) -> ShardStats {
        ShardStats {
            connects,
            disconnects,
            ..ShardStats::default()
        }
    }

    #[test]
    fn book_shards_read_healthy_once_every_clob_socket_is_connected() {
        let mut books = holding(2, 0);
        // Two book shards and the lifecycle socket, one of them still connecting.
        let connecting = books_reading(open(2, 0), 3, &mut books, at(0));
        assert_eq!(connecting.condition, Condition::Starting);
        assert_eq!(connecting.note.as_deref(), Some("connecting"));
        assert_eq!(
            books_reading(open(3, 0), 3, &mut books, at(1)).condition,
            Condition::Healthy
        );
        // A dropped socket is no outage until the grace has passed.
        assert_eq!(
            books_reading(open(3, 1), 3, &mut books, at(2)).condition,
            Condition::Starting
        );
        let down = books_reading(open(3, 1), 3, &mut books, at(32));
        assert_eq!(down.condition, Condition::Down);
        assert_eq!(down.note.as_deref(), Some("reconnecting for 30 s"));
        // Nothing to watch, so no socket to wait for.
        assert_eq!(
            books_reading(open(0, 0), 0, &mut holding(0, 0), at(0)).condition,
            Condition::Healthy
        );
    }

    #[test]
    fn refused_registrations_degrade_book_shards_or_take_them_down() {
        let some = books_reading(open(1, 0), 1, &mut holding(1, 2), at(0));
        assert_eq!(some.condition, Condition::Degraded);
        assert_eq!(
            some.note.as_deref(),
            Some("2 detector registrations refused")
        );
        // Not connected yet: that is the reading until it is.
        assert_eq!(
            books_reading(open(0, 0), 1, &mut holding(1, 2), at(0)).condition,
            Condition::Starting
        );
        let all = books_reading(open(0, 0), 0, &mut holding(0, 1), at(0));
        assert_eq!(all.condition, Condition::Down);
        assert_eq!(
            all.note.as_deref(),
            Some("every detector registration was refused (1)")
        );
    }

    /// A controller over a fake CLOB that drives its book shards directly.
    mod books {
        use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
        use polyzing_core::clock::SystemClock;
        use polyzing_core::detect::price_move::PriceMove;
        use polyzing_core::detect::registry::{Detector, DetectorSpec};
        use polyzing_core::detect::window::DetectorWindow;
        use polyzing_core::entitlements::{Cap, ConfigEntitlements};
        use polyzing_core::money::Price;
        use polyzing_core::rules::ast::BookPrice;
        use polyzing_core::rules::compile::{MoveDirection, Rearm};
        use polyzing_engine::engine::{Engine, EngineHandle};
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
        use polyzing_testkit::fake_clob::{FakeClob, SocketMessage};
        use polyzing_testkit::tempdir::TempDir;
        use tokio::sync::broadcast;
        use url::Url;

        use super::*;

        const UNREACHABLE: &str = "http://127.0.0.1:9";
        const START: UtcMillis = UtcMillis::from_millis(1_796_181_499_946);

        struct Rig {
            controller: Controller,
            clob: FakeClob,
            _engine: (Engine, EngineHandle),
            _dir: TempDir,
        }

        impl Rig {
            /// A controller whose tenants have `limits`, its market state on a fake CLOB.
            async fn start(limits: Limits) -> Self {
                let shared: Arc<dyn Clock> = Arc::new(ManualClock::new(START));
                let clob = FakeClob::spawn(Arc::clone(&shared)).await.unwrap();
                let dir = TempDir::new().unwrap();
                let store = SqliteStore::open(&dir.path().join("polyzing.db"), Arc::clone(&shared))
                    .await
                    .unwrap();
                let (engine, handle) = Engine::new();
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
                    origin,
                    Arc::clone(&budget),
                    Arc::clone(&shared),
                )
                .unwrap();
                let catalogue =
                    Catalogue::new(gamma, tokens, Arc::new(handle.clone()), Arc::clone(&shared));
                let rest = Url::parse(&clob.rest_origin()).unwrap();
                let market_state = MarketState::new(MarketStateDeps {
                    clock: Arc::clone(&shared),
                    connector: Arc::new(WsConnector::new(Arc::clone(&shared)).unwrap()),
                    ws_url: Url::parse(&clob.ws_url()).unwrap(),
                    resnapshots: Resnapshots::new(http, rest, budget, Arc::clone(&shared)).unwrap(),
                    edges: Arc::new(handle.clone()),
                    hints: broadcast::channel(4).0,
                });
                let (effective, _) = watch::channel(Arc::new(SourceInterest::default()));
                let (reports, _) = watch::channel(BTreeMap::new());
                let controller = Controller::new(ControllerDeps {
                    clock: shared,
                    catalogue,
                    market_state,
                    off: BTreeSet::new(),
                    effective,
                    reports,
                })
                .with_entitlements(Arc::new(ConfigEntitlements::new(limits)));
                Self {
                    controller,
                    clob,
                    _engine: (engine, handle),
                    _dir: dir,
                }
            }

            async fn sync(&mut self, interest: &Arc<SourceInterest>, run: bool) {
                self.controller.sync_books(interest, run).await;
            }

            fn held(&self) -> BTreeSet<BookKey> {
                self.controller.books.held.clone()
            }

            fn shards(&self) -> usize {
                self.controller.deps.market_state.shard_count()
            }

            /// Waits until the first socket subscribes `token`.
            async fn subscribed(&self, token: &str) {
                until("the token's subscription", || {
                    self.clob.messages().iter().any(|sent| names(sent, token))
                })
                .await;
            }

            /// Adds `probe`, on a token of its own, to `wanted` and waits for its subscription,
            /// which goes out after anything earlier syncs sent; then checks that the first socket
            /// is the only one, still open, and unsubscribed nothing.
            async fn first_socket_kept(&mut self, wanted: &[Registration], probe: Registration) {
                let mut with_probe = wanted.to_vec();
                with_probe.push(probe);
                self.sync(&detectors(&with_probe), true).await;
                let token = probe.token.to_string();
                let open = || self.clob.send(|_| true, "PONG");
                until("the probe's subscription or a closed socket", || {
                    open() != 1 || self.clob.messages().iter().any(|sent| names(sent, &token))
                })
                .await;
                let messages = self.clob.messages();
                assert_eq!(open(), 1, "{messages:?}");
                assert!(messages.iter().all(|sent| sent.socket == 0), "{messages:?}");
                assert!(
                    !messages
                        .iter()
                        .any(|sent| sent.message["operation"] == "unsubscribe"),
                    "{messages:?}"
                );
                assert_eq!(self.shards(), 1);
            }

            async fn stop(self) {
                let Self {
                    controller, clob, ..
                } = self;
                controller.deps.market_state.shutdown().await;
                clob.shutdown().await.unwrap();
            }
        }

        /// Rule `rule`'s version `version`: the best bid falling 0.05 within `window` on `token`.
        fn falls(rule: u32, version: u32, token: &str, window: DetectorWindow) -> Registration {
            falls_for(1, rule, version, token, window)
        }

        /// [`falls`] for tenant `tenant`.
        fn falls_for(
            tenant: u32,
            rule: u32,
            version: u32,
            token: &str,
            window: DetectorWindow,
        ) -> Registration {
            Registration {
                tenant: format!("ten_{tenant:032x}").parse().unwrap(),
                rule_id: format!("rul_{rule:032x}").parse().unwrap(),
                rule_version: RuleVersion::new(version).unwrap(),
                token: token.parse().unwrap(),
                spec: DetectorSpec {
                    detector: Detector::PriceMove(PriceMove {
                        price: BookPrice::BestBid,
                        direction: MoveDirection::Down,
                        delta: Price::from_micros(50_000).unwrap(),
                    }),
                    window,
                    rearm: Rearm {
                        clear_after: Duration::from_secs(30),
                        clear_ratio: "0.8".parse().unwrap(),
                    },
                },
            }
        }

        fn detectors(registrations: &[Registration]) -> Arc<SourceInterest> {
            Arc::new(SourceInterest {
                parts: BTreeSet::from([Need::BookShards, Need::Catalogue]),
                detectors: registrations.to_vec(),
                ..SourceInterest::default()
            })
        }

        /// `clob_book_registrations_refused_total` as `exported` renders it.
        fn refused_metric(exported: &PrometheusHandle) -> u64 {
            exported
                .render()
                .lines()
                .find_map(|line| {
                    line.strip_prefix("clob_book_registrations_refused_total ")?
                        .parse()
                        .ok()
                })
                .unwrap_or(0)
        }

        fn keys(registrations: &[Registration]) -> BTreeSet<BookKey> {
            registrations.iter().map(book_key).collect()
        }

        /// Whether `message` names `token`.
        fn names(message: &SocketMessage, token: &str) -> bool {
            message.message["assets_ids"]
                .as_array()
                .is_some_and(|ids| ids.iter().any(|id| id.as_str() == Some(token)))
        }

        /// Waits on the wall clock, up to 30 s, until `check` holds.
        async fn until(what: &str, check: impl Fn() -> bool) {
            let deadline = SystemClock.now().saturating_add(Duration::from_secs(30));
            while !check() {
                assert!(SystemClock.now() < deadline, "no {what} within 30 s");
                SystemClock
                    .sleep_until(SystemClock.now().saturating_add(Duration::from_millis(20)))
                    .await;
            }
        }

        /// The controller's metrics go to a recorder of this test's own, on this thread, so
        /// the process's recorder and its tests see none of them.
        #[test]
        fn a_refused_registration_is_counted_and_the_controller_goes_on() {
            let recorder = PrometheusBuilder::new().build_recorder();
            let exported = recorder.handle();
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            metrics::with_local_recorder(&recorder, || {
                runtime.block_on(refusals_are_counted(&exported));
            });
        }

        async fn refusals_are_counted(exported: &PrometheusHandle) {
            let mut rig = Rig::start(Limits {
                detectors_per_token: Cap::AtMost(1),
                ..Limits::default()
            })
            .await;
            let minute = falls(1, 1, "1001", DetectorWindow::OneMinute);
            // A second key on the same token, past the tenant's one.
            let five = falls(2, 1, "1001", DetectorWindow::FiveMinutes);
            let first = detectors(&[minute, five]);
            rig.sync(&first, true).await;
            assert_eq!(rig.controller.books.refused, 1);
            assert_eq!(refused_metric(exported), 1);
            assert_eq!(rig.held(), keys(&[minute]));
            assert_eq!(rig.controller.books.unheld, 1);
            assert_eq!(rig.shards(), 1);
            // The same interest again tries nothing again.
            rig.sync(&first, true).await;
            assert_eq!(rig.controller.books.refused, 1);

            // A later interest registers a new token and tries the refused one again.
            let other = falls(3, 1, "1002", DetectorWindow::OneMinute);
            rig.sync(&detectors(&[minute, five, other]), true).await;
            assert_eq!(rig.controller.books.refused, 2);
            assert_eq!(refused_metric(exported), 2);
            assert_eq!(rig.held(), keys(&[minute, other]));
            assert_eq!(rig.shards(), 1);

            // An edit: version 2 takes version 1's place on the same shard.
            let edited = falls(1, 2, "1001", DetectorWindow::OneMinute);
            rig.sync(&detectors(&[edited, other]), true).await;
            assert_eq!(rig.held(), keys(&[edited, other]));
            assert_eq!(rig.controller.books.unheld, 0);
            assert_eq!(rig.shards(), 1);
            rig.stop().await;
        }

        #[tokio::test]
        async fn an_edit_that_changes_its_key_at_the_limit_takes_the_old_versions_place() {
            let mut rig = Rig::start(Limits {
                detectors_per_token: Cap::AtMost(1),
                ..Limits::default()
            })
            .await;
            let v1 = falls(1, 1, "1001", DetectorWindow::OneMinute);
            rig.sync(&detectors(&[v1]), true).await;
            assert_eq!(rig.held(), keys(&[v1]));
            // Version 2 watches another window: one key in place of one, which fits once version
            // 1 has let its key go, with no further change of the interest.
            let v2 = falls(1, 2, "1001", DetectorWindow::FiveMinutes);
            rig.sync(&detectors(&[v2]), true).await;
            assert_eq!(rig.held(), keys(&[v2]));
            assert_eq!(rig.controller.books.unheld, 0);
            assert_eq!(rig.controller.books.refused, 0);
            assert_eq!(rig.shards(), 1);
            rig.stop().await;
        }

        #[tokio::test]
        async fn a_key_swap_at_the_limit_keeps_the_tokens_socket() {
            let mut rig = Rig::start(Limits {
                detectors_per_token: Cap::AtMost(1),
                ..Limits::default()
            })
            .await;
            let v1 = falls(1, 1, "1001", DetectorWindow::OneMinute);
            rig.sync(&detectors(&[v1]), true).await;
            until("the token's subscription", || {
                rig.clob.messages().iter().any(|sent| names(sent, "1001"))
            })
            .await;
            // The token is wanted throughout: version 2's key takes version 1's place on the
            // same socket, so the token keeps its book.
            let v2 = falls(1, 2, "1001", DetectorWindow::FiveMinutes);
            rig.sync(&detectors(&[v2]), true).await;
            assert_eq!(rig.held(), keys(&[v2]));
            assert_eq!(rig.controller.books.refused, 0);
            // A token added after the swap goes out after anything the swap sent.
            let other = falls(2, 1, "1002", DetectorWindow::OneMinute);
            rig.sync(&detectors(&[v2, other]), true).await;
            let open = || rig.clob.send(|_| true, "PONG");
            until("the second token's subscription or a closed socket", || {
                open() != 1 || rig.clob.messages().iter().any(|sent| names(sent, "1002"))
            })
            .await;
            let messages = rig.clob.messages();
            assert_eq!(open(), 1, "{messages:?}");
            assert!(messages.iter().all(|sent| sent.socket == 0), "{messages:?}");
            assert!(
                !messages
                    .iter()
                    .any(|sent| sent.message["operation"] == "unsubscribe"),
                "{messages:?}"
            );
            assert_eq!(rig.shards(), 1);
            // Tokens no longer wanted still close their shard.
            rig.sync(&detectors(&[]), true).await;
            assert_eq!(rig.shards(), 0);
            until("the socket's close", || {
                rig.clob.send(|_| true, "PONG") == 0
            })
            .await;
            rig.stop().await;
        }

        fn one_per_token() -> Limits {
            Limits {
                detectors_per_token: Cap::AtMost(1),
                ..Limits::default()
            }
        }

        #[tokio::test]
        async fn two_rules_sharing_a_key_at_the_limit_both_swap_it() {
            let mut rig = Rig::start(one_per_token()).await;
            let a1 = falls(1, 1, "1001", DetectorWindow::OneMinute);
            let b1 = falls(2, 1, "1001", DetectorWindow::OneMinute);
            rig.sync(&detectors(&[a1, b1]), true).await;
            assert_eq!(rig.held(), keys(&[a1, b1]));
            rig.subscribed("1001").await;
            // One change edits both: the 1m key both share goes, the 5m key both want comes.
            let a2 = falls(1, 2, "1001", DetectorWindow::FiveMinutes);
            let b2 = falls(2, 2, "1001", DetectorWindow::FiveMinutes);
            rig.sync(&detectors(&[a2, b2]), true).await;
            assert_eq!(rig.held(), keys(&[a2, b2]));
            assert_eq!(rig.controller.books.refused, 0);
            let probe = falls(3, 1, "1002", DetectorWindow::OneMinute);
            rig.first_socket_kept(&[a2, b2], probe).await;
            rig.stop().await;
        }

        #[tokio::test]
        async fn one_tenants_leaving_key_makes_no_room_for_anothers() {
            let mut rig = Rig::start(one_per_token()).await;
            let first = falls_for(1, 1, 1, "1001", DetectorWindow::OneMinute);
            let second = falls_for(2, 2, 1, "1001", DetectorWindow::OneMinute);
            rig.sync(&detectors(&[first, second]), true).await;
            assert_eq!(rig.held(), keys(&[first, second]));
            rig.subscribed("1001").await;
            // Tenant 1 deletes its rule while tenant 2 edits its own to another key: only tenant
            // 2's old key makes room for its new one.
            let edited = falls_for(2, 2, 2, "1001", DetectorWindow::FiveMinutes);
            rig.sync(&detectors(&[edited]), true).await;
            assert_eq!(rig.held(), keys(&[edited]));
            assert_eq!(rig.controller.books.refused, 0);
            let probe = falls_for(2, 3, 1, "1002", DetectorWindow::OneMinute);
            rig.first_socket_kept(&[edited], probe).await;
            rig.stop().await;
        }

        #[tokio::test]
        async fn a_refused_key_fits_once_every_rule_sharing_the_old_key_lets_go() {
            let mut rig = Rig::start(one_per_token()).await;
            // Two list rules share the 1m key on 1001; a third wants 5m there, past the limit.
            let shared = [
                falls(1, 1, "1001", DetectorWindow::OneMinute),
                falls(1, 1, "1002", DetectorWindow::OneMinute),
                falls(2, 1, "1001", DetectorWindow::OneMinute),
                falls(2, 1, "1002", DetectorWindow::OneMinute),
            ];
            let five = falls(3, 1, "1001", DetectorWindow::FiveMinutes);
            let mut first = shared.to_vec();
            first.push(five);
            rig.sync(&detectors(&first), true).await;
            assert_eq!(rig.held(), keys(&shared));
            assert_eq!(rig.controller.books.refused, 1);
            rig.subscribed("1001").await;
            // The list loses 1001: both rules let its 1m key go, and the 5m key fits.
            let kept = [shared[1], shared[3], five];
            rig.sync(&detectors(&kept), true).await;
            assert_eq!(rig.held(), keys(&kept));
            assert_eq!(rig.controller.books.refused, 1);
            assert_eq!(rig.controller.books.unheld, 0);
            let probe = falls(4, 1, "1003", DetectorWindow::OneMinute);
            rig.first_socket_kept(&kept, probe).await;
            rig.stop().await;
        }

        #[tokio::test]
        async fn the_last_token_a_version_lets_go_of_closes_its_shard() {
            let mut rig = Rig::start(Limits::default()).await;
            let a = falls(1, 1, "1001", DetectorWindow::OneMinute);
            let b = falls(1, 1, "1002", DetectorWindow::OneMinute);
            rig.sync(&detectors(&[a, b]), true).await;
            until("the socket", || rig.clob.send(|_| true, "PONG") == 1).await;
            let state = &mut rig.controller.deps.market_state;
            state.unregister_token(a.rule_id, a.rule_version, &a.token);
            assert_eq!(rig.shards(), 1);
            let state = &mut rig.controller.deps.market_state;
            state.unregister_token(b.rule_id, b.rule_version, &b.token);
            assert_eq!(rig.shards(), 0);
            assert_eq!(rig.controller.deps.market_state.token_count(), 0);
            until("the socket's close", || {
                rig.clob.send(|_| true, "PONG") == 0
            })
            .await;
            rig.stop().await;
        }

        #[tokio::test]
        async fn book_shards_close_when_not_running_or_without_detectors() {
            let mut rig = Rig::start(Limits::default()).await;
            let one = falls(1, 1, "1001", DetectorWindow::OneMinute);
            let wanted = detectors(&[one]);
            // Switched off, the same interest registers nothing.
            rig.sync(&wanted, false).await;
            assert!(rig.held().is_empty());
            assert_eq!(rig.shards(), 0);
            rig.sync(&wanted, true).await;
            assert_eq!(rig.held(), keys(&[one]));
            assert_eq!(rig.shards(), 1);
            rig.sync(&wanted, false).await;
            assert!(rig.held().is_empty());
            assert_eq!(rig.shards(), 0);
            rig.sync(&wanted, true).await;
            rig.sync(&detectors(&[]), true).await;
            assert!(rig.held().is_empty());
            assert_eq!(rig.shards(), 0);
            assert_eq!(rig.controller.books.refused, 0);
            rig.stop().await;
        }

        #[tokio::test]
        async fn a_version_that_loses_a_token_keeps_its_others() {
            let mut rig = Rig::start(Limits::default()).await;
            let a = falls(1, 1, "1001", DetectorWindow::OneMinute);
            let b = falls(1, 1, "1002", DetectorWindow::OneMinute);
            rig.sync(&detectors(&[a, b]), true).await;
            assert_eq!(rig.held(), keys(&[a, b]));
            rig.sync(&detectors(&[a]), true).await;
            assert_eq!(rig.held(), keys(&[a]));
            assert_eq!(rig.controller.deps.market_state.token_count(), 1);
            assert_eq!(rig.shards(), 1);
            // A duplicate in the interest is one registration.
            rig.sync(&detectors(&[a, a]), true).await;
            assert_eq!(rig.held(), keys(&[a]));
            assert_eq!(rig.controller.books.refused, 0);
            rig.stop().await;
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
