//! Delivery actors: one per active destination, claiming its rows while its limiter has room,
//! with lease fencing, `max_delivery_delay` expiry, `skipped(destination_changed)` and wakes on
//! commits, due times and lease expiry (A §7.2, §7.3).
//!
//! [`run_actors`] keeps one actor task per active destination whose kind has a sender, and one
//! for each inactive destination that still has rows queued, which it finishes as
//! `skipped(destination_off)` without a request. An actor claims only while its kind's in-flight
//! limit has room and sends each claimed row in a task of its own, so a slow receiver holds up
//! neither the actor nor another destination. A claimed row is skipped as `destination_off` when
//! its destination is gone or off, as `destination_changed` when it was committed for another
//! `config_generation`, and expires from its `max_delivery_delay` on. Every attempt ends with a
//! fenced write that releases the lease (sent, retrying at its next time, or failed), so an idle
//! actor holds no lease. It waits for a commit, a queue change, its next due time (a retry or
//! another holder's expired lease) or a periodic look.
//!
//! Whether a failing destination is disabled is the store's decision (A §7.3): the write that
//! records an answer also extends or resets the destination's failure streak and, when the
//! receiver refused the destination or the streak reached its limit, disables it and bumps the
//! tenant's config revision, all in one transaction. Only that write answers
//! `AttemptCommit::Disabled`, so the actor activates the revision once per disable, whatever order
//! answers come back in.
//!
//! The actor raises no system event itself. The disable's `system.destination_disabled` and the
//! `system.deliveries_expired` reports that `expire` counts rows into are durable notices the
//! store commits with their cause, and the engine raises them
//! (`DeliveryQueue::due_system_notices`), so a crash between a commit and the actor's next step
//! loses none.
//!
//! A request never outlives its lease: right before it the actor renews a lease with less than a
//! whole request left, and once the writer has recorded the attempt it bounds the request by what
//! is left, giving the row back unsent when too little is. So the actor never claims a row again
//! while its request may still be answered.
//!
//! The destination is read again right before each request, to skip a row it may no longer take
//! without a write; `mark_sent` then authorizes the request in the writer against the destination
//! as it stands, so an edit or a disable committed before it stops the request. One committed
//! after it cannot recall the request.

use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::destination::{DestinationKind, DestinationStatus};
use polyzing_core::ids::{ConfigRevision, DeliveryId, DestinationId, Seq, TenantId};
use polyzing_core::seams::{EngineControl, StopSignal, StopTrigger, stop_signal};
use polyzing_net::backoff::{Backoff, BackoffPolicy};
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::outbox::{
    AttemptCommit, ClaimToken, ClaimedDelivery, DeliveryError, DeliveryQueue, FailDisposition,
    LeaseOutcome, SkipReason,
};
use polyzing_store::rules::{ActiveDestination, DestinationStore, StoredDestination};
use polyzing_store::tenancy::{TenantStatus, TenantStore};
use tokio::sync::watch;
use tokio::task::{Id as TaskId, JoinError, JoinSet};

use crate::registry::{FailureScope, SendOutcome, SendRequest, Sender, SenderRegistry};
use crate::retry::KindPolicy;

/// How long a claim leases its rows (A §7.2).
pub const LEASE: Duration = Duration::from_secs(60);

/// The longest an actor waits for a sender's answer before it counts the attempt as a timeout.
/// Senders bound their own requests well below it (10 s for Discord, 15 s for webhooks).
const SEND_LIMIT: Duration = Duration::from_secs(45);

/// How long before its lease ends a request is cut off, so its outcome is recorded before anyone
/// may claim the row again.
const LEASE_MARGIN: Duration = Duration::from_secs(5);

/// How often an idle actor, and the supervisor, look again without a wake: a backstop for
/// changes that wake nothing, such as a suspended tenant made active again.
const RECHECK: Duration = Duration::from_secs(300);

/// The longest wait between tries of a failing store call.
const STORE_RETRY_CAP: Duration = Duration::from_secs(30);

/// How reads that keep running out of time are spaced: up to 1 s doubling to 30 s, at random
/// below that ceiling so actors starved together spread out (A §3.11).
const TIMEOUT_BACKOFF: BackoffPolicy = BackoffPolicy {
    base: Duration::from_secs(1),
    cap: STORE_RETRY_CAP,
    down_after: u32::MAX,
    down_every: STORE_RETRY_CAP,
};

/// The most timeouts in a row tried again at once. Two, since two clock jumps in a row (tests
/// with `ManualClock` make them) time out two reads in a row that would both have answered.
const MAX_EXEMPT_IN_A_ROW: u32 = 2;

/// The least wait after a read timed out again: a read that cannot finish in time must leave its
/// connection to others for a while, whatever the jitter drew.
const TIMEOUT_MIN_WAIT: Duration = Duration::from_secs(1);

tokio::task_local! {
    static LOOKING_UP: Cell<bool>;
}

/// Marks the part of a send that can wait on local storage. The actor's deadline must not
/// charge the receiver while this future is pending.
pub(crate) async fn during_lookup<T>(lookup: impl Future<Output = T>) -> T {
    let _ = LOOKING_UP.try_with(|phase| phase.set(true));
    let result = lookup.await;
    let _ = LOOKING_UP.try_with(|phase| phase.set(false));
    result
}

/// What wakes an idle actor besides its own due times.
#[derive(Clone, Debug)]
pub struct Wakes {
    /// The writer's high-water `seq`, which moves on every commit: new rows to send.
    pub commits: watch::Receiver<Seq>,
    /// Changes that make rows due without a new `seq`: a closed digest, a replay, released
    /// leases (`SqliteStore::queue_changes`).
    pub queue: watch::Receiver<u64>,
}

/// What delivery actors work with.
pub struct ActorDeps<S> {
    /// The delivery queue, the destinations and the tenants.
    pub store: S,
    /// The clock every wait and lease time is read from.
    pub clock: Arc<dyn Clock>,
    /// The sender of each destination kind built in this process; a destination of another kind
    /// gets no actor, and its rows wait.
    pub senders: SenderRegistry,
    /// The engine, asked to activate the tenant's rules after the store disables a destination.
    pub engine: Arc<dyn EngineControl>,
    /// What wakes idle actors.
    pub wakes: Wakes,
}

/// Delivery stopped because the store failed with an I/O, full-disk or corruption error; the
/// process exits with code 75 (A §6.7).
#[derive(Debug, thiserror::Error)]
#[error("delivery stopped on a fatal storage failure: {0}")]
pub struct DeliveryFatal(#[source] pub StoreError);

/// Runs the delivery actors until `stop`: one per active destination whose kind has a sender,
/// started as destinations become active, and one per inactive destination with rows still
/// queued, which finishes them unsent. An actor whose destination is no longer active ends once
/// its queue is empty.
///
/// `stop` admits no more work: no actor claims, or starts a request, once it is requested, and
/// this returns once every request already started has been answered and recorded. Run it after
/// `release_all_leases`. A deleted destination leaves no rows to find: its deletion finalized
/// them as `skipped(destination_off)`.
///
/// # Errors
///
/// [`DeliveryFatal`] after a fatal storage failure, once the other actors have stopped.
pub async fn run_actors<S>(deps: ActorDeps<S>, stop: StopSignal) -> Result<(), DeliveryFatal>
where
    S: DeliveryQueue + DestinationStore + TenantStore + Clone + Send + Sync + 'static,
{
    let (halt, halted) = stop_signal();
    let mut actors = Supervisor {
        store: deps.store,
        shared: Shared {
            clock: deps.clock,
            engine: deps.engine,
        },
        senders: deps.senders,
        wakes: deps.wakes,
        stops: Stops {
            requested: stop,
            halted,
        },
        halt,
        tasks: JoinSet::new(),
        by_task: HashMap::new(),
        listed: HashMap::new(),
        cooling: HashMap::new(),
        unsupported: HashSet::new(),
        sweep_holds: HashMap::new(),
        tenant_holds: HashMap::new(),
    };
    let outcome = actors.supervise().await;
    actors.halt.stop();
    let mut stopped = Ok(());
    while let Some(joined) = actors.tasks.join_next_with_id().await {
        if let Err(fatal) = actors.ended(joined) {
            stopped = Err(fatal);
        }
    }
    outcome.and(stopped)
}

/// What every actor shares besides the store.
#[derive(Clone)]
struct Shared {
    clock: Arc<dyn Clock>,
    engine: Arc<dyn EngineControl>,
}

/// What stops actors taking more work: the caller's stop, or the supervisor halting every actor
/// after one failed fatally.
#[derive(Clone, Debug)]
struct Stops {
    requested: StopSignal,
    halted: StopSignal,
}

impl Stops {
    fn is_stopped(&self) -> bool {
        self.requested.is_stopped() || self.halted.is_stopped()
    }

    fn stopped(&self) -> impl Future<Output = ()> + Send + 'static {
        let (requested, halted) = (self.requested.stopped(), self.halted.stopped());
        async move {
            tokio::select! {
                () = requested => {}
                () = halted => {}
            }
        }
    }
}

/// A failed store call, and how long it took on the clock.
#[derive(Debug)]
struct Failed {
    error: StoreError,
    took: Duration,
}

impl From<StoreError> for Failed {
    /// A failed call not timed: a write, which never times out.
    fn from(error: StoreError) -> Self {
        Self {
            error,
            took: Duration::ZERO,
        }
    }
}

/// Runs the store call `call`, timing a failure on `clock`.
async fn timed<T>(
    clock: &dyn Clock,
    call: impl Future<Output = StoreResult<T>>,
) -> Result<T, Failed> {
    let started = clock.now();
    call.await.map_err(|error| Failed {
        error,
        took: clock.now().saturating_duration_since(started),
    })
}

/// What a failed store call leads to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AfterFailure {
    /// Try again after this wait, or sooner on a commit or queue change.
    Retry(Duration),
    /// Try again only after this wait, whatever wakes before: a read that keeps running out of
    /// time.
    Hold(Duration),
    /// The store has closed.
    Closed,
}

/// What `failed` leads to, or the fatal failure that ends delivery. A timeout counts in
/// `timeouts`; any other failure backs off on `backoff`.
fn after_store_failure(
    failed: Failed,
    backoff: &mut StoreBackoff,
    timeouts: &mut Timeouts,
) -> Result<AfterFailure, DeliveryFatal> {
    match failed.error {
        StoreError::Closed => Ok(AfterFailure::Closed),
        StoreError::Fatal(error) => Err(DeliveryFatal(StoreError::Fatal(error))),
        StoreError::TimedOut => Ok(AfterFailure::Hold(timeouts.timed_out(failed.took))),
        error => Ok(AfterFailure::Retry(retry_after(
            &error,
            timeouts.destination,
            backoff,
        ))),
    }
}

/// The wait after a store call about `destination`, if about one, failed with `error`, neither
/// a timeout nor fatal.
fn retry_after(
    error: &StoreError,
    destination: Option<DestinationId>,
    backoff: &mut StoreBackoff,
) -> Duration {
    tracing::warn!(
        %error,
        destination = destination.map(tracing::field::display),
        "a delivery store call failed"
    );
    backoff.failed()
}

/// The earlier of `at` and `other`.
fn earliest(at: Option<UtcMillis>, other: UtcMillis) -> Option<UtcMillis> {
    Some(at.map_or(other, |at| at.min(other)))
}

/// When a hold until `held` ends, `None` once it has.
fn still_held(held: Option<UtcMillis>, now: UtcMillis) -> Option<UtcMillis> {
    held.filter(|until| *until > now)
}

/// Reads of one kind that ran out of time in a row (the read pool's 2 s limit), and the waits
/// they earn, so a read that cannot finish in time does not hold a connection for ever.
#[derive(Debug)]
struct Timeouts {
    /// The actor's destination, or the inactive one the sweep reads; `None` for the supervisor.
    destination: Option<DestinationId>,
    /// The tenant whose destinations the sweep reads.
    tenant: Option<TenantId>,
    /// Which reads these are, for the log.
    reads: &'static str,
    backoff: Backoff,
    /// Timeouts since the last read that answered.
    streak: u32,
    /// The last timeouts in a row that were tried again at once.
    exempt_run: u32,
    /// Whether this streak has been logged.
    logged: bool,
}

impl Timeouts {
    fn new(destination: Option<DestinationId>, reads: &'static str) -> Self {
        Self {
            destination,
            tenant: None,
            reads,
            backoff: Backoff::full_jitter(TIMEOUT_BACKOFF),
            streak: 0,
            exempt_run: 0,
            logged: false,
        }
    }

    /// The timeouts of the sweep's reads of the destinations of `tenant`.
    fn of_tenant(tenant: TenantId) -> Self {
        Self {
            tenant: Some(tenant),
            ..Self::new(None, "tenant destinations")
        }
    }

    /// The wait before trying again after a read that ran out of time after `took` on the
    /// clock. Every timeout counts toward the backoff, but some are tried again at once: the
    /// first of a streak, since the clock may just have jumped past the read's limit, and one
    /// that took the longest wait already. Never more than [`MAX_EXEMPT_IN_A_ROW`] in a row, so
    /// a streak of such reads still waits, and is logged.
    fn timed_out(&mut self, took: Duration) -> Duration {
        self.streak = self.streak.saturating_add(1);
        let drawn = self.backoff.next_delay();
        let exempt =
            self.exempt_run < MAX_EXEMPT_IN_A_ROW && (self.streak == 1 || took >= STORE_RETRY_CAP);
        let wait = if exempt {
            self.exempt_run += 1;
            Duration::ZERO
        } else {
            self.exempt_run = 0;
            drawn.max(TIMEOUT_MIN_WAIT)
        };
        if self.streak >= 2 && !self.logged {
            self.logged = true;
            tracing::warn!(
                destination = self.destination.map(tracing::field::display),
                tenant = self.tenant.map(tracing::field::display),
                reads = self.reads,
                timeouts = self.streak,
                "{} delivery store reads timed out in a row; trying again in {wait:?}, then \
                 backing off up to {STORE_RETRY_CAP:?}",
                self.streak
            );
        }
        wait
    }

    /// Starts over after a read answered, and logs the end of a logged streak.
    fn answered(&mut self) {
        if self.logged {
            tracing::info!(
                destination = self.destination.map(tracing::field::display),
                tenant = self.tenant.map(tracing::field::display),
                reads = self.reads,
                timeouts = self.streak,
                "delivery store reads answer again after {} timed out in a row",
                self.streak
            );
        }
        self.streak = 0;
        self.exempt_run = 0;
        self.logged = false;
        self.backoff.reset();
    }
}

/// An inactive destination whose queue read, or a tenant whose destinations read, timed out in a
/// sweep, passed over until `until`.
#[derive(Debug)]
struct SweepHold {
    timeouts: Timeouts,
    until: UtcMillis,
}

/// What a sweep came to, besides the actors it started.
#[derive(Debug, Default)]
struct Swept {
    /// The first failure of a tenant's or a destination's read that was not a timeout, and the
    /// destination when a destination's: the sweep runs again after a backoff, or sooner on a wake.
    failed: Option<(Option<DestinationId>, StoreError)>,
    /// When the first destination or tenant passed over after timeouts is due again: the sweep
    /// runs again then.
    held_until: Option<UtcMillis>,
}

impl Swept {
    /// Passes over what the failed sweep read of `key` was about, unless it failed fatally: after
    /// a timeout `holds` holds it until its backoff has passed, starting with `timeouts`; any
    /// other failure is reported.
    fn pass_over<K: Eq + std::hash::Hash>(
        &mut self,
        failed: Failed,
        holds: &mut HashMap<K, SweepHold>,
        key: K,
        timeouts: impl FnOnce() -> Timeouts,
        destination: Option<DestinationId>,
        clock: &dyn Clock,
    ) -> Result<(), Failed> {
        match failed.error {
            StoreError::Fatal(_) | StoreError::Closed => Err(failed),
            StoreError::TimedOut => {
                let held = holds.entry(key).or_insert_with(|| SweepHold {
                    timeouts: timeouts(),
                    until: clock.now(),
                });
                held.until = clock
                    .now()
                    .saturating_add(held.timeouts.timed_out(failed.took));
                self.held_until = earliest(self.held_until, held.until);
                Ok(())
            }
            error => {
                self.failed.get_or_insert((destination, error));
                Ok(())
            }
        }
    }
}

/// The actors, by destination.
struct Supervisor<S> {
    store: S,
    shared: Shared,
    senders: SenderRegistry,
    wakes: Wakes,
    stops: Stops,
    /// Halts every actor: on `stop`, or after one failed fatally.
    halt: StopTrigger,
    tasks: JoinSet<Result<(), DeliveryFatal>>,
    by_task: HashMap<TaskId, DestinationId>,
    /// Whether each running actor's destination is still active.
    listed: HashMap<DestinationId, watch::Sender<bool>>,
    /// Destinations whose actor panicked, and when one may start again, so a bug that panics at
    /// once does not restart in a tight loop.
    cooling: HashMap<DestinationId, UtcMillis>,
    /// Kinds already logged as having no sender here.
    unsupported: HashSet<DestinationKind>,
    /// Inactive destinations whose queue reads timed out in the sweep.
    sweep_holds: HashMap<DestinationId, SweepHold>,
    /// Tenants whose destinations reads timed out in the sweep.
    tenant_holds: HashMap<TenantId, SweepHold>,
}

impl<S> Supervisor<S>
where
    S: DeliveryQueue + DestinationStore + TenantStore + Clone + Send + Sync + 'static,
{
    /// Refreshes the actors on every commit, queue change and actor end until `stop`, and looks
    /// for inactive destinations with rows queued at the start, on queue changes and periodically.
    ///
    /// A refresh or a sweep whose list reads keep timing out is held, each on its own: a held one
    /// waits out its backoff whatever wakes the supervisor, while the other goes on. The sweep
    /// holds an inactive destination whose queue read keeps timing out on its own too. A stop
    /// ends a sweep at once.
    async fn supervise(&mut self) -> Result<(), DeliveryFatal> {
        let mut backoff = StoreBackoff::default();
        let mut refresh_timeouts = Timeouts::new(None, "active destinations");
        let mut sweep_timeouts = Timeouts::new(None, "tenants and destinations");
        let (mut refresh_held, mut sweep_held) = (None, None);
        // When a destination the sweep held after timeouts is due to be read again.
        let mut sweep_due: Option<UtcMillis> = None;
        let (mut commits_open, mut queue_open) = (true, true);
        let mut sweep = true;
        loop {
            if self.stops.is_stopped() {
                return Ok(());
            }
            let mut wait = RECHECK;
            refresh_held = still_held(refresh_held, self.shared.clock.now());
            if refresh_held.is_none() {
                let clock = Arc::clone(&self.shared.clock);
                match timed(&*clock, self.store.active_destinations()).await {
                    Ok(active) => {
                        backoff.succeeded();
                        refresh_timeouts.answered();
                        self.refresh(&active);
                    }
                    Err(failed) => {
                        match after_store_failure(failed, &mut backoff, &mut refresh_timeouts)? {
                            AfterFailure::Retry(retry) => wait = retry,
                            AfterFailure::Hold(hold) => {
                                refresh_held = Some(clock.now().saturating_add(hold));
                            }
                            AfterFailure::Closed => return Ok(()),
                        }
                    }
                }
            }
            let now = self.shared.clock.now();
            if sweep_due.is_some_and(|due| due <= now) {
                (sweep, sweep_due) = (true, None);
            }
            sweep_held = still_held(sweep_held, now);
            if sweep && sweep_held.is_none() {
                let stopped = self.stops.stopped();
                let swept = tokio::select! {
                    biased;
                    () = stopped => return Ok(()),
                    swept = self.sweep() => swept,
                };
                match swept {
                    Ok(swept) => {
                        sweep_timeouts.answered();
                        sweep = swept.failed.is_some();
                        if let Some((destination, error)) = swept.failed {
                            wait = wait.min(retry_after(&error, destination, &mut backoff));
                        }
                        sweep_due = swept.held_until;
                    }
                    Err(failed) => {
                        match after_store_failure(failed, &mut backoff, &mut sweep_timeouts)? {
                            AfterFailure::Retry(retry) => wait = wait.min(retry),
                            AfterFailure::Hold(hold) => {
                                sweep_held = Some(self.shared.clock.now().saturating_add(hold));
                            }
                            AfterFailure::Closed => return Ok(()),
                        }
                    }
                }
            }
            let now = self.shared.clock.now();
            for held in [refresh_held, sweep_held, sweep_due].into_iter().flatten() {
                wait = wait.min(held.saturating_duration_since(now));
            }
            tokio::select! {
                biased;
                () = self.stops.stopped() => return Ok(()),
                Some(joined) = self.tasks.join_next_with_id() => self.ended(joined)?,
                changed = self.wakes.commits.changed(), if commits_open => {
                    commits_open = changed.is_ok();
                }
                changed = self.wakes.queue.changed(), if queue_open => {
                    queue_open = changed.is_ok();
                    sweep = true;
                }
                () = self.shared.clock.sleep(wait) => sweep = true,
            }
        }
    }

    /// Tells each actor whether its destination is still active, and starts one for each active
    /// destination without one.
    fn refresh(&mut self, active: &[ActiveDestination]) {
        let now = self.shared.clock.now();
        self.cooling.retain(|_, until| *until > now);
        let ids: HashSet<DestinationId> = active.iter().map(|destination| destination.id).collect();
        for (id, listed) in &self.listed {
            let now_listed = ids.contains(id);
            listed.send_if_modified(|was| std::mem::replace(was, now_listed) != now_listed);
        }
        for destination in active {
            if !self.listed.contains_key(&destination.id) {
                self.start(destination, true);
            }
        }
    }

    /// Starts an actor for each inactive destination of an active tenant that still has rows
    /// queued, such as one disabled while delivery was down, so they are finished as
    /// `skipped(destination_off)` instead of waiting for ever.
    ///
    /// A destination whose queue read fails is passed over, so it holds up none of the others:
    /// after a timeout it is held, and read again only once its backoff has passed; any other
    /// failure is reported in [`Swept::failed`]. A tenant whose destinations read fails is passed
    /// over in the same way. A failed tenants read fails the sweep, and a stop ends it before its
    /// next read.
    async fn sweep(&mut self) -> Result<Swept, Failed> {
        let clock = Arc::clone(&self.shared.clock);
        let mut swept = Swept::default();
        let mut seen = HashSet::new();
        if self.stops.is_stopped() {
            return Ok(swept);
        }
        // Whether every active tenant's destinations were read: only then is a destination not
        // seen no longer inactive and waiting.
        let mut whole = true;
        let mut tenants = HashSet::new();
        for tenant in timed(&*clock, self.store.tenants()).await? {
            if tenant.status != TenantStatus::Active {
                continue;
            }
            tenants.insert(tenant.id);
            if self.stops.is_stopped() {
                return Ok(swept);
            }
            let now = clock.now();
            let held = self.tenant_holds.get(&tenant.id);
            if let Some(until) = held.map(|held| held.until).filter(|until| *until > now) {
                swept.held_until = earliest(swept.held_until, until);
                whole = false;
                continue;
            }
            let destinations = match timed(&*clock, self.store.destinations(tenant.id)).await {
                Ok(destinations) => {
                    if let Some(mut held) = self.tenant_holds.remove(&tenant.id) {
                        held.timeouts.answered();
                    }
                    destinations
                }
                Err(failed) => {
                    whole = false;
                    let timeouts = || Timeouts::of_tenant(tenant.id);
                    swept.pass_over(
                        failed,
                        &mut self.tenant_holds,
                        tenant.id,
                        timeouts,
                        None,
                        &*clock,
                    )?;
                    continue;
                }
            };
            for destination in destinations {
                let inactive = destination.status != DestinationStatus::Active;
                if !inactive || self.listed.contains_key(&destination.id) {
                    continue;
                }
                seen.insert(destination.id);
                let now = clock.now();
                let held = self.sweep_holds.get(&destination.id);
                if let Some(until) = held.map(|held| held.until).filter(|until| *until > now) {
                    swept.held_until = earliest(swept.held_until, until);
                    continue;
                }
                if self.stops.is_stopped() {
                    return Ok(swept);
                }
                match timed(&*clock, self.store.next_due(tenant.id, destination.id)).await {
                    Ok(due) => {
                        if let Some(mut held) = self.sweep_holds.remove(&destination.id) {
                            held.timeouts.answered();
                        }
                        if due.is_some() {
                            let queued = ActiveDestination {
                                tenant: tenant.id,
                                id: destination.id,
                                kind: destination.kind,
                            };
                            self.start(&queued, false);
                        }
                    }
                    Err(failed) => {
                        let id = destination.id;
                        let timeouts = || Timeouts::new(Some(id), "inactive destination queue");
                        swept.pass_over(
                            failed,
                            &mut self.sweep_holds,
                            id,
                            timeouts,
                            Some(id),
                            &*clock,
                        )?;
                    }
                }
            }
        }
        // Forget destinations no longer inactive and waiting, and tenants no longer active.
        if whole {
            self.sweep_holds.retain(|id, _| seen.contains(id));
        }
        self.tenant_holds.retain(|id, _| tenants.contains(id));
        Ok(swept)
    }

    /// Starts the actor of `destination`, `listed` when it is active.
    fn start(&mut self, destination: &ActiveDestination, listed: bool) {
        if self.stops.is_stopped() || self.cooling.contains_key(&destination.id) {
            return;
        }
        let Some(sender) = self.senders.get(destination.kind) else {
            if self.unsupported.insert(destination.kind) {
                tracing::warn!(
                    kind = ?destination.kind,
                    "no sender for this destination kind runs here; its rows stay queued"
                );
            }
            return;
        };
        let (listing, listened) = watch::channel(listed);
        let actor = Actor {
            tenant: destination.tenant,
            destination: destination.id,
            policy: KindPolicy::of(destination.kind),
            store: self.store.clone(),
            sender: Arc::clone(sender),
            shared: self.shared.clone(),
            wakes: self.wakes.clone(),
            listed: listened,
            stops: self.stops.clone(),
            in_flight: JoinSet::new(),
            limited: HashMap::new(),
            backoff: StoreBackoff::default(),
            queue_timeouts: Timeouts::new(Some(destination.id), "queue"),
            request_timeouts: Timeouts::new(Some(destination.id), "destination"),
            held_until: None,
        };
        let task = self.tasks.spawn(actor.run());
        self.by_task.insert(task.id(), destination.id);
        self.listed.insert(destination.id, listing);
    }

    /// Forgets an actor that ended, so a refresh starts a new one if its destination is still
    /// active: the next one, or one at least [`RECHECK`] later after a panic.
    fn ended(
        &mut self,
        joined: Result<(TaskId, Result<(), DeliveryFatal>), JoinError>,
    ) -> Result<(), DeliveryFatal> {
        let (task, outcome, panicked) = match joined {
            Ok((task, outcome)) => (task, outcome, false),
            Err(error) => {
                tracing::error!(%error, "a delivery actor failed; it restarts after a pause");
                (error.id(), Ok(()), true)
            }
        };
        if let Some(destination) = self.by_task.remove(&task) {
            self.listed.remove(&destination);
            if panicked {
                let until = self.shared.clock.now().saturating_add(RECHECK);
                self.cooling.insert(destination, until);
            }
        }
        outcome
    }
}

/// What one claimed row's request came to.
#[derive(Debug)]
struct Attempt {
    /// The row.
    delivery: DeliveryId,
    outcome: Outcome,
    /// The row's 429s so far, while it waits for another request from this actor.
    rate_limited: Option<u32>,
}

/// What a request came to, for its actor.
#[derive(Debug)]
enum Outcome {
    /// The answer was recorded and disabled nothing.
    Recorded,
    /// The answer was recorded and, in the same transaction, the store disabled the destination,
    /// saving config revision `revision`.
    Disabled { revision: ConfigRevision },
    /// The row reached its expiry before its request could start, and expired unsent.
    Expired,
    /// Nothing to act on: no request went out, or another holder took the row before its outcome
    /// was recorded.
    Uncounted,
    /// The destination read before the request ran out of time after `took` on the clock; the
    /// row is still leased by `token`, for the actor to give back once it holds back from claiming.
    TimedOut { took: Duration, token: ClaimToken },
    /// A store call failed; the row stays leased until its lease expires and is claimed again.
    Store(StoreError),
}

/// Why `row` may not go to `destination` as it stands: gone or off, or committed for another
/// `config_generation` (A §7.1).
fn skip_reason(
    row: &ClaimedDelivery,
    destination: Option<&StoredDestination>,
) -> Option<SkipReason> {
    match destination {
        None => Some(SkipReason::DestinationOff),
        Some(destination) if destination.status != DestinationStatus::Active => {
            Some(SkipReason::DestinationOff)
        }
        Some(destination) if destination.config_generation != row.destination_generation => {
            Some(SkipReason::DestinationChanged {
                current: destination.config_generation,
            })
        }
        Some(_) => None,
    }
}

/// What happens to a claimed row.
enum Verdict {
    Skip(SkipReason),
    Expire,
    Send,
}

/// The verdict on `row` at `now`, with `destination` as it stands: skipped when it may not go
/// there, expired from its expiry instant on, sent otherwise.
fn verdict(
    row: &ClaimedDelivery,
    destination: Option<&StoredDestination>,
    policy: &KindPolicy,
    now: UtcMillis,
) -> Verdict {
    match skip_reason(row, destination) {
        Some(reason) => Verdict::Skip(reason),
        None if policy.is_expired(row.queued_at, now) => Verdict::Expire,
        None => Verdict::Send,
    }
}

/// Where an actor's queue stands after it claimed what it could.
#[derive(Clone, Copy, Debug)]
enum Queue {
    /// Nothing is queued.
    Empty,
    /// The next row becomes claimable then.
    DueAt(UtcMillis),
    /// Every in-flight slot is taken.
    Full,
    /// A stop was requested: no more work is admitted.
    Stopped,
}

/// The delivery actor of one destination.
struct Actor<S> {
    tenant: TenantId,
    destination: DestinationId,
    policy: KindPolicy,
    store: S,
    sender: Arc<dyn Sender>,
    shared: Shared,
    wakes: Wakes,
    /// Whether the destination is active; the actor ends once it is not and nothing is queued or
    /// in flight.
    listed: watch::Receiver<bool>,
    stops: Stops,
    in_flight: JoinSet<Attempt>,
    /// The 429s of rows waiting for another request, which use none of their tries (A §7.3).
    /// Kept in memory: after a restart a row's earlier 429s count as tries (store follow-up).
    limited: HashMap<DeliveryId, u32>,
    backoff: StoreBackoff,
    /// Timeouts of the reads that fill the in-flight slots.
    queue_timeouts: Timeouts,
    /// Timeouts of the destination read right before a request.
    request_timeouts: Timeouts,
    /// Until when the actor claims nothing after reads kept timing out, whatever wakes it.
    held_until: Option<UtcMillis>,
}

impl<S> Actor<S>
where
    S: DeliveryQueue + DestinationStore + Clone + Send + Sync + 'static,
{
    /// Claims and sends until it is stopped, or its destination is no longer active and nothing
    /// is queued or in flight. While held after reads kept timing out it claims nothing, whatever
    /// wakes it; requests in flight still settle. Once stopping it only waits for those.
    async fn run(mut self) -> Result<(), DeliveryFatal> {
        let mut stopping = false;
        let (mut commits_open, mut queue_open, mut listed_open) = (true, true, true);
        loop {
            stopping |= self.stops.is_stopped();
            let mut retry_at = None;
            let mut queue = None;
            self.held_until = still_held(self.held_until, self.shared.clock.now());
            if !stopping && self.held_until.is_none() {
                match self.fill().await {
                    Ok(Queue::Stopped) => stopping = true,
                    Ok(filled) => {
                        self.backoff.succeeded();
                        self.queue_timeouts.answered();
                        queue = Some(filled);
                    }
                    Err(failed) => match after_store_failure(
                        failed,
                        &mut self.backoff,
                        &mut self.queue_timeouts,
                    )? {
                        AfterFailure::Retry(wait) => {
                            retry_at = Some(self.shared.clock.now().saturating_add(wait));
                        }
                        AfterFailure::Hold(hold) => self.hold(hold),
                        AfterFailure::Closed => stopping = true,
                    },
                }
            }
            if self.in_flight.is_empty() {
                if stopping {
                    return Ok(());
                }
                let unlisted = matches!(queue, Some(Queue::Empty)) && !*self.listed.borrow();
                if unlisted {
                    return Ok(());
                }
            }
            // A stopping actor only waits for its requests in flight: a retry or hold deadline
            // that passed would wake it at once, over and over.
            let deadline = if stopping {
                self.deadline(None, None)
            } else {
                let again = [retry_at, self.held_until].into_iter().flatten().min();
                self.deadline(queue, again)
            };
            tokio::select! {
                biased;
                () = self.stops.stopped(), if !stopping => stopping = true,
                Some(joined) = self.in_flight.join_next() => self.settle(joined).await?,
                changed = self.wakes.commits.changed(), if commits_open => {
                    commits_open = changed.is_ok();
                }
                changed = self.wakes.queue.changed(), if queue_open => {
                    queue_open = changed.is_ok();
                }
                changed = self.listed.changed(), if listed_open => listed_open = changed.is_ok(),
                () = self.shared.clock.sleep_until(deadline) => {}
            }
        }
    }

    /// When to look again without a wake.
    fn deadline(&self, queue: Option<Queue>, retry_at: Option<UtcMillis>) -> UtcMillis {
        let due = match queue {
            Some(Queue::DueAt(at)) => Some(at),
            Some(Queue::Empty | Queue::Full | Queue::Stopped) | None => retry_at,
        };
        let recheck = self.shared.clock.now().saturating_add(RECHECK);
        due.map_or(recheck, |due| due.min(recheck))
    }

    /// Claims nothing for `hold`, or longer when already held longer.
    fn hold(&mut self, hold: Duration) {
        let until = self.shared.clock.now().saturating_add(hold);
        self.held_until = Some(self.held_until.map_or(until, |held| held.max(until)));
    }

    /// The in-flight slots free now.
    fn room(&self) -> Option<NonZeroU32> {
        let busy = u32::try_from(self.in_flight.len()).unwrap_or(u32::MAX);
        NonZeroU32::new(self.policy.in_flight.get().saturating_sub(busy))
    }

    /// Claims due rows while there is room and no stop was requested: skips and expires what may
    /// not be sent, and starts a request for the rest.
    async fn fill(&mut self) -> Result<Queue, Failed> {
        let clock = Arc::clone(&self.shared.clock);
        loop {
            if self.stops.is_stopped() {
                return Ok(Queue::Stopped);
            }
            let Some(room) = self.room() else {
                return Ok(Queue::Full);
            };
            let now = self.shared.clock.now();
            match timed(&*clock, self.store.next_due(self.tenant, self.destination)).await? {
                None => return Ok(Queue::Empty),
                Some(due) if due > now => return Ok(Queue::DueAt(due)),
                Some(_) => {}
            }
            if self.stops.is_stopped() {
                return Ok(Queue::Stopped);
            }
            let token = ClaimToken::new(now);
            let rows = self
                .store
                .claim(self.tenant, self.destination, &token, now, LEASE, room)
                .await?;
            if rows.is_empty() {
                // Due a moment ago but not claimable now, such as a tenant suspended in between.
                return Ok(Queue::DueAt(now.saturating_add(Duration::from_secs(1))));
            }
            let destination = match timed(
                &*clock,
                self.store.destination(self.tenant, self.destination),
            )
            .await
            {
                Ok(destination) => destination,
                Err(failed) => {
                    if matches!(failed.error, StoreError::TimedOut) {
                        // Claimable at once once the hold has passed, not only once the leases
                        // expire, which would end the streak with a lease-only answer.
                        for row in &rows {
                            self.give_back(row.id, &token)
                                .await
                                .map_err(|fatal| Failed::from(fatal.0))?;
                        }
                    }
                    return Err(failed);
                }
            };
            // Every read of this round answered, whatever a later round's reads come to.
            self.queue_timeouts.answered();
            // Read after the store answered, which may have been late.
            let now = self.shared.clock.now();
            for row in rows {
                match verdict(&row, destination.as_ref(), &self.policy, now) {
                    Verdict::Skip(reason) => {
                        self.limited.remove(&row.id);
                        self.store
                            .skip(self.tenant, row.id, &token, &reason, now)
                            .await?;
                        metrics::counter!("deliveries_skipped_total", "reason" => reason.as_str())
                            .increment(1);
                    }
                    Verdict::Expire => {
                        self.limited.remove(&row.id);
                        let delay = self.policy.max_delivery_delay;
                        if self
                            .store
                            .expire(self.tenant, row.id, &token, delay, now)
                            .await?
                            == LeaseOutcome::Applied
                        {
                            metrics::counter!("deliveries_expired_total").increment(1);
                        }
                    }
                    Verdict::Send if self.stops.is_stopped() => {
                        // Not admitted: give the row back, claimable at once.
                        self.store.renew(self.tenant, row.id, &token, now).await?;
                    }
                    Verdict::Send => {
                        let request = Request {
                            store: self.store.clone(),
                            clock: Arc::clone(&self.shared.clock),
                            sender: Arc::clone(&self.sender),
                            stops: self.stops.clone(),
                            policy: self.policy,
                            rate_limited: self.limited.remove(&row.id).unwrap_or(0),
                            row,
                            token: token.clone(),
                        };
                        self.in_flight.spawn(request.attempt());
                    }
                }
            }
        }
    }

    /// Acts on what a finished request came to: counts expiries, and follows up a disable the
    /// store committed. A task that panicked or was cancelled has no outcome: nothing was recorded
    /// for it, and its row is claimed again once its lease expires.
    async fn settle(&mut self, joined: Result<Attempt, JoinError>) -> Result<(), DeliveryFatal> {
        let attempt = match joined {
            Ok(attempt) => attempt,
            Err(error) => {
                tracing::error!(
                    %error,
                    destination = %self.destination,
                    "a delivery request task failed; the row is claimed again once its lease \
                     expires"
                );
                return Ok(());
            }
        };
        if let Some(limited) = attempt.rate_limited.filter(|limited| *limited > 0) {
            self.limited.insert(attempt.delivery, limited);
        }
        // Every outcome but a store failure got past the destination read, which answered.
        match attempt.outcome {
            Outcome::TimedOut { took, token } => {
                let hold = self.request_timeouts.timed_out(took);
                self.hold(hold);
                self.give_back(attempt.delivery, &token).await?;
            }
            Outcome::Recorded | Outcome::Uncounted => self.request_timeouts.answered(),
            Outcome::Disabled { revision } => {
                self.request_timeouts.answered();
                self.disabled(revision).await;
            }
            Outcome::Expired => {
                self.request_timeouts.answered();
                metrics::counter!("deliveries_expired_total").increment(1);
            }
            Outcome::Store(StoreError::Fatal(error)) => {
                return Err(DeliveryFatal(StoreError::Fatal(error)));
            }
            Outcome::Store(error) => {
                tracing::warn!(
                    %error,
                    destination = %self.destination,
                    "a delivery store call failed; the row is claimed again"
                );
            }
        }
        Ok(())
    }

    /// Gives back the row `delivery` leased by `token`, claimable at once.
    async fn give_back(
        &self,
        delivery: DeliveryId,
        token: &ClaimToken,
    ) -> Result<(), DeliveryFatal> {
        let now = self.shared.clock.now();
        match self.store.renew(self.tenant, delivery, token, now).await {
            Ok(_) => Ok(()),
            Err(StoreError::Fatal(error)) => Err(DeliveryFatal(StoreError::Fatal(error))),
            Err(error) => {
                tracing::warn!(
                    %error,
                    destination = %self.destination,
                    "giving a delivery back failed; it is claimed again once its lease expires"
                );
                Ok(())
            }
        }
    }

    /// Follows up the store's disable of the destination, which saved config `revision` and
    /// enqueued the disable's `system.destination_disabled` notice: activates the revision, so the
    /// tenant's rules stop routing there (A §7.3). The store answers a disable once, so this runs
    /// once per disable.
    async fn disabled(&self, revision: ConfigRevision) {
        metrics::counter!("destinations_disabled_total").increment(1);
        if let Err(error) = self.shared.engine.activate(self.tenant, revision).await {
            tracing::warn!(
                %error,
                destination = %self.destination,
                "activating the rules after disabling a destination failed"
            );
        }
    }
}

/// One claimed row on its way to its receiver.
struct Request<S> {
    store: S,
    clock: Arc<dyn Clock>,
    sender: Arc<dyn Sender>,
    /// A stop keeps a request that has not gone out from starting.
    stops: Stops,
    policy: KindPolicy,
    /// The row's 429s so far, which use none of its tries.
    rate_limited: u32,
    row: ClaimedDelivery,
    token: ClaimToken,
}

/// How far a request got before its answer was recorded.
enum Requested {
    /// The request went out and came to this, which is not recorded yet.
    Answered(SendOutcome),
    /// The row came to `outcome` without an answer to record: skipped, expired, given back, or
    /// left to its lease. `rate_limited` is the row's 429s while it waits for another request.
    Finished {
        outcome: Outcome,
        rate_limited: Option<u32>,
    },
}

impl Requested {
    const fn finished(outcome: Outcome, rate_limited: Option<u32>) -> Self {
        Self::Finished {
            outcome,
            rate_limited,
        }
    }
}

impl<S: DeliveryQueue + DestinationStore> Request<S> {
    async fn attempt(self) -> Attempt {
        let (outcome, rate_limited) = match self.send().await {
            Requested::Answered(sent) => self.record(sent).await,
            Requested::Finished {
                outcome,
                rate_limited,
            } => (outcome, rate_limited),
        };
        Attempt {
            delivery: self.row.id,
            outcome,
            rate_limited,
        }
    }

    /// Checks the destination as it stands and the row's expiry, makes sure the lease outlasts
    /// the request, records that it is sent, and sends the row once (A §7.2, §7.3).
    async fn send(&self) -> Requested {
        let (tenant, id, token) = (self.row.tenant, self.row.id, &self.token);
        let again = Some(self.rate_limited);
        let read = self.store.destination(tenant, self.row.destination);
        let destination = match timed(&*self.clock, read).await {
            Ok(destination) => destination,
            Err(failed) => return Requested::finished(self.give_back(failed).await, again),
        };
        let destination = match (skip_reason(&self.row, destination.as_ref()), destination) {
            (None, Some(destination)) => destination,
            (reason, _) => {
                let reason = reason.unwrap_or(SkipReason::DestinationOff);
                let now = self.clock.now();
                return match self.store.skip(tenant, id, token, &reason, now).await {
                    Ok(_) => {
                        metrics::counter!("deliveries_skipped_total", "reason" => reason.as_str())
                            .increment(1);
                        Requested::finished(Outcome::Uncounted, None)
                    }
                    Err(error) => Requested::finished(Outcome::Store(error), again),
                };
            }
        };
        let now = self.clock.now();
        if self.policy.is_expired(self.row.queued_at, now) {
            let delay = self.policy.max_delivery_delay;
            return match self.store.expire(tenant, id, token, delay, now).await {
                Ok(LeaseOutcome::Applied) => Requested::finished(Outcome::Expired, None),
                Ok(LeaseOutcome::Lost) => Requested::finished(Outcome::Uncounted, None),
                Err(error) => Requested::finished(Outcome::Store(error), again),
            };
        }
        let mut lease_until = self.row.lease_until;
        if lease_until.saturating_duration_since(now) < SEND_LIMIT + LEASE_MARGIN {
            let until = now.saturating_add(LEASE);
            match self.store.renew(tenant, id, token, until).await {
                Ok(LeaseOutcome::Applied) => lease_until = until,
                Ok(LeaseOutcome::Lost) => return Requested::finished(Outcome::Uncounted, None),
                Err(error) => return Requested::finished(Outcome::Store(error), again),
            }
        }
        // A stop admits no more work: a request not yet recorded gives its row back uncounted.
        if self.stops.is_stopped() {
            return Requested::finished(self.release().await, again);
        }
        let sent_at = self.clock.now();
        match self.store.mark_sent(tenant, id, token, sent_at).await {
            Ok(LeaseOutcome::Applied) => {}
            Ok(LeaseOutcome::Lost) => return Requested::finished(Outcome::Uncounted, None),
            Err(error) => return Requested::finished(Outcome::Store(error), again),
        }
        // Read after the writer answered, which may have been late.
        let started = self.clock.now();
        let cutoff = lease_until.saturating_sub(LEASE_MARGIN);
        if cutoff <= started || self.stops.is_stopped() {
            // Too little lease is left for a request, or a stop came while the attempt was
            // recorded: give the row back unsent. `attempts` counts this one although no request
            // went out.
            return Requested::finished(self.release().await, again);
        }
        let deadline = cutoff.min(started.saturating_add(SEND_LIMIT));
        let request = SendRequest {
            tenant,
            destination: &destination,
            delivery: &self.row,
            now: started,
        };
        let sent = LOOKING_UP
            .scope(Cell::new(false), async {
                tokio::select! {
                    biased;
                    outcome = self.sender.send(request) => outcome,
                    () = self.clock.sleep_until(deadline) => SendOutcome::Retry {
                        after: None,
                        error: if LOOKING_UP.with(Cell::get) {
                            DeliveryError::Lookup
                        } else {
                            DeliveryError::Timeout
                        },
                    },
                }
            })
            .await;
        Requested::Answered(sent)
    }

    /// Gives the row back unsent: its lease ends now, so it is claimable at once, and a restart
    /// makes it due again (`release_all_leases`).
    async fn release(&self) -> Outcome {
        let now = self.clock.now();
        match self
            .store
            .renew(self.row.tenant, self.row.id, &self.token, now)
            .await
        {
            Ok(_) => Outcome::Uncounted,
            Err(error) => Outcome::Store(error),
        }
    }

    /// Gives the row back, claimable at once, after `failed` kept its request from starting;
    /// after a timeout the actor gives it back instead, once it holds back from claiming it again
    /// (`Actor::settle`).
    async fn give_back(&self, failed: Failed) -> Outcome {
        match failed.error {
            StoreError::Fatal(_) | StoreError::Closed => Outcome::Store(failed.error),
            StoreError::TimedOut => Outcome::TimedOut {
                took: failed.took,
                token: self.token.clone(),
            },
            error => match self.release().await {
                Outcome::Store(releasing) => Outcome::Store(releasing),
                _ => Outcome::Store(error),
            },
        }
    }

    /// Records what the request came to, releasing the lease: `sent`; `retrying` at the
    /// receiver's `Retry-After` or the schedule's next time, but never past the row's expiry,
    /// where it expires instead; or `failed` once the row has had its tries, or when the receiver
    /// refused the destination itself. A 429 uses none of the row's tries. A write that finds the
    /// lease taken changes nothing and is not acted on.
    async fn record(&self, sent: SendOutcome) -> (Outcome, Option<u32>) {
        let (tenant, id, token) = (self.row.tenant, self.row.id, &self.token);
        let now = self.clock.now();
        let expires_at = self.policy.expires_at(self.row.queued_at);
        let retry = |wait: Duration| now.saturating_add(wait).min(expires_at);
        let (written, rate_limited) = match sent {
            SendOutcome::Sent(external) => {
                metrics::counter!("delivery_requests_total", "outcome" => "sent").increment(1);
                let written = self
                    .store
                    .complete(tenant, id, token, external.as_ref(), now)
                    .await;
                (written, None)
            }
            SendOutcome::Retry {
                after,
                error: error @ DeliveryError::Http(429),
            } => {
                metrics::counter!("delivery_requests_total", "outcome" => "rate_limited")
                    .increment(1);
                let limited = self.rate_limited.saturating_add(1);
                let wait =
                    after.unwrap_or_else(|| self.policy.retries.after_rate_limit(id, limited));
                let written = self
                    .store
                    .retry_at(tenant, id, token, retry(wait), &error, now);
                (written.await, Some(limited))
            }
            SendOutcome::Retry {
                after,
                error: error @ DeliveryError::Lookup,
            } => {
                let at = retry(after.unwrap_or(STORE_RETRY_CAP));
                let written = self.store.retry_at(tenant, id, token, at, &error, now);
                (written.await, Some(self.rate_limited))
            }
            SendOutcome::Retry { after, error } => {
                let tried = self
                    .row
                    .attempts
                    .saturating_add(1)
                    .saturating_sub(self.rate_limited);
                match self.policy.retries.after_failure(id, tried) {
                    Some(wait) => {
                        metrics::counter!("delivery_requests_total", "outcome" => "retry")
                            .increment(1);
                        let at = retry(after.unwrap_or(wait));
                        let written = self.store.retry_at(tenant, id, token, at, &error, now);
                        (written.await, Some(self.rate_limited))
                    }
                    None => {
                        metrics::counter!("delivery_requests_total", "outcome" => "failed")
                            .increment(1);
                        let last_try = FailDisposition::Final;
                        let written = self.store.fail(tenant, id, token, &error, last_try, now);
                        (written.await, None)
                    }
                }
            }
            SendOutcome::Permanent { error, scope } => {
                metrics::counter!("delivery_requests_total", "outcome" => "failed").increment(1);
                let disposition = match scope {
                    FailureScope::Destination => FailDisposition::Refused,
                    FailureScope::Delivery => FailDisposition::Final,
                };
                if error == DeliveryError::Render {
                    tracing::error!(
                        delivery = %id,
                        "a delivery could not be rendered, a bug: recorded as failed(render)"
                    );
                }
                let written = self.store.fail(tenant, id, token, &error, disposition, now);
                (written.await, None)
            }
        };
        match written {
            Ok(AttemptCommit::Applied) => (Outcome::Recorded, rate_limited),
            Ok(AttemptCommit::Disabled { revision, .. }) => {
                (Outcome::Disabled { revision }, rate_limited)
            }
            Ok(AttemptCommit::Lost) => (Outcome::Uncounted, None),
            Err(error) => (Outcome::Store(error), Some(self.rate_limited)),
        }
    }
}

/// Waits between tries of a failing store call: 1 s doubling up to 30 s. A read stopped by its
/// time limit is not counted here but in [`Timeouts`].
#[derive(Clone, Copy, Debug, Default)]
struct StoreBackoff {
    failures: u32,
}

impl StoreBackoff {
    fn failed(&mut self) -> Duration {
        let doublings = self.failures;
        self.failures = self.failures.saturating_add(1);
        Duration::from_secs(1)
            .saturating_mul(2_u32.saturating_pow(doublings))
            .min(STORE_RETRY_CAP)
    }

    const fn succeeded(&mut self) {
        self.failures = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_failures_back_off_to_a_cap() {
        let mut backoff = StoreBackoff::default();
        let waits: Vec<u64> = (0..8).map(|_| backoff.failed().as_secs()).collect();
        assert_eq!(waits, [1, 2, 4, 8, 16, 30, 30, 30]);
        backoff.succeeded();
        assert_eq!(backoff.failed(), Duration::from_secs(1));
        let mut long = StoreBackoff {
            failures: u32::MAX - 1,
        };
        assert_eq!(long.failed(), STORE_RETRY_CAP);
        assert_eq!(long.failed(), STORE_RETRY_CAP);
    }

    /// The read pool's time limit: how long a read that ran out of time took.
    const LIMIT: Duration = Duration::from_secs(2);

    /// Asserts `wait` is the backoff after `timeouts` in a row: at least the minimum, at most
    /// the ceiling that doubles from 1 s per timeout up to the cap.
    fn assert_backoff(wait: Duration, timeouts: u32) {
        let ceiling = Duration::from_secs(1)
            .saturating_mul(2_u32.saturating_pow(timeouts - 1))
            .min(STORE_RETRY_CAP);
        assert!(
            (TIMEOUT_MIN_WAIT..=ceiling).contains(&wait),
            "timeout {timeouts}: waited {wait:?}, not within {TIMEOUT_MIN_WAIT:?}..={ceiling:?}"
        );
    }

    #[test]
    fn timed_out_reads_are_tried_again_at_once_then_back_off_with_jitter() {
        for _ in 0..100 {
            let mut timeouts = Timeouts::new(None, "queue");
            assert_eq!(timeouts.timed_out(LIMIT), Duration::ZERO);
            for timeout in 2..12 {
                assert_backoff(timeouts.timed_out(LIMIT), timeout);
            }
            timeouts.answered();
            assert_eq!(timeouts.timed_out(LIMIT), Duration::ZERO);
            assert_backoff(timeouts.timed_out(LIMIT), 2);
        }
    }

    #[test]
    fn long_timeouts_are_tried_again_at_once_but_never_more_than_twice_in_a_row() {
        let mut timeouts = Timeouts::new(None, "queue");
        assert_eq!(timeouts.timed_out(LIMIT), Duration::ZERO);
        assert_eq!(timeouts.timed_out(STORE_RETRY_CAP), Duration::ZERO);
        assert_backoff(timeouts.timed_out(STORE_RETRY_CAP), 3);
        assert_eq!(timeouts.timed_out(STORE_RETRY_CAP), Duration::ZERO);
        assert_eq!(timeouts.timed_out(STORE_RETRY_CAP), Duration::ZERO);
        assert_backoff(timeouts.timed_out(STORE_RETRY_CAP), 6);
        assert_eq!((timeouts.streak, timeouts.backoff.failures()), (6, 6));
        // Just under the longest wait is a slow read, not a jump.
        let slow = STORE_RETRY_CAP - Duration::from_millis(1);
        assert_backoff(timeouts.timed_out(slow), 7);
        assert_backoff(timeouts.timed_out(slow), 8);
    }

    #[test]
    fn a_streak_of_long_timeouts_still_waits_and_is_logged_once() {
        let mut timeouts = Timeouts::new(None, "queue");
        assert_eq!(timeouts.timed_out(STORE_RETRY_CAP * 2), Duration::ZERO);
        assert!(!timeouts.logged);
        assert_eq!(timeouts.timed_out(STORE_RETRY_CAP * 2), Duration::ZERO);
        // Logged from the second timeout in a row, though it was tried again at once.
        assert!(timeouts.logged);
        timeouts.answered();
        let waits: Vec<Duration> = (0..21)
            .map(|_| timeouts.timed_out(STORE_RETRY_CAP * 2))
            .collect();
        for (n, wait) in (1_u32..).zip(&waits) {
            if n % 3 == 0 {
                assert_backoff(*wait, n);
            } else {
                assert_eq!(*wait, Duration::ZERO, "timeout {n}");
            }
        }
        assert!(timeouts.logged);
        assert_eq!(timeouts.streak, 21);
        timeouts.answered();
        assert!(!timeouts.logged);
        assert_eq!(timeouts.timed_out(STORE_RETRY_CAP * 2), Duration::ZERO);
    }

    /// An event a test logged: its level and its fields, the message under `message`.
    type Logged = (tracing::Level, HashMap<&'static str, String>);

    /// Records the events logged on a thread while it is that thread's default subscriber.
    #[derive(Clone, Default)]
    struct Recorder(Arc<std::sync::Mutex<Vec<Logged>>>);

    impl Recorder {
        fn take(&self) -> Vec<Logged> {
            let mut logged = self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *logged)
        }
    }

    /// Collects an event's fields as text.
    struct Fields<'a>(&'a mut HashMap<&'static str, String>);

    impl tracing::field::Visit for Fields<'_> {
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.0.insert(field.name(), value.to_owned());
        }

        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0.insert(field.name(), format!("{value:?}"));
        }
    }

    impl tracing::Subscriber for Recorder {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            let mut fields = HashMap::new();
            event.record(&mut Fields(&mut fields));
            let mut logged = self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            logged.push((*event.metadata().level(), fields));
        }

        fn enter(&self, _: &tracing::span::Id) {}

        fn exit(&self, _: &tracing::span::Id) {}
    }

    #[test]
    fn a_timeout_streak_is_logged_once_with_its_destination_and_length() {
        let recorder = Recorder::default();
        let destination = DestinationId::new(UtcMillis::from_millis(1_764_000_000_000));
        // With one subscriber alive, a callsite another test's thread meets first asks that
        // thread's subscriber, none, and is cached as wanted by nothing; with two it asks both.
        let _second = tracing::Dispatch::new(Recorder::default());
        tracing::subscriber::with_default(recorder.clone(), || {
            let mut timeouts = Timeouts::new(Some(destination), "queue");
            for _ in 0..6 {
                timeouts.timed_out(LIMIT);
            }
            timeouts.answered();
            // A streak only of long timeouts, each tried again at once.
            for _ in 0..2 {
                timeouts.timed_out(STORE_RETRY_CAP * 2);
            }
            let mut supervisor = Timeouts::new(None, "active destinations");
            for _ in 0..2 {
                supervisor.timed_out(LIMIT);
            }
        });
        let logged: Vec<(tracing::Level, Option<String>, String, String)> = recorder
            .take()
            .into_iter()
            .map(|(level, mut fields)| {
                let field =
                    |fields: &mut HashMap<_, String>, name| fields.remove(name).unwrap_or_default();
                let destination = fields.remove("destination");
                (
                    level,
                    destination,
                    field(&mut fields, "reads"),
                    field(&mut fields, "timeouts"),
                )
            })
            .collect();
        let at = Some(destination.to_string());
        let (queue, refresh) = ("queue".to_owned(), "active destinations".to_owned());
        assert_eq!(
            logged,
            [
                (
                    tracing::Level::WARN,
                    at.clone(),
                    queue.clone(),
                    "2".to_owned()
                ),
                (
                    tracing::Level::INFO,
                    at.clone(),
                    queue.clone(),
                    "6".to_owned()
                ),
                (tracing::Level::WARN, at, queue, "2".to_owned()),
                (tracing::Level::WARN, None, refresh, "2".to_owned()),
            ]
        );
    }

    #[test]
    fn a_tenant_timeout_streak_is_logged_with_the_tenant() {
        let recorder = Recorder::default();
        let tenant = TenantId::new(UtcMillis::from_millis(1_764_000_000_000));
        let _second = tracing::Dispatch::new(Recorder::default());
        tracing::subscriber::with_default(recorder.clone(), || {
            let mut timeouts = Timeouts::of_tenant(tenant);
            for _ in 0..3 {
                timeouts.timed_out(LIMIT);
            }
        });
        let logged = recorder.take();
        assert_eq!(logged.len(), 1, "{logged:?}");
        let (level, fields) = &logged[0];
        assert_eq!(*level, tracing::Level::WARN);
        assert_eq!(fields.get("tenant"), Some(&tenant.to_string()));
        assert_eq!(fields.get("destination"), None);
        assert_eq!(
            fields.get("reads").map(String::as_str),
            Some("tenant destinations")
        );
    }

    #[test]
    fn waits_after_timeouts_grow_to_the_cap() {
        let mut longest = Duration::ZERO;
        for _ in 0..50 {
            let mut timeouts = Timeouts::new(None, "queue");
            for _ in 0..12 {
                longest = longest.max(timeouts.timed_out(LIMIT));
            }
        }
        assert!(longest <= STORE_RETRY_CAP, "{longest:?}");
        // 350 draws at the cap's ceiling: all at most 20 s has a chance of (2/3)^350.
        assert!(longest > Duration::from_secs(20), "{longest:?}");
    }

    #[test]
    fn waits_after_timeouts_are_spread_out() {
        let mut waits = std::collections::HashSet::new();
        for _ in 0..50 {
            let mut timeouts = Timeouts::new(None, "queue");
            for _ in 0..6 {
                waits.insert(timeouts.timed_out(LIMIT));
            }
        }
        assert!(waits.len() > 10, "{waits:?}");
    }
}
