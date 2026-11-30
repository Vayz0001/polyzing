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
//! another holder's expired lease), its hourly expiry report or a periodic look.
//!
//! A webhook destination's failure streak is the store's (`ClaimedDelivery::failure_streak`),
//! taken in at a claim made with no request out. Each request records its answer and counts it
//! into the streak in one step, one request at a time, so the actor counts outcomes in the order
//! the store records them while requests still go out concurrently.
//!
//! A request never outlives its lease: right before it the actor renews a lease with less than a
//! whole request left, and once the writer has recorded the attempt it bounds the request by what
//! is left, giving the row back unsent when too little is. So the actor never claims a row again
//! while its request may still be answered.
//!
//! The destination is read again right before each request, and before a disable. An edit
//! committed after that read can still race the request or the disable; closing that window
//! needs a generation fence in the writer (store follow-up).

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::destination::{DestinationKind, DestinationStatus};
use polyzing_core::event::envelope::{Envelope, Finality, SchemaVersion, SourceRef};
use polyzing_core::event::fact::FactKey;
use polyzing_core::event::kinds::{EventKind, SystemEvent, SystemKind};
use polyzing_core::ids::{DeliveryId, DestinationId, EventId, Seq, TenantId};
use polyzing_core::seams::{
    EngineControl, FactSink, FactsItem, StopSignal, StopTrigger, stop_signal,
};
use polyzing_core::severity::{Scope, Severity};
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::outbox::{
    ClaimToken, ClaimedDelivery, DeliveryError, DeliveryQueue, LeaseOutcome, SkipReason,
};
use polyzing_store::rules::{
    ActiveDestination, DestinationStatusChange, DestinationStore, StoredDestination,
};
use polyzing_store::tenancy::{TenantStatus, TenantStore};
use serde_json::{Map, Value};
use tokio::sync::{Mutex, watch};
use tokio::task::{Id as TaskId, JoinError, JoinSet};

use crate::registry::{FailureScope, SendOutcome, SendRequest, Sender, SenderRegistry};
use crate::retry::{FailureLimit, FailureStreak, KindPolicy};

/// How long a claim leases its rows (A §7.2).
pub const LEASE: Duration = Duration::from_secs(60);

/// At most one `system.deliveries_expired` per destination per this (A §7.3).
pub const EXPIRY_REPORT_EVERY: Duration = Duration::from_secs(3_600);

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
    /// Where `system.destination_disabled` and `system.deliveries_expired` go (the facts lane).
    pub facts: Arc<dyn FactSink>,
    /// The engine, asked to activate the tenant's rules after an actor disables a destination.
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
            facts: deps.facts,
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
    facts: Arc<dyn FactSink>,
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

/// The wait before a failed store call is tried again, `None` once the store has closed, or the
/// fatal failure that ends delivery.
fn after_store_failure(
    error: StoreError,
    backoff: &mut StoreBackoff,
) -> Result<Option<Duration>, DeliveryFatal> {
    match error {
        StoreError::Closed => Ok(None),
        StoreError::Fatal(error) => Err(DeliveryFatal(StoreError::Fatal(error))),
        // The read already took its whole time limit, or the clock jumped past it.
        StoreError::TimedOut => Ok(Some(Duration::ZERO)),
        error => {
            tracing::warn!(%error, "a delivery store call failed");
            Ok(Some(backoff.failed()))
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
}

impl<S> Supervisor<S>
where
    S: DeliveryQueue + DestinationStore + TenantStore + Clone + Send + Sync + 'static,
{
    /// Refreshes the actors on every commit, queue change and actor end until `stop`, and looks
    /// for inactive destinations with rows queued at the start, on queue changes and periodically.
    async fn supervise(&mut self) -> Result<(), DeliveryFatal> {
        let mut backoff = StoreBackoff::default();
        let (mut commits_open, mut queue_open) = (true, true);
        let mut sweep = true;
        loop {
            if self.stops.is_stopped() {
                return Ok(());
            }
            let mut wait = RECHECK;
            match self.store.active_destinations().await {
                Ok(active) => {
                    backoff.succeeded();
                    self.refresh(&active);
                }
                Err(error) => match after_store_failure(error, &mut backoff)? {
                    Some(retry) => wait = retry,
                    None => return Ok(()),
                },
            }
            if sweep {
                match self.sweep().await {
                    Ok(()) => sweep = false,
                    Err(error) => match after_store_failure(error, &mut backoff)? {
                        Some(retry) => wait = wait.min(retry),
                        None => return Ok(()),
                    },
                }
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
    async fn sweep(&mut self) -> StoreResult<()> {
        for tenant in self.store.tenants().await? {
            if tenant.status != TenantStatus::Active {
                continue;
            }
            for destination in self.store.destinations(tenant.id).await? {
                let inactive = destination.status != DestinationStatus::Active;
                if !inactive || self.listed.contains_key(&destination.id) {
                    continue;
                }
                if self
                    .store
                    .next_due(tenant.id, destination.id)
                    .await?
                    .is_some()
                {
                    let queued = ActiveDestination {
                        tenant: tenant.id,
                        id: destination.id,
                        kind: destination.kind,
                    };
                    self.start(&queued, false);
                }
            }
        }
        Ok(())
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
            kind: destination.kind,
            policy: KindPolicy::of(destination.kind),
            store: self.store.clone(),
            sender: Arc::clone(sender),
            shared: self.shared.clone(),
            wakes: self.wakes.clone(),
            listed: listened,
            stops: self.stops.clone(),
            in_flight: JoinSet::new(),
            limited: HashMap::new(),
            tally: Arc::default(),
            expired: ExpiryReport::default(),
            disabled: false,
            backoff: StoreBackoff::default(),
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

/// What one claimed row's request came to, as its actor counts it.
#[derive(Debug)]
struct Attempt {
    /// The row.
    delivery: DeliveryId,
    /// The `config_generation` the row was committed for, and sent to.
    generation: u64,
    outcome: Outcome,
    /// The row's 429s so far, while it waits for another request from this actor.
    rate_limited: Option<u32>,
    /// The destination's failure streak reached the disable limit with this outcome.
    reached: Option<Reached>,
}

/// The failure that took a destination's streak to its disable limit, and the failures in a row.
#[derive(Clone, Copy, Debug)]
struct Reached {
    error: DeliveryError,
    failures: u32,
}

/// A destination's failure streak as its actor counts it (A §7.3), shared by the actor and its
/// requests. A request records its outcome and counts it while it holds the tally, so outcomes are
/// counted in the order the store records them, whatever order requests go out or answers come
/// back in. The actor takes the store's streak in at a claim made with no request out.
#[derive(Debug, Default)]
struct Tally {
    /// Failures in a row at `generation`, so failures of an earlier target do not count against a
    /// new one.
    streak: FailureStreak,
    generation: Option<u64>,
}

impl Tally {
    /// Takes the store's streak from `rows`: a row committed for the destination's current
    /// generation carries it at that generation, `None` once its latest outcome was a success.
    fn seed(&mut self, rows: &[ClaimedDelivery], destination: Option<&StoredDestination>) {
        let Some(generation) = destination.map(|destination| destination.config_generation) else {
            return;
        };
        if let Some(row) = rows
            .iter()
            .find(|row| row.destination_generation == generation)
        {
            self.streak = FailureStreak::from(row.failure_streak);
            self.generation = Some(generation);
        }
    }

    /// The streak an outcome at `generation` counts toward, as the store records outcomes: the
    /// first one at a newer generation starts it over, and one at an older generation counts
    /// nothing.
    fn streak_at(&mut self, generation: u64) -> Option<&mut FailureStreak> {
        match self.generation {
            Some(tracked) if generation < tracked => None,
            Some(tracked) if generation == tracked => Some(&mut self.streak),
            _ => {
                self.streak = FailureStreak::default();
                self.generation = Some(generation);
                Some(&mut self.streak)
            }
        }
    }

    /// Counts `outcome` of a request sent to `generation`, as the store recorded it: an accepted
    /// request resets the streak, a failed one (a 429 included) extends it from when it was sent.
    /// Says when the streak reached `limit`.
    fn count(
        &mut self,
        outcome: &Outcome,
        generation: u64,
        limit: Option<FailureLimit>,
    ) -> Option<Reached> {
        let (error, at) = match *outcome {
            Outcome::Accepted => {
                if let Some(streak) = self.streak_at(generation) {
                    streak.succeeded();
                }
                return None;
            }
            Outcome::RateLimited { at } => (DeliveryError::Http(429), at),
            Outcome::Failed { error, at } => (error, at),
            Outcome::Refused(_) | Outcome::Expired | Outcome::Uncounted | Outcome::Store(_) => {
                return None;
            }
        };
        let streak = self.streak_at(generation)?;
        streak.failed(at);
        let reached = limit.is_some_and(|limit| streak.reached(limit, at));
        reached.then(|| Reached {
            error,
            failures: streak.failures(),
        })
    }
}

/// What a request said about its destination.
#[derive(Debug)]
enum Outcome {
    /// The receiver accepted the row.
    Accepted,
    /// The receiver answered 429 to the request sent at `at`: the row waits for its time, which
    /// uses none of its tries, while the destination's failure streak counts the attempt as
    /// failed, as the store records it.
    RateLimited { at: UtcMillis },
    /// The request sent at `at` failed and the row retries or failed for good: one more failure
    /// of the destination, counted at the time it was sent however late the actor gets to it.
    Failed { error: DeliveryError, at: UtcMillis },
    /// The receiver refused the destination itself, such as Discord's 401, 403 or 404.
    Refused(DeliveryError),
    /// The row reached its expiry before its request could start, and expired unsent.
    Expired,
    /// Nothing about the destination: no request went out, the row could not be rendered, or
    /// another holder took the row before its outcome was recorded.
    Uncounted,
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
    kind: DestinationKind,
    policy: KindPolicy,
    store: S,
    sender: Arc<dyn Sender>,
    shared: Shared,
    wakes: Wakes,
    /// Whether the destination is active; the actor ends once it is not, nothing is queued or in
    /// flight, and no expiry waits to be reported.
    listed: watch::Receiver<bool>,
    stops: Stops,
    in_flight: JoinSet<Attempt>,
    /// The 429s of rows waiting for another request, which use none of their tries (A §7.3).
    /// Kept in memory: after a restart a row's earlier 429s count as tries (store follow-up).
    limited: HashMap<DeliveryId, u32>,
    /// The destination's failure streak: the store's as of the last claim made with no request
    /// out, extended by every outcome recorded since, in the order recorded.
    tally: Arc<Mutex<Tally>>,
    expired: ExpiryReport,
    /// This actor disabled the destination, which raised its system event once.
    disabled: bool,
    backoff: StoreBackoff,
}

impl<S> Actor<S>
where
    S: DeliveryQueue + DestinationStore + Clone + Send + Sync + 'static,
{
    async fn run(mut self) -> Result<(), DeliveryFatal> {
        let mut stopping = false;
        let (mut commits_open, mut queue_open, mut listed_open) = (true, true, true);
        loop {
            stopping |= self.stops.is_stopped();
            let mut retry_at = None;
            let mut queue = None;
            if !stopping {
                match self.fill().await {
                    Ok(Queue::Stopped) => stopping = true,
                    Ok(filled) => {
                        self.backoff.succeeded();
                        queue = Some(filled);
                    }
                    Err(error) => match after_store_failure(error, &mut self.backoff)? {
                        Some(wait) => retry_at = Some(self.shared.clock.now().saturating_add(wait)),
                        None => stopping = true,
                    },
                }
            }
            self.report_expired().await;
            if self.in_flight.is_empty() {
                if stopping {
                    if let Some(unreported) = self.expired.unreported() {
                        // Reporting now could report twice within the hour after a restart.
                        tracing::info!(
                            destination = %self.destination,
                            unreported,
                            "delivery stopped within the hour of the last expiry report; these \
                             expiries stay in the delivery log only"
                        );
                    }
                    return Ok(());
                }
                let unlisted = matches!(queue, Some(Queue::Empty)) && !*self.listed.borrow();
                if unlisted && self.expired.due_at().is_none() {
                    return Ok(());
                }
            }
            let deadline = self.deadline(queue, retry_at);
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
        [due, self.expired.due_at()].into_iter().flatten().fold(
            self.shared.clock.now().saturating_add(RECHECK),
            UtcMillis::min,
        )
    }

    /// The in-flight slots free now.
    fn room(&self) -> Option<NonZeroU32> {
        let busy = u32::try_from(self.in_flight.len()).unwrap_or(u32::MAX);
        NonZeroU32::new(self.policy.in_flight.get().saturating_sub(busy))
    }

    /// Claims due rows while there is room and no stop was requested: skips and expires what may
    /// not be sent, and starts a request for the rest.
    async fn fill(&mut self) -> StoreResult<Queue> {
        loop {
            if self.stops.is_stopped() {
                return Ok(Queue::Stopped);
            }
            let Some(room) = self.room() else {
                return Ok(Queue::Full);
            };
            let now = self.shared.clock.now();
            match self.store.next_due(self.tenant, self.destination).await? {
                None => return Ok(Queue::Empty),
                Some(due) if due > now => return Ok(Queue::DueAt(due)),
                Some(_) => {}
            }
            if self.stops.is_stopped() {
                return Ok(Queue::Stopped);
            }
            // With no request out, no outcome is being recorded, so the claim's streak holds
            // every outcome counted so far and none still to count. While one is out, the tally
            // also keeps when its latest-sent failure was sent, which the store does not.
            let idle = self.in_flight.is_empty();
            let token = ClaimToken::new(now);
            let rows = self
                .store
                .claim(self.tenant, self.destination, &token, now, LEASE, room)
                .await?;
            if rows.is_empty() {
                // Due a moment ago but not claimable now, such as a tenant suspended in between.
                return Ok(Queue::DueAt(now.saturating_add(Duration::from_secs(1))));
            }
            let destination = self
                .store
                .destination(self.tenant, self.destination)
                .await?;
            if idle {
                self.tally.lock().await.seed(&rows, destination.as_ref());
            }
            // Read after the store answered, which may have been late.
            let now = self.shared.clock.now();
            if self.disabled
                && destination
                    .as_ref()
                    .is_some_and(|destination| destination.status == DestinationStatus::Active)
            {
                // Its owner turned it back on, which starts its failure streak over in the store
                // (`set_destination_status`), so in the tally too, also while a request is out;
                // and it can be disabled again.
                self.disabled = false;
                *self.tally.lock().await = Tally::default();
            }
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
                        if self.store.expire(self.tenant, row.id, &token, now).await?
                            == LeaseOutcome::Applied
                        {
                            self.expired.add();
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
                            tally: Arc::clone(&self.tally),
                        };
                        self.in_flight.spawn(request.attempt());
                    }
                }
            }
        }
    }

    /// Acts on what a finished request came to: counts expiries, and disables the destination
    /// when the receiver refused it or the request took its failure streak to the limit. A task
    /// that panicked or was cancelled has no outcome: nothing was recorded or counted for it, and
    /// its row is claimed again once its lease expires.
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
        if let Some(Reached { error, failures }) = attempt.reached {
            return self
                .disable(error, Some(failures), attempt.generation)
                .await;
        }
        match attempt.outcome {
            Outcome::Accepted
            | Outcome::RateLimited { .. }
            | Outcome::Failed { .. }
            | Outcome::Uncounted => {}
            Outcome::Expired => {
                self.expired.add();
                metrics::counter!("deliveries_expired_total").increment(1);
            }
            Outcome::Refused(error) => return self.disable(error, None, attempt.generation).await,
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

    /// Disables the destination after `error` (or after `failures` in a row) of a request sent
    /// to its `generation`, re-activates the tenant's rules and raises
    /// `system.destination_disabled`, once (A §7.3). Nothing happens when the destination, read
    /// again first, is no longer active at that generation: its owner pointed it elsewhere or
    /// turned it off while the request was out.
    async fn disable(
        &mut self,
        error: DeliveryError,
        failures: Option<u32>,
        generation: u64,
    ) -> Result<(), DeliveryFatal> {
        if self.disabled {
            return Ok(());
        }
        let current = match self.store.destination(self.tenant, self.destination).await {
            Ok(current) => current,
            Err(StoreError::Fatal(error)) => return Err(DeliveryFatal(StoreError::Fatal(error))),
            Err(error) => {
                tracing::warn!(
                    %error,
                    destination = %self.destination,
                    "reading a failing destination failed; the next failure tries again"
                );
                return Ok(());
            }
        };
        let same = current.is_some_and(|current| {
            current.status == DestinationStatus::Active && current.config_generation == generation
        });
        if !same {
            return Ok(());
        }
        let now = self.shared.clock.now();
        let cause = match failures {
            Some(failures) => format!("{failures} failures in a row, the last {}", describe(error)),
            None => describe(error),
        };
        let change = DestinationStatusChange {
            status: DestinationStatus::Disabled,
            reason: format!("Disabled after {cause}").parse().ok(),
        };
        let revision = match self
            .store
            .set_destination_status(self.tenant, self.destination, &change, now)
            .await
        {
            Ok(revision) => revision,
            Err(StoreError::NotFound) => {
                // Deleted meanwhile: nothing left to disable.
                self.disabled = true;
                return Ok(());
            }
            Err(StoreError::Fatal(error)) => return Err(DeliveryFatal(StoreError::Fatal(error))),
            Err(error) => {
                tracing::warn!(
                    %error,
                    destination = %self.destination,
                    "disabling a failing destination failed; the next failure tries again"
                );
                return Ok(());
            }
        };
        self.disabled = true;
        metrics::counter!("destinations_disabled_total").increment(1);
        if let Err(error) = self.shared.engine.activate(self.tenant, revision).await {
            tracing::warn!(
                %error,
                destination = %self.destination,
                "activating the rules after disabling a destination failed"
            );
        }
        let mut details = self.details();
        details.insert("error".to_owned(), error.to_string().into());
        if let DeliveryError::Http(status) = error {
            details.insert("status".to_owned(), status.into());
        }
        if let Some(failures) = failures {
            details.insert("failures".to_owned(), failures.into());
        }
        let title = format!("{} disabled after {cause}", label(self.kind));
        self.raise(SystemKind::DestinationDisabled, title, details)
            .await;
        Ok(())
    }

    /// Raises the expiries not reported yet once an hour has passed since the last report.
    async fn report_expired(&mut self) {
        let now = self.shared.clock.now();
        if !self.expired.due_at().is_some_and(|due| due <= now) {
            return;
        }
        let expired = self.expired.take(now);
        let mut details = self.details();
        details.insert("expired".to_owned(), expired.into());
        let delay = self.policy.max_delivery_delay.as_secs();
        details.insert("max_delivery_delay_s".to_owned(), delay.into());
        let title = format!("{}: {expired} deliveries expired unsent", label(self.kind));
        self.raise(SystemKind::DeliveriesExpired, title, details)
            .await;
    }

    fn details(&self) -> Map<String, Value> {
        let mut details = Map::new();
        details.insert(
            "destination_id".to_owned(),
            self.destination.to_string().into(),
        );
        details
    }

    /// Sends a `warn` system event of the tenant onto the facts lane (A §7.3).
    async fn raise(&self, kind: SystemKind, title: String, details: Map<String, Value>) {
        let now = self.shared.clock.now();
        let event = SystemEvent {
            kind,
            severity: Severity::Warn,
            title,
            details,
        };
        let item = FactsItem::Fact(system_envelope(self.tenant, event, now));
        if self.shared.facts.send(item).await.is_err() {
            tracing::warn!(
                kind = kind.as_str(),
                destination = %self.destination,
                "the engine has stopped; a system event was not raised"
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
    /// The destination's failure streak, which the request counts its outcome into.
    tally: Arc<Mutex<Tally>>,
}

/// How far a request got before its answer was recorded.
enum Requested {
    /// The request went out at `sent_at` and came to `sent`, which is not recorded yet.
    Answered {
        sent: SendOutcome,
        sent_at: UtcMillis,
    },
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
        let (outcome, rate_limited, reached) = match self.send().await {
            Requested::Answered { sent, sent_at } => self.record_and_count(sent, sent_at).await,
            Requested::Finished {
                outcome,
                rate_limited,
            } => (outcome, rate_limited, None),
        };
        Attempt {
            delivery: self.row.id,
            generation: self.row.destination_generation,
            outcome,
            rate_limited,
            reached,
        }
    }

    /// Records the answer and counts it into the destination's failure streak while holding the
    /// tally, so no other outcome of the destination is recorded in between: the streak counts
    /// outcomes in the order the store records them.
    async fn record_and_count(
        &self,
        sent: SendOutcome,
        sent_at: UtcMillis,
    ) -> (Outcome, Option<u32>, Option<Reached>) {
        let mut tally = self.tally.lock().await;
        let (outcome, rate_limited) = self.record(sent, sent_at).await;
        let generation = self.row.destination_generation;
        let reached = tally.count(&outcome, generation, self.policy.disable_after);
        (outcome, rate_limited, reached)
    }

    /// Checks the destination as it stands and the row's expiry, makes sure the lease outlasts
    /// the request, records that it is sent, and sends the row once (A §7.2, §7.3).
    async fn send(&self) -> Requested {
        let (tenant, id, token) = (self.row.tenant, self.row.id, &self.token);
        let again = Some(self.rate_limited);
        let destination = match self.store.destination(tenant, self.row.destination).await {
            Ok(destination) => destination,
            Err(error) => return Requested::finished(self.give_back(error).await, again),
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
            return match self.store.expire(tenant, id, token, now).await {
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
        let sent = tokio::select! {
            biased;
            outcome = self.sender.send(request) => outcome,
            () = self.clock.sleep_until(deadline) => SendOutcome::Retry {
                after: None,
                error: DeliveryError::Timeout,
            },
        };
        Requested::Answered { sent, sent_at }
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

    /// Gives the row back, claimable at once, after `error` kept its request from starting.
    async fn give_back(&self, error: StoreError) -> Outcome {
        if matches!(error, StoreError::Fatal(_) | StoreError::Closed) {
            return Outcome::Store(error);
        }
        match (self.release().await, error) {
            (Outcome::Store(releasing), _) => Outcome::Store(releasing),
            // The read already took its whole time limit, or the clock jumped past it.
            (_, StoreError::TimedOut) => Outcome::Uncounted,
            (_, error) => Outcome::Store(error),
        }
    }

    /// Records what the request came to, releasing the lease: `sent`; `retrying` at the
    /// receiver's `Retry-After` or the schedule's next time, but never past the row's expiry,
    /// where it expires instead; or `failed` once the row has had its tries. A 429 uses none of
    /// them. A write that finds the lease taken changes nothing and is not acted on. A failure
    /// counts at `sent_at`, when the request was recorded as sent.
    async fn record(&self, sent: SendOutcome, sent_at: UtcMillis) -> (Outcome, Option<u32>) {
        let (tenant, id, token) = (self.row.tenant, self.row.id, &self.token);
        let now = self.clock.now();
        let expires_at = self.policy.expires_at(self.row.queued_at);
        let retry = |wait: Duration| now.saturating_add(wait).min(expires_at);
        let (written, outcome, rate_limited) = match sent {
            SendOutcome::Sent(external) => {
                metrics::counter!("delivery_requests_total", "outcome" => "sent").increment(1);
                let written = self
                    .store
                    .complete(tenant, id, token, external.as_ref(), now)
                    .await;
                (written, Outcome::Accepted, None)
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
                let written = self.store.retry_at(tenant, id, token, retry(wait), &error);
                let outcome = Outcome::RateLimited { at: sent_at };
                (written.await, outcome, Some(limited))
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
                        let written = self.store.retry_at(tenant, id, token, at, &error).await;
                        (
                            written,
                            Outcome::Failed { error, at: sent_at },
                            Some(self.rate_limited),
                        )
                    }
                    None => {
                        metrics::counter!("delivery_requests_total", "outcome" => "failed")
                            .increment(1);
                        let written = self.store.fail(tenant, id, token, &error, now).await;
                        (written, Outcome::Failed { error, at: sent_at }, None)
                    }
                }
            }
            SendOutcome::Permanent { error, scope } => {
                metrics::counter!("delivery_requests_total", "outcome" => "failed").increment(1);
                let outcome = match (scope, error) {
                    (FailureScope::Destination, _) => Outcome::Refused(error),
                    (FailureScope::Delivery, DeliveryError::Render) => {
                        tracing::error!(
                            delivery = %id,
                            "a delivery could not be rendered, a bug: recorded as failed(render)"
                        );
                        Outcome::Uncounted
                    }
                    (FailureScope::Delivery, _) => Outcome::Failed { error, at: sent_at },
                };
                let written = self.store.fail(tenant, id, token, &error, now).await;
                (written, outcome, None)
            }
        };
        match written {
            Ok(LeaseOutcome::Applied) => (outcome, rate_limited),
            Ok(LeaseOutcome::Lost) => (Outcome::Uncounted, None),
            Err(error) => (Outcome::Store(error), Some(self.rate_limited)),
        }
    }
}

/// Expired rows not reported yet, and when they last were.
#[derive(Clone, Copy, Debug, Default)]
struct ExpiryReport {
    unreported: u64,
    last: Option<UtcMillis>,
}

impl ExpiryReport {
    fn add(&mut self) {
        self.unreported = self.unreported.saturating_add(1);
    }

    /// When the unreported rows are due to be reported: at once when none has been yet, else an
    /// hour after the last report. `None` with nothing to report.
    fn due_at(&self) -> Option<UtcMillis> {
        (self.unreported > 0).then(|| {
            self.last.map_or(UtcMillis::from_millis(i64::MIN), |last| {
                last.saturating_add(EXPIRY_REPORT_EVERY)
            })
        })
    }

    /// The expiries not reported yet, if any.
    fn unreported(&self) -> Option<u64> {
        (self.unreported > 0).then_some(self.unreported)
    }

    /// The unreported count, now reported at `now`.
    fn take(&mut self, now: UtcMillis) -> u64 {
        self.last = Some(now);
        std::mem::take(&mut self.unreported)
    }
}

/// Waits between tries of a failing store call: 1 s doubling up to 30 s. A read stopped by its
/// time limit is not counted: it already waited that long, or the clock jumped, and it is tried
/// again at once.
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

/// The envelope of a system event the tenant's actor raises at `now`: fact key `evt:<id>`, from
/// PolyZing itself.
fn system_envelope(tenant: TenantId, event: SystemEvent, now: UtcMillis) -> Envelope {
    let id = EventId::new(now);
    Envelope {
        schema: SchemaVersion::V1,
        id,
        fact_key: FactKey::event(id),
        revision: 0,
        scope: Scope::Tenant(tenant),
        source: SourceRef::System,
        occurred_at: now,
        observed_at: now,
        finality: Finality::NotApplicable,
        delayed: false,
        kind: EventKind::System(event),
    }
}

/// A destination kind as a system event's title names it.
const fn label(kind: DestinationKind) -> &'static str {
    match kind {
        DestinationKind::Webhook => "Webhook",
        DestinationKind::DiscordWebhook => "Discord webhook",
        DestinationKind::DiscordBotChannel => "Discord channel",
    }
}

/// `error` in words for a title.
fn describe(error: DeliveryError) -> String {
    match error {
        DeliveryError::Http(status) => format!("HTTP {status}"),
        DeliveryError::Timeout => "a timeout".to_owned(),
        DeliveryError::Network => "a network error".to_owned(),
        DeliveryError::Egress => "an egress refusal".to_owned(),
        DeliveryError::Render => "a render error".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);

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

    #[test]
    fn expiries_are_reported_at_once_then_at_most_hourly() {
        let mut report = ExpiryReport::default();
        assert_eq!(report.due_at(), None);
        report.add();
        report.add();
        assert!(report.due_at().is_some_and(|due| due <= T0));
        assert_eq!(report.take(T0), 2);
        assert_eq!(report.due_at(), None);
        report.add();
        assert_eq!(
            report.due_at(),
            Some(T0.saturating_add(EXPIRY_REPORT_EVERY))
        );
        let later = T0.saturating_add(EXPIRY_REPORT_EVERY);
        assert_eq!(report.take(later), 1);
        assert_eq!(report.take(later), 0);
    }

    #[test]
    fn system_events_are_the_tenants_own_from_polyzing() {
        let tenant = TenantId::new(T0);
        let event = SystemEvent {
            kind: SystemKind::DeliveriesExpired,
            severity: Severity::Warn,
            title: "t".to_owned(),
            details: Map::new(),
        };
        let envelope = system_envelope(tenant, event.clone(), T0);
        assert_eq!(envelope.fact_key, FactKey::event(envelope.id));
        assert_eq!(envelope.scope, Scope::Tenant(tenant));
        assert_eq!(envelope.source, SourceRef::System);
        assert_eq!((envelope.occurred_at, envelope.observed_at), (T0, T0));
        assert_eq!(envelope.kind, EventKind::System(event));
        assert_ne!(
            system_envelope(tenant, envelope_event(), T0).id,
            envelope.id
        );
    }

    fn envelope_event() -> SystemEvent {
        SystemEvent {
            kind: SystemKind::DestinationDisabled,
            severity: Severity::Warn,
            title: "t".to_owned(),
            details: Map::new(),
        }
    }

    #[test]
    fn titles_name_the_kind_and_the_error() {
        assert_eq!(describe(DeliveryError::Http(404)), "HTTP 404");
        assert_eq!(describe(DeliveryError::Timeout), "a timeout");
        assert_eq!(label(DestinationKind::Webhook), "Webhook");
        assert_eq!(label(DestinationKind::DiscordBotChannel), "Discord channel");
    }
}
