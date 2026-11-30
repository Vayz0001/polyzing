//! Delivery actors: one per active destination, claiming its rows while its limiter has room,
//! with lease fencing, `max_delivery_delay` expiry, `skipped(destination_changed)` and wakes on
//! commits, due times and lease expiry (A §7.2, §7.3).
//!
//! [`run_actors`] keeps one actor task per active destination whose kind has a sender. An actor
//! claims only while its kind's in-flight limit has room and sends each claimed row in a task of
//! its own, so a slow receiver holds up neither the actor nor another destination. Before a
//! request it checks the destination as it stands: a row for a destination that is off is
//! skipped as `destination_off`, one committed for another `config_generation` as
//! `destination_changed`, and one older than `max_delivery_delay` expires. Every attempt ends
//! with a fenced write that releases the lease (sent, retrying at its next time, or failed), so
//! an idle actor holds no lease. It waits for a commit, a queue change, its next due time (a
//! retry or another holder's expired lease), its hourly expiry report or a periodic look.

use std::collections::{HashMap, HashSet};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::destination::{DestinationKind, DestinationStatus};
use polyzing_core::event::envelope::{Envelope, Finality, SchemaVersion, SourceRef};
use polyzing_core::event::fact::FactKey;
use polyzing_core::event::kinds::{EventKind, SystemEvent, SystemKind};
use polyzing_core::ids::{DestinationId, EventId, Seq, TenantId};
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
use serde_json::{Map, Value};
use tokio::sync::watch;
use tokio::task::{Id as TaskId, JoinError, JoinSet};

use crate::registry::{FailureScope, SendOutcome, SendRequest, Sender, SenderRegistry};
use crate::retry::{FailureStreak, KindPolicy};

/// How long a claim leases its rows (A §7.2).
pub const LEASE: Duration = Duration::from_secs(60);

/// At most one `system.deliveries_expired` per destination per this (A §7.3).
pub const EXPIRY_REPORT_EVERY: Duration = Duration::from_secs(3_600);

/// The longest an actor waits for a sender's answer before it counts the attempt as a timeout.
/// Senders bound their own requests well below it (10 s for Discord, 15 s for webhooks). It stays
/// under [`LEASE`] so a hung sender never outlives the lease, after which the row could be
/// claimed and sent beside it.
const SEND_LIMIT: Duration = Duration::from_secs(45);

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
    /// The delivery queue and the destinations.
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

/// Runs one actor per active destination whose kind has a sender until `stop`, starting actors
/// for destinations that become active and letting the actor of one that is no longer active
/// end once its queue is empty. On `stop` no actor claims again, and this returns once every
/// request in flight has been answered and recorded. Run it after `release_all_leases`.
///
/// # Errors
///
/// [`DeliveryFatal`] after a fatal storage failure, once the other actors have stopped.
pub async fn run_actors<S>(deps: ActorDeps<S>, stop: StopSignal) -> Result<(), DeliveryFatal>
where
    S: DeliveryQueue + DestinationStore + Clone + Send + Sync + 'static,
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
        halt,
        halted,
        tasks: JoinSet::new(),
        by_task: HashMap::new(),
        listed: HashMap::new(),
        cooling: HashMap::new(),
        unsupported: HashSet::new(),
    };
    let outcome = actors.supervise(&stop).await;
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

/// The actors, by destination.
struct Supervisor<S> {
    store: S,
    shared: Shared,
    senders: SenderRegistry,
    wakes: Wakes,
    /// Stops every actor: on `stop`, or after one failed fatally.
    halt: StopTrigger,
    halted: StopSignal,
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
    S: DeliveryQueue + DestinationStore + Clone + Send + Sync + 'static,
{
    /// Refreshes the actors on every commit, queue change and actor end until `stop`.
    async fn supervise(&mut self, stop: &StopSignal) -> Result<(), DeliveryFatal> {
        let mut backoff = StoreBackoff::default();
        let (mut commits_open, mut queue_open) = (true, true);
        loop {
            let wait = match self.store.active_destinations().await {
                Ok(active) => {
                    backoff.succeeded();
                    self.refresh(&active);
                    RECHECK
                }
                Err(StoreError::Closed) => return Ok(()),
                Err(StoreError::Fatal(error)) => {
                    return Err(DeliveryFatal(StoreError::Fatal(error)));
                }
                // The read already took its whole time limit, or the clock jumped past it.
                Err(StoreError::TimedOut) => Duration::ZERO,
                Err(error) => {
                    tracing::warn!(%error, "reading the active destinations failed");
                    backoff.failed()
                }
            };
            tokio::select! {
                biased;
                () = stop.stopped() => return Ok(()),
                Some(joined) = self.tasks.join_next_with_id() => self.ended(joined)?,
                changed = self.wakes.commits.changed(), if commits_open => {
                    commits_open = changed.is_ok();
                }
                changed = self.wakes.queue.changed(), if queue_open => {
                    queue_open = changed.is_ok();
                }
                () = self.shared.clock.sleep(wait) => {}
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
                self.start(destination);
            }
        }
    }

    fn start(&mut self, destination: &ActiveDestination) {
        if self.cooling.contains_key(&destination.id) {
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
        let (listed, listening) = watch::channel(true);
        let actor = Actor {
            tenant: destination.tenant,
            destination: destination.id,
            kind: destination.kind,
            policy: KindPolicy::of(destination.kind),
            store: self.store.clone(),
            sender: Arc::clone(sender),
            shared: self.shared.clone(),
            wakes: self.wakes.clone(),
            listed: listening,
            halted: self.halted.clone(),
            in_flight: JoinSet::new(),
            streak: FailureStreak::default(),
            expired: ExpiryReport::default(),
            disabled: false,
            backoff: StoreBackoff::default(),
        };
        let task = self.tasks.spawn(actor.run());
        self.by_task.insert(task.id(), destination.id);
        self.listed.insert(destination.id, listed);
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

/// What one request came to, as its actor counts it.
#[derive(Debug)]
enum Attempt {
    /// The receiver accepted the row.
    Accepted,
    /// The request failed and the row retries or failed for good: one more failure of the
    /// destination.
    Failed(DeliveryError),
    /// The receiver refused the destination itself, such as Discord's 401, 403 or 404.
    Refused(DeliveryError),
    /// Nothing about the destination: the lease was gone before the request, or the row could
    /// not be rendered.
    Uncounted,
    /// A store call failed; the row stays leased until its lease expires and is claimed again.
    Store(StoreError),
}

/// What happens to a claimed row.
enum Verdict<'d> {
    Skip(SkipReason),
    Expire,
    Send(&'d Arc<StoredDestination>),
}

/// The verdict on `row` at `now`, with `destination` as it stands: skipped when the destination
/// is gone or off, or was committed for another `config_generation` (A §7.1); expired once older
/// than the kind allows; sent otherwise.
fn verdict<'d>(
    row: &ClaimedDelivery,
    destination: Option<&'d Arc<StoredDestination>>,
    policy: &KindPolicy,
    now: UtcMillis,
) -> Verdict<'d> {
    match destination {
        None => Verdict::Skip(SkipReason::DestinationOff),
        Some(destination) if destination.status != DestinationStatus::Active => {
            Verdict::Skip(SkipReason::DestinationOff)
        }
        Some(destination) if destination.config_generation != row.destination_generation => {
            Verdict::Skip(SkipReason::DestinationChanged {
                current: destination.config_generation,
            })
        }
        Some(_) if policy.is_expired(row.created_at, now) => Verdict::Expire,
        Some(destination) => Verdict::Send(destination),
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
    /// Whether the destination is still active; the actor ends once it is not and nothing is
    /// queued or in flight.
    listed: watch::Receiver<bool>,
    halted: StopSignal,
    in_flight: JoinSet<Attempt>,
    streak: FailureStreak,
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
            let mut retry_at = None;
            let queue = if stopping {
                None
            } else {
                match self.fill().await {
                    Ok(queue) => {
                        self.backoff.succeeded();
                        Some(queue)
                    }
                    Err(StoreError::Closed) => {
                        stopping = true;
                        None
                    }
                    Err(StoreError::Fatal(error)) => {
                        return Err(DeliveryFatal(StoreError::Fatal(error)));
                    }
                    Err(StoreError::TimedOut) => {
                        // The read already took its whole time limit, or the clock jumped past
                        // it: try again at once.
                        retry_at = Some(self.shared.clock.now());
                        None
                    }
                    Err(error) => {
                        tracing::warn!(
                            %error,
                            destination = %self.destination,
                            "a delivery store call failed"
                        );
                        retry_at = Some(
                            self.shared
                                .clock
                                .now()
                                .saturating_add(self.backoff.failed()),
                        );
                        None
                    }
                }
            };
            let idle = self.in_flight.is_empty();
            let unlisted = matches!(queue, Some(Queue::Empty)) && !*self.listed.borrow();
            if idle && (stopping || unlisted) {
                self.report_expired(true).await;
                return Ok(());
            }
            self.report_expired(false).await;
            let deadline = self.deadline(queue, retry_at);
            tokio::select! {
                biased;
                () = self.halted.stopped(), if !stopping => stopping = true,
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
            Some(Queue::Empty | Queue::Full) | None => retry_at,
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

    /// Claims due rows while there is room: skips and expires what may not be sent, and starts a
    /// request for the rest.
    async fn fill(&mut self) -> StoreResult<Queue> {
        loop {
            let Some(room) = self.room() else {
                return Ok(Queue::Full);
            };
            let now = self.shared.clock.now();
            match self.store.next_due(self.tenant, self.destination).await? {
                None => return Ok(Queue::Empty),
                Some(due) if due > now => return Ok(Queue::DueAt(due)),
                Some(_) => {}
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
            let destination = self
                .store
                .destination(self.tenant, self.destination)
                .await?
                .map(Arc::new);
            if self.disabled
                && destination
                    .as_ref()
                    .is_some_and(|destination| destination.status == DestinationStatus::Active)
            {
                // Its owner turned it back on: count failures afresh.
                self.disabled = false;
                self.streak.succeeded();
            }
            for row in rows {
                match verdict(&row, destination.as_ref(), &self.policy, now) {
                    Verdict::Skip(reason) => {
                        self.store
                            .skip(self.tenant, row.id, &token, &reason, now)
                            .await?;
                        metrics::counter!("deliveries_skipped_total", "reason" => reason.as_str())
                            .increment(1);
                    }
                    Verdict::Expire => {
                        if self.store.expire(self.tenant, row.id, &token, now).await?
                            == LeaseOutcome::Applied
                        {
                            self.expired.add();
                            metrics::counter!("deliveries_expired_total").increment(1);
                        }
                    }
                    Verdict::Send(destination) => {
                        let request = Request {
                            store: self.store.clone(),
                            clock: Arc::clone(&self.shared.clock),
                            sender: Arc::clone(&self.sender),
                            policy: self.policy,
                            destination: Arc::clone(destination),
                            row,
                            token: token.clone(),
                        };
                        self.in_flight.spawn(request.attempt());
                    }
                }
            }
        }
    }

    /// Counts what a finished request came to, disabling the destination when it says so.
    async fn settle(&mut self, joined: Result<Attempt, JoinError>) -> Result<(), DeliveryFatal> {
        let now = self.shared.clock.now();
        match joined {
            Ok(Attempt::Accepted) => self.streak.succeeded(),
            Ok(Attempt::Failed(error)) => {
                self.streak.failed(now);
                if let Some(limit) = self.policy.disable_after
                    && self.streak.reached(limit, now)
                {
                    let failures = self.streak.failures();
                    return self.disable(error, Some(failures)).await;
                }
            }
            Ok(Attempt::Refused(error)) => return self.disable(error, None).await,
            Ok(Attempt::Uncounted) => {}
            Ok(Attempt::Store(StoreError::Fatal(error))) => {
                return Err(DeliveryFatal(StoreError::Fatal(error)));
            }
            Ok(Attempt::Store(error)) => {
                tracing::warn!(
                    %error,
                    destination = %self.destination,
                    "recording a delivery attempt failed; the row is claimed again once its lease \
                     expires"
                );
            }
            Err(error) => {
                tracing::error!(
                    %error,
                    destination = %self.destination,
                    "a delivery request task failed; the row is claimed again once its lease \
                     expires"
                );
            }
        }
        Ok(())
    }

    /// Disables the destination after `error` (or after `failures` in a row), re-activates the
    /// tenant's rules and raises `system.destination_disabled`, once (A §7.3).
    async fn disable(
        &mut self,
        error: DeliveryError,
        failures: Option<u32>,
    ) -> Result<(), DeliveryFatal> {
        if self.disabled {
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

    /// Raises the expiries not reported yet: when an hour has passed since the last report, or
    /// at once when `now_or_never` (the actor is ending).
    async fn report_expired(&mut self, now_or_never: bool) {
        let now = self.shared.clock.now();
        let due = self
            .expired
            .due_at()
            .is_some_and(|due| now_or_never || due <= now);
        if !due {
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
    policy: KindPolicy,
    destination: Arc<StoredDestination>,
    row: ClaimedDelivery,
    token: ClaimToken,
}

impl<S: DeliveryQueue> Request<S> {
    /// Records the attempt, sends the row once, and records what came of it, releasing the
    /// lease: `sent`, `retrying` at the next time (the receiver's `Retry-After` when it gave
    /// one) or `failed` once the row has had its tries (A §7.2, §7.3).
    async fn attempt(self) -> Attempt {
        let (tenant, id, token) = (self.row.tenant, self.row.id, &self.token);
        let now = self.clock.now();
        match self.store.mark_sent(tenant, id, token, now).await {
            Ok(LeaseOutcome::Applied) => {}
            Ok(LeaseOutcome::Lost) => return Attempt::Uncounted,
            Err(error) => return Attempt::Store(error),
        }
        let request = SendRequest {
            tenant,
            destination: &self.destination,
            delivery: &self.row,
            now,
        };
        let outcome = tokio::select! {
            biased;
            outcome = self.sender.send(request) => outcome,
            () = self.clock.sleep(SEND_LIMIT) => SendOutcome::Retry {
                after: None,
                error: DeliveryError::Timeout,
            },
        };
        let now = self.clock.now();
        let (written, attempt) = match outcome {
            SendOutcome::Sent(external) => {
                metrics::counter!("delivery_requests_total", "outcome" => "sent").increment(1);
                let written = self
                    .store
                    .complete(tenant, id, token, external.as_ref(), now)
                    .await;
                (written, Attempt::Accepted)
            }
            SendOutcome::Retry { after, error } => {
                let tried = self.row.attempts.saturating_add(1);
                let written = match self.policy.retries.after_failure(id, tried) {
                    Some(wait) => {
                        metrics::counter!("delivery_requests_total", "outcome" => "retry")
                            .increment(1);
                        let at = now.saturating_add(after.unwrap_or(wait));
                        self.store.retry_at(tenant, id, token, at, &error).await
                    }
                    None => {
                        metrics::counter!("delivery_requests_total", "outcome" => "failed")
                            .increment(1);
                        self.store.fail(tenant, id, token, &error, now).await
                    }
                };
                (written, Attempt::Failed(error))
            }
            SendOutcome::Permanent { error, scope } => {
                metrics::counter!("delivery_requests_total", "outcome" => "failed").increment(1);
                let attempt = match (scope, error) {
                    (FailureScope::Destination, _) => Attempt::Refused(error),
                    (FailureScope::Delivery, DeliveryError::Render) => {
                        tracing::error!(
                            delivery = %id,
                            "a delivery could not be rendered, a bug: recorded as failed(render)"
                        );
                        Attempt::Uncounted
                    }
                    (FailureScope::Delivery, _) => Attempt::Failed(error),
                };
                (
                    self.store.fail(tenant, id, token, &error, now).await,
                    attempt,
                )
            }
        };
        match written {
            Ok(_) => attempt,
            Err(error) => Attempt::Store(error),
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
