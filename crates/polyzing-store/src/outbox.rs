//! The delivery outbox: rows committed with their transition, claimed per destination under a
//! fenced lease, and digest windows (A §7.2, §7.7).
//!
//! Every per-row operation is fenced by the claim token: a holder whose lease was reclaimed gets
//! `LeaseOutcome::Lost` (or `AttemptCommit::Lost`) and its write changes nothing. `mark_sent` is
//! the point that authorizes a request: it is refused once the lease has expired, so a holder that
//! overran its lease never sends while another may have claimed the row, and unless the
//! destination is still active at the row's generation, so an edit or a disable committed before
//! it stops the request. The queue counts usage as it goes: `deliveries_ok` on `complete`,
//! `deliveries_failed` on `fail` and `expire`, and `webhook_attempts` on a webhook row's
//! `mark_sent`.
//!
//! The store also decides when a failing destination is disabled (A §7.3). In the transaction
//! that records an attempt's outcome, `complete`, `retry_at` and `fail` extend or reset a
//! webhook destination's [`FailureStreak`] and disable the destination, bumping the tenant's
//! config revision, once the streak reaches [`WEBHOOK_FAILURE_LIMIT`] or the receiver refused the
//! destination ([`FailDisposition::Refused`]). Only an outcome of a request `mark_sent`
//! authorized under the claim being finalized, at the destination's current generation and
//! activation, counts: a request authorized before an edit or a re-enable never touches the new
//! streak.
//!
//! What delivery must report is committed as a durable [`SystemNotice`] with its cause (A §7.3):
//! the disable enqueues one `system.destination_disabled` in its transaction, and `expire` counts
//! the row into its destination's `system.deliveries_expired` report, the first due
//! [`EXPIRY_REPORT_GATHER`] after its first expiry and the next no sooner than
//! [`EXPIRY_REPORT_EVERY`] later. The engine reads due notices with
//! `DeliveryQueue::due_system_notices`, which seals them, and stores each one's event in the
//! `commit_batch` transaction that retires it, so a notice is raised exactly once, with every
//! expiry it counts, across crashes and restarts.

use std::fmt;
use std::future::Future;
use std::num::{NonZeroU32, NonZeroU64};
use std::str::FromStr;
use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_core::destination::DestinationKind;
use polyzing_core::entitlements::LimitKind;
use polyzing_core::event::alert::AlertTransition;
use polyzing_core::event::fact::FactKey;
use polyzing_core::ids::{
    ConfigRevision, DeliveryId, DestinationId, DigestId, EventId, MuteId, Seq, TenantId,
    TransitionId,
};
use polyzing_core::rules::policy::{
    DigestCause, DigestWindow, Notify, RouteDecision, RouteOutcome,
};
use serde_json::Value;
use uuid::{Timestamp, Uuid};

use crate::error::StoreResult;

/// One delivery row in a batch: transition, destination, route outcome, priority, the render
/// inputs fixed at commit (`render_spec`, the destination's `config_generation`) and the first
/// attempt time. Unique per `(transition_id, destination_id)`.
///
/// The row takes its tenant, alert, `seq` and priority from its transition, which must be
/// committed first (in the same item) and must be the transition the row is committed with:
/// higher severities are claimed first. A `Digested` decision must carry its window; the row
/// joins it, opening it if needed. A digested or sendable (`Pending`) row of a later transition
/// joins the open window holding an earlier transition of its alert instead (a sendable one as a
/// `Correction` member), whatever its decision, and a row for a window that has closed joins the
/// next window that window's close named. So a correction never overtakes what it corrects, and
/// a digest never waits for a row that waits for it (A §7.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewDelivery {
    /// The row's id, `delivery_id(transition, destination)`: the `webhook-id`.
    pub id: DeliveryId,
    /// The transition it delivers.
    pub transition: TransitionId,
    /// The destination.
    pub destination: DestinationId,
    /// The destination's kind.
    pub destination_kind: DestinationKind,
    /// The destination's `config_generation` at commit; a different one at send skips the row
    /// as `destination_changed` (A §7.1).
    pub destination_generation: u64,
    /// Route policy's outcome and, when digested, the window.
    pub decision: RouteDecision,
    /// The format resolved at commit, opaque to the store (A §7.2).
    pub render_spec: Value,
    /// When a pending row is first due.
    pub due_at: UtcMillis,
}

/// The token a claim writes on its rows; it fences the lease against a later reclaim (A §7.2).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ClaimToken(Uuid);

impl ClaimToken {
    /// A fresh token: a UUIDv7 stamped with `now`, whose 74 random bits keep two claims apart.
    #[must_use]
    pub fn new(now: UtcMillis) -> Self {
        let millis = u64::try_from(now.as_millis()).unwrap_or(0);
        let nanos = u32::try_from(millis % 1_000).unwrap_or(0) * 1_000_000;
        Self(Uuid::new_v7(Timestamp::from_unix_time(
            millis / 1_000,
            nanos,
            0,
            0,
        )))
    }

    /// A stored token.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(Uuid::from_bytes(bytes))
    }

    /// The token's bytes, for storage.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        self.0.as_bytes()
    }
}

/// A leased row with everything needed to render and send it the same way on every retry: the
/// transition's `facts_json`, the rule version, `render_spec`, `destination_generation`,
/// attempts, transition kind and, for a digest row, its members; and what the actor's expiry and
/// disable rules read: when the row was last queued and its destination's failure streak.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimedDelivery {
    /// The tenant.
    pub tenant: TenantId,
    /// The row: the `webhook-id`.
    pub id: DeliveryId,
    /// The destination.
    pub destination: DestinationId,
    /// The destination's `config_generation` the row may be sent to: the one at commit (at
    /// close for a digest), or the one pinned by a replay (`requeue_skipped`). A different
    /// generation at send skips the row as `destination_changed` (A §7.1).
    pub destination_generation: u64,
    /// The format resolved at commit.
    pub render_spec: Value,
    /// Whether the message raises a push notification.
    pub notify: Notify,
    /// Requests sent so far.
    pub attempts: u32,
    /// When the row was committed.
    pub created_at: UtcMillis,
    /// When the row was last queued to send: its commit, or the latest replay
    /// (`requeue_skipped`). `max_delivery_delay` counts from here, so a replayed row is sent,
    /// not expired at once (A §7.3).
    pub queued_at: UtcMillis,
    /// The destination's failure streak when the row was claimed, for a webhook row whose
    /// `destination_generation` is still the destination's current `config_generation`: `None`
    /// when the latest attempt outcome recorded at that generation was a success, or none was
    /// recorded, and always for a row of an older generation or another kind. What the store's
    /// disable rule counts, as of the claim; the store applies the rule itself (A §7.3).
    pub failure_streak: Option<FailureStreak>,
    /// When this lease ends.
    pub lease_until: UtcMillis,
    /// The `polyzing.event/v1` payload of the event the transition reflects, exactly as
    /// committed, for `include_event` (A §7.5); `None` for a digest or a transition without
    /// one.
    pub event: Option<Value>,
    /// What to send.
    pub content: DeliveryContent,
}

/// A webhook destination's run of failed attempts at one config generation (A §7.3): the store
/// disables the destination once it reaches [`WEBHOOK_FAILURE_LIMIT`].
///
/// Only an attempt counts: an outcome of a row for which a request was sent (`mark_sent`) under
/// the claim being finalized, so a reclaimed row's outcome without a new `mark_sent` changes
/// nothing. `retry_at` and `fail` extend it (a 429 included), except for
/// `DeliveryError::Render`, which is a bug of ours and reaches no receiver; `complete` resets it.
/// Outcomes count in the order the store records them. Only an outcome at the destination's
/// current `config_generation` and activation is recorded: the first one after an edit starts the
/// streak over, turning the destination back on starts it over, and a late one of a request
/// authorized before either changes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FailureStreak {
    /// When the streak's earliest failed attempt was sent.
    pub since: UtcMillis,
    /// Attempts that failed in a row since.
    pub failures: NonZeroU32,
}

/// When the store disables a destination that keeps failing: at the attempt outcome that makes
/// its streak this many failures in a row, sent at least `failing_for` apart from the earliest to
/// the latest (A §7.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FailureLimit {
    /// Failed attempts in a row.
    pub failures: u32,
    /// How long the destination has been failing, by when its failed requests were sent.
    pub failing_for: Duration,
}

impl FailureLimit {
    /// Whether `streak`, whose latest failed attempt was sent at `latest`, reaches the limit.
    /// Send times decide, not when outcomes are recorded, so a failure answered late does not
    /// stretch the streak and one sent before another but recorded after it does not shorten it.
    #[must_use]
    pub fn reached(&self, streak: FailureStreak, latest: UtcMillis) -> bool {
        streak.failures.get() >= self.failures
            && latest.saturating_duration_since(streak.since) >= self.failing_for
    }
}

/// Webhooks are disabled after 24 h failing and 20 failed attempts in a row (A §7.3).
pub const WEBHOOK_FAILURE_LIMIT: FailureLimit = FailureLimit {
    failures: 20,
    failing_for: Duration::from_secs(24 * 3_600),
};

/// At most one `system.deliveries_expired` per destination per this: each expiry report of a
/// destination is due at least this long after the one before it (A §7.3).
pub const EXPIRY_REPORT_EVERY: Duration = Duration::from_secs(3_600);

/// How long after the first expiry since its destination's last report hour the next report is
/// due, so rows that expire together, as after an outage, count into one report.
pub const EXPIRY_REPORT_GATHER: Duration = Duration::from_secs(60);

/// A system event delivery committed with its cause, kept until the engine raises it (A §7.3).
///
/// The engine stores the notice's event under [`SystemNotice::event`], as the tenant's event,
/// and that insert retires the notice in the same `commit_batch` transaction: there is no
/// separate acknowledgement, so no crash can leave the event stored and the notice due. Every
/// read of a notice gives the same id, time and content, so a retry raises the same event (fact
/// key `evt:<event>`) and a repeated insert of it is a store duplicate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemNotice {
    /// The tenant.
    pub tenant: TenantId,
    /// The id its event is stored under, minted once when the notice was committed.
    pub event: EventId,
    /// The destination it is about, which may since have been turned off or deleted.
    pub destination: DestinationId,
    /// The destination's kind.
    pub destination_kind: DestinationKind,
    /// When it is due, and its event's time: when the destination was disabled, or the expiry
    /// report's time.
    pub at: UtcMillis,
    /// What it reports.
    pub kind: NoticeKind,
}

/// What a [`SystemNotice`] reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NoticeKind {
    /// `system.deliveries_expired`: rows of the destination that expired unsent, counted into
    /// one report.
    DeliveriesExpired {
        /// How many rows.
        expired: NonZeroU64,
        /// The `max_delivery_delay` they outlived, as their delivery actor applied it.
        max_delivery_delay: Duration,
    },
    /// `system.destination_disabled`: the store disabled the destination for this cause.
    DestinationDisabled(DisableCause),
}

/// What a delivery row sends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeliveryContent {
    /// One alert transition.
    Transition(AlertTransition),
    /// A closed digest window: its members in commit order. An alert may appear more than once;
    /// its latest transition is its state (A §7.7).
    Digest {
        /// The window.
        digest: DigestId,
        /// Its members.
        members: Vec<DigestMember>,
    },
}

/// The receiver's id for a sent message, such as a Discord message id: 1 to 256 characters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalId(String);

/// Text that is not an [`ExternalId`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("an external id is 1 to 256 characters")]
pub struct BadExternalId;

impl ExternalId {
    /// The most characters in an external id.
    pub const MAX_CHARS: usize = 256;

    /// The id.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for ExternalId {
    type Err = BadExternalId;

    fn from_str(text: &str) -> Result<Self, BadExternalId> {
        if text.is_empty() || text.chars().count() > Self::MAX_CHARS {
            return Err(BadExternalId);
        }
        Ok(Self(text.to_owned()))
    }
}

/// What went wrong with an attempt: an HTTP status, a timeout, a network error, a render bug
/// (`failed(render)` pages the operator, A §7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DeliveryError {
    /// The receiver answered with this status (100 to 599).
    Http(u16),
    /// No complete answer within the timeout.
    Timeout,
    /// Connecting, TLS or reading the answer failed.
    Network,
    /// The egress guard refused the address (A §13).
    Egress,
    /// The row could not be rendered: a bug.
    Render,
}

/// A stored text that is not a [`DeliveryError`], [`SkipReason`] or other outbox name.
#[derive(Clone, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("unknown outbox name {0:?}")]
pub struct UnknownOutboxName(pub String);

impl fmt::Display for DeliveryError {
    /// The stored form: `http_503`, `timeout`, `network`, `egress` or `render`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http(status) => write!(f, "http_{status}"),
            Self::Timeout => f.write_str("timeout"),
            Self::Network => f.write_str("network"),
            Self::Egress => f.write_str("egress"),
            Self::Render => f.write_str("render"),
        }
    }
}

impl FromStr for DeliveryError {
    type Err = UnknownOutboxName;

    fn from_str(text: &str) -> Result<Self, UnknownOutboxName> {
        let unknown = || UnknownOutboxName(text.to_owned());
        Ok(match text {
            "timeout" => Self::Timeout,
            "network" => Self::Network,
            "egress" => Self::Egress,
            "render" => Self::Render,
            _ => {
                let status: u16 = text
                    .strip_prefix("http_")
                    .filter(|digits| digits.len() == 3)
                    .and_then(|digits| digits.parse().ok())
                    .filter(|status| (100..=599).contains(status))
                    .ok_or_else(unknown)?;
                Self::Http(status)
            }
        })
    }
}

/// Why a row was not sent although it was due (A §7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SkipReason {
    /// The destination was disabled, suspended or deleted.
    DestinationOff,
    /// The destination's `config_generation` changed since the row was committed (a new URL or
    /// channel); `/replay` can resend it.
    DestinationChanged {
        /// The destination's generation when the row was skipped. A replay pins the
        /// destination's generation as it stands then, so an edit after the replay skips the row
        /// again.
        current: u64,
    },
}

impl SkipReason {
    /// The stored name: `destination_off` or `destination_changed`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DestinationOff => "destination_off",
            Self::DestinationChanged { .. } => "destination_changed",
        }
    }
}

/// Where a delivery row stands: the route outcome it was committed with, or where a pending row
/// went since (A §7.1, §7.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DeliveryStatus {
    /// Below the route's `min_severity`.
    Filtered,
    /// Not sent because of the destination's state, at commit or at send.
    Skipped(SkipReason),
    /// The tenant was over a delivery limit.
    Held(LimitKind),
    /// A mute covered it.
    Muted(MuteId),
    /// Quiet hours with behaviour `skip` applied.
    QuietSkipped,
    /// A member of a digest window.
    Digested {
        /// The window it belongs to now.
        digest: DigestId,
        /// Why it was digested.
        cause: DigestCause,
    },
    /// Due to be sent.
    Pending,
    /// Claimed by an actor.
    Leased,
    /// Due again: after a failed attempt, with its error, or after a restart released its lease.
    Retrying(Option<DeliveryError>),
    /// The receiver accepted it.
    Sent,
    /// It failed for good.
    Failed(DeliveryError),
    /// It outlived the destination's `max_delivery_delay`.
    Expired,
}

impl DeliveryStatus {
    /// The status a route outcome commits a row with.
    #[must_use]
    pub const fn of(outcome: RouteOutcome) -> Self {
        match outcome {
            RouteOutcome::Filtered => Self::Filtered,
            RouteOutcome::Skipped => Self::Skipped(SkipReason::DestinationOff),
            RouteOutcome::Held(limit) => Self::Held(limit),
            RouteOutcome::Muted(mute) => Self::Muted(mute),
            RouteOutcome::QuietSkipped => Self::QuietSkipped,
            RouteOutcome::Digested { digest, cause } => Self::Digested { digest, cause },
            RouteOutcome::Pending(_) => Self::Pending,
        }
    }

    /// Whether the row may still be sent: pending, leased or retrying. A later transition to
    /// the same destination waits while an earlier one is unfinished (A §7.2).
    #[must_use]
    pub const fn is_unfinished(self) -> bool {
        matches!(self, Self::Pending | Self::Leased | Self::Retrying(_))
    }
}

/// A delivery row as the alert page shows it (A §7.8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryRecord {
    /// The row.
    pub id: DeliveryId,
    /// The transition it delivers.
    pub transition: TransitionId,
    /// The destination.
    pub destination: DestinationId,
    /// Where it stands.
    pub status: DeliveryStatus,
    /// Requests sent.
    pub attempts: u32,
    /// The receiver's id for it, once sent.
    pub external_id: Option<ExternalId>,
    /// When it was committed.
    pub created_at: UtcMillis,
    /// When the latest request was sent.
    pub last_attempt_at: Option<UtcMillis>,
    /// When a pending or retrying row is due.
    pub next_attempt_at: Option<UtcMillis>,
}

/// A digest window whose close time has passed: tenant, destination and digest id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DueDigest {
    /// The tenant.
    pub tenant: TenantId,
    /// The destination.
    pub destination: DestinationId,
    /// The window.
    pub digest: DigestId,
    /// When it was due to close.
    pub closes_at: UtcMillis,
}

/// One member of an open digest window: its delivery row, alert and transition, and the facts
/// mutes match on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DigestMember {
    /// The member's delivery row.
    pub delivery: DeliveryId,
    /// Its commit order.
    pub seq: Seq,
    /// The alert's fact.
    pub fact_key: FactKey,
    /// The transition, with the alert, rule, severity and facts.
    pub transition: AlertTransition,
}

/// The closer's decision for one digest window: the member set it read with
/// `DeliveryQueue::digest_members`, the outcome of each member its re-check excluded, such
/// as `RouteOutcome::Muted(MuteId)`, and the window that takes members joining after the read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DigestClose {
    /// The members read, by delivery row.
    pub members: Vec<DeliveryId>,
    /// The destination's next window by its policy, closing after this one: members that joined
    /// after the read go there, and so do rows committed later for this closed window.
    pub next: DigestWindow,
    /// Members the re-check excluded, each with a final outcome: `Filtered`, `Skipped`,
    /// `Held`, `Muted` or `QuietSkipped`.
    pub excluded: Vec<(DeliveryId, RouteOutcome)>,
    /// The destination's kind.
    pub destination_kind: DestinationKind,
    /// The destination's `config_generation` now.
    pub destination_generation: u64,
    /// The digest's format.
    pub render_spec: Value,
    /// Whether the digest raises a push notification.
    pub notify: Notify,
}

/// Whether a fenced write applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LeaseOutcome {
    /// The caller still held the lease and the row changed.
    Applied,
    /// The lease expired and was reclaimed or the row moved on; nothing changed. `mark_sent` also
    /// answers it when it skipped the row because its destination changed or is off: no request
    /// is authorized.
    Lost,
}

/// How a row's final failure bears on its destination (A §7.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FailDisposition {
    /// The row has had its tries, or only it failed: one more failed attempt of a webhook
    /// destination's [`FailureStreak`].
    Final,
    /// The receiver refused the destination itself, such as Discord's 401, 403 or 404: the store
    /// disables the destination at once.
    Refused,
}

/// Why the store disabled a destination (A §7.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DisableCause {
    /// The failure whose outcome disabled it.
    pub error: DeliveryError,
    /// The failed attempts in a row that reached [`WEBHOOK_FAILURE_LIMIT`], or `None` when the
    /// receiver refused the destination.
    pub failures: Option<NonZeroU32>,
}

impl fmt::Display for DisableCause {
    /// In words, for a status reason or a title: `HTTP 404`, or `20 failures in a row, the last
    /// HTTP 503`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let error = match self.error {
            DeliveryError::Http(status) => format!("HTTP {status}"),
            DeliveryError::Timeout => "a timeout".to_owned(),
            DeliveryError::Network => "a network error".to_owned(),
            DeliveryError::Egress => "an egress refusal".to_owned(),
            DeliveryError::Render => "a render error".to_owned(),
        };
        match self.failures {
            Some(failures) => write!(f, "{failures} failures in a row, the last {error}"),
            None => f.write_str(&error),
        }
    }
}

/// What a fenced write of an attempt's outcome (`complete`, `retry_at`, `fail`) committed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AttemptCommit {
    /// The lease expired and was reclaimed or the row moved on; nothing changed.
    Lost,
    /// The outcome was recorded.
    Applied,
    /// The outcome was recorded and, in the same transaction, disabled the destination, which was
    /// active at the row's generation and activation, and bumped the tenant's config revision.
    /// Only the write that turns the destination off answers this, so it comes once per disable:
    /// the actor activates `revision`. The same transaction enqueued one
    /// `system.destination_disabled` [`SystemNotice`], which the engine raises.
    Disabled {
        /// The tenant's config revision the disable saved.
        revision: ConfigRevision,
        /// Why.
        cause: DisableCause,
    },
}

/// The delivery queue of each destination, used by its delivery actor.
pub trait DeliveryQueue: Send + Sync {
    /// Leases up to `max` rows of the destination with `token` until `now + lease`: rows due by
    /// `now` and rows whose lease expired, by priority then `seq`, skipping any row whose alert
    /// has an earlier unfinished transition to the same destination (A §7.2).
    ///
    /// A digest row carries every member's transition, so it waits like them, and also waits for
    /// every earlier (lower `seq`) unfinished digest row of the destination; a transition row
    /// waits for an unfinished digest row holding an earlier transition of its alert. Unfinished
    /// means pending, retrying or leased; priority never lets a row overtake what it waits for.
    fn claim(
        &self,
        tenant: TenantId,
        destination: DestinationId,
        token: &ClaimToken,
        now: UtcMillis,
        lease: Duration,
        max: NonZeroU32,
    ) -> impl Future<Output = StoreResult<Vec<ClaimedDelivery>>> + Send;

    /// Authorizes one request for the row and records that it is about to be sent: `attempts`
    /// grows only here (A §7.2).
    ///
    /// `Applied` only while `token` holds a live lease and the row's destination is one of the
    /// tenant's, active, at the row's `destination_generation`; the destination's current
    /// activation is captured, so the request's outcome counts toward its streak only while that
    /// holds. Otherwise `Lost`, with no attempt or usage counted: when the lease is still held,
    /// the row is skipped in the same transaction, as `destination_changed` with the
    /// destination's generation when it was edited, or `destination_off` when it is off or gone.
    /// An edit committed after this cannot recall the request it authorized.
    fn mark_sent(
        &self,
        tenant: TenantId,
        delivery: DeliveryId,
        token: &ClaimToken,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<LeaseOutcome>> + Send;

    /// The receiver accepted the row at `now`: `sent`, with its external id when it gave one. A
    /// webhook row's success resets its destination's [`FailureStreak`].
    fn complete(
        &self,
        tenant: TenantId,
        delivery: DeliveryId,
        token: &ClaimToken,
        external: Option<&ExternalId>,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<AttemptCommit>> + Send;

    /// The attempt failed at `now` and may succeed later: `retrying` at `at`, lease released (on
    /// 429, `at` honours `retry_after`; an actor never sleeps holding a lease). A webhook row's
    /// failure extends its destination's [`FailureStreak`], which may disable the destination
    /// in the same transaction (`AttemptCommit::Disabled`).
    fn retry_at(
        &self,
        tenant: TenantId,
        delivery: DeliveryId,
        token: &ClaimToken,
        at: UtcMillis,
        error: &DeliveryError,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<AttemptCommit>> + Send;

    /// The row failed for good at `now`: `failed(error)`. A webhook row's failure extends its
    /// destination's [`FailureStreak`], and in the same transaction the store disables the
    /// destination (`AttemptCommit::Disabled`) when the streak reaches [`WEBHOOK_FAILURE_LIMIT`]
    /// or `disposition` is `Refused`.
    fn fail(
        &self,
        tenant: TenantId,
        delivery: DeliveryId,
        token: &ClaimToken,
        error: &DeliveryError,
        disposition: FailDisposition,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<AttemptCommit>> + Send;

    /// The row outlived the destination's `max_delivery_delay`: `expired` (A §7.3).
    ///
    /// When it applies, the row counts into its destination's `system.deliveries_expired` report
    /// in the same transaction: into the latest report until `due_system_notices` has read it,
    /// else into a new one due at `now + EXPIRY_REPORT_GATHER`, or [`EXPIRY_REPORT_EVERY`] after
    /// the latest report when that is later. So a report counts every expiry committed before it
    /// was read and none after, whatever clock the expiry was stamped with. A new report keeps `max_delivery_delay`, the delay the actor applied to the row,
    /// which is its destination kind's and so the same for every row of the report.
    fn expire(
        &self,
        tenant: TenantId,
        delivery: DeliveryId,
        token: &ClaimToken,
        max_delivery_delay: Duration,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<LeaseOutcome>> + Send;

    /// The row is not sent: `skipped(reason)`, which `/replay` can resend.
    fn skip(
        &self,
        tenant: TenantId,
        delivery: DeliveryId,
        token: &ClaimToken,
        reason: &SkipReason,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<LeaseOutcome>> + Send;

    /// Extends the lease to `until`.
    fn renew(
        &self,
        tenant: TenantId,
        delivery: DeliveryId,
        token: &ClaimToken,
        until: UtcMillis,
    ) -> impl Future<Output = StoreResult<LeaseOutcome>> + Send;

    /// The earliest time a row of the destination becomes claimable (a due time or a lease
    /// expiry) without waiting for another row, or `None` when it has nothing queued. Actors
    /// sleep until then or a commit wakes them.
    fn next_due(
        &self,
        tenant: TenantId,
        destination: DestinationId,
    ) -> impl Future<Output = StoreResult<Option<UtcMillis>>> + Send;

    /// Returns every leased row, across tenants, to `retrying` due at `now`, and counts them.
    /// Run once at startup under the instance lock, before actors start (A §7.2).
    fn release_all_leases(&self, now: UtcMillis) -> impl Future<Output = StoreResult<u64>> + Send;

    /// Every open digest window, across tenants, whose close time is at or before `now` (the
    /// digest closer, U23).
    fn due_digests(
        &self,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<Vec<DueDigest>>> + Send;

    /// The members of an open digest window as they stand, for the closer to re-check against
    /// current mutes and quiet hours before it closes the window (A §7.1, §7.7).
    fn digest_members(
        &self,
        tenant: TenantId,
        digest: DigestId,
    ) -> impl Future<Output = StoreResult<Vec<DigestMember>>> + Send;

    /// Closes a digest window in one transaction (A §7.7).
    ///
    /// `decision` lists the members the closer read and the outcome of each one its re-check
    /// excluded. The close freezes exactly those members: excluded ones keep their outcome, read
    /// members committed for another destination generation than `decision`'s are skipped as
    /// `destination_changed` (which `requeue_skipped` can replay), and the rest go into the
    /// window's one delivery row, which gets a stable id. Members that joined after the read
    /// carry over to `decision.next`, which the close records for rows committed later for this
    /// window. Returns `None`, sending nothing, when the window was already closed or the
    /// re-check left no member.
    ///
    /// `StoreError::Conflict`, changing nothing, when a member joined after the read for an
    /// alert the read holds: its newer state was not re-checked, so the closer reads again.
    /// `StoreError::NotFound` when the tenant has no such window, as once its destination was
    /// deleted: the deletion skips the members of the destination's open windows as
    /// `destination_off` and removes those windows, so no close spanning it makes a row.
    ///
    /// A window still covered by quiet hours is deferred by not calling this yet. U23 tests a
    /// member muted after it was assigned, quiet hours extended while a window waits, and a
    /// digest emptied by the re-check.
    fn close_digest(
        &self,
        tenant: TenantId,
        digest: DigestId,
        decision: &DigestClose,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<Option<DeliveryId>>> + Send;

    /// Re-queues the destination's `skipped(destination_changed)` rows as due at `now` and
    /// counts them (`POST /v1/destinations/{id}/replay`, U21c), only while the destination is
    /// active. Each is pinned to the destination's current `config_generation`, read in the same
    /// transaction, so an edit after the replay skips it again, and is queued at `now`
    /// (`ClaimedDelivery::queued_at`), so `max_delivery_delay` counts from the replay. The rows
    /// of a deleted, disabled or suspended destination stay skipped and count nothing.
    fn requeue_skipped(
        &self,
        tenant: TenantId,
        destination: DestinationId,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<u64>> + Send;

    /// The tenant's [`SystemNotice`]s due by `now` whose event is not stored yet, at most
    /// `limit`, by due time then event id: each `system.destination_disabled` the store
    /// committed and each expiry report whose time has come, whether its destination is on, off
    /// or deleted (A §7.3). A deleted destination's reports are due from its deletion on.
    ///
    /// The read seals what it returns, in the writer: an expiry committed after it counts into
    /// the next report, so the content read is final. Storing a notice's event, under its id and
    /// for its tenant, retires it in that transaction.
    fn due_system_notices(
        &self,
        tenant: TenantId,
        now: UtcMillis,
        limit: NonZeroU32,
    ) -> impl Future<Output = StoreResult<Vec<SystemNotice>>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delivery_errors_round_trip_through_their_stored_names() {
        let errors = [
            DeliveryError::Http(100),
            DeliveryError::Http(429),
            DeliveryError::Http(599),
            DeliveryError::Timeout,
            DeliveryError::Network,
            DeliveryError::Egress,
            DeliveryError::Render,
        ];
        for error in errors {
            assert_eq!(error.to_string().parse(), Ok(error), "{error}");
        }
        assert_eq!(DeliveryError::Http(503).to_string(), "http_503");
        for bad in [
            "",
            "http_",
            "http_99",
            "http_600",
            "http_0503",
            "http_50",
            "HTTP_503",
            "tls",
        ] {
            assert!(bad.parse::<DeliveryError>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_webhook_limit_needs_twenty_failures_sent_a_day_apart() {
        let limit = WEBHOOK_FAILURE_LIMIT;
        let start = UtcMillis::from_millis(1_764_000_000_000);
        let day = start.saturating_add(Duration::from_secs(24 * 3_600));
        let streak = |failures| FailureStreak {
            since: start,
            failures: NonZeroU32::new(failures).unwrap_or(NonZeroU32::MIN),
        };
        assert!(!limit.reached(streak(19), day), "19 failures");
        assert!(!limit.reached(streak(20), day.saturating_sub(Duration::from_millis(1))));
        assert!(limit.reached(streak(20), day));
        assert!(limit.reached(streak(u32::MAX), day));
        // A clock behind the streak's start never reaches it.
        assert!(!limit.reached(streak(20), start.saturating_sub(Duration::from_secs(1))));
    }

    #[test]
    fn disable_causes_read_as_words() {
        let refused = DisableCause {
            error: DeliveryError::Http(404),
            failures: None,
        };
        assert_eq!(refused.to_string(), "HTTP 404");
        let failing = DisableCause {
            error: DeliveryError::Timeout,
            failures: NonZeroU32::new(20),
        };
        assert_eq!(
            failing.to_string(),
            "20 failures in a row, the last a timeout"
        );
        let words: Vec<String> = [
            DeliveryError::Network,
            DeliveryError::Egress,
            DeliveryError::Render,
        ]
        .map(|error| {
            DisableCause {
                error,
                failures: None,
            }
            .to_string()
        })
        .into();
        assert_eq!(
            words,
            ["a network error", "an egress refusal", "a render error"]
        );
    }

    #[test]
    fn skip_reasons_have_stored_names() {
        assert_eq!(SkipReason::DestinationOff.as_str(), "destination_off");
        let changed = SkipReason::DestinationChanged { current: 3 };
        assert_eq!(changed.as_str(), "destination_changed");
    }

    #[test]
    fn external_ids_are_one_to_256_characters() {
        let longest = "é".repeat(ExternalId::MAX_CHARS);
        assert_eq!(
            longest
                .parse::<ExternalId>()
                .map(|id| id.as_str().to_owned()),
            Ok(longest)
        );
        assert_eq!("".parse::<ExternalId>(), Err(BadExternalId));
        let too_long = "x".repeat(ExternalId::MAX_CHARS + 1);
        assert_eq!(too_long.parse::<ExternalId>(), Err(BadExternalId));
    }

    #[test]
    fn claim_tokens_differ_and_round_trip_through_their_bytes() {
        let now = UtcMillis::from_millis(1_764_000_000_000);
        let (one, two) = (ClaimToken::new(now), ClaimToken::new(now));
        assert_ne!(one, two);
        assert_eq!(ClaimToken::from_bytes(*one.as_bytes()), one);
    }

    #[test]
    fn only_pending_leased_and_retrying_rows_are_unfinished() {
        let unfinished = [
            DeliveryStatus::Pending,
            DeliveryStatus::Leased,
            DeliveryStatus::Retrying(None),
        ];
        for status in unfinished {
            assert!(status.is_unfinished(), "{status:?}");
        }
        let finished = [
            DeliveryStatus::Filtered,
            DeliveryStatus::QuietSkipped,
            DeliveryStatus::Sent,
            DeliveryStatus::Expired,
            DeliveryStatus::Failed(DeliveryError::Render),
            DeliveryStatus::Skipped(SkipReason::DestinationChanged { current: 2 }),
        ];
        for status in finished {
            assert!(!status.is_unfinished(), "{status:?}");
        }
        assert_eq!(
            DeliveryStatus::of(RouteOutcome::Skipped),
            DeliveryStatus::Skipped(SkipReason::DestinationOff)
        );
    }
}
