//! The delivery outbox: rows committed with their transition, claimed per destination under a
//! fenced lease, and digest windows (A §7.2, §7.7).
//!
//! Stub: U08 fills the types and the SQLite implementation. Every per-row operation is fenced
//! by the claim token: a holder whose lease was reclaimed gets `LeaseOutcome::Lost` and its
//! write changes nothing.

use std::future::Future;
use std::num::NonZeroU32;
use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::{DeliveryId, DestinationId, DigestId, TenantId};

use crate::error::StoreResult;

/// One delivery row in a batch: transition, destination, route outcome, priority, the render
/// inputs fixed at commit (`render_spec`, the destination's `config_generation`) and the first
/// attempt time. Unique per `(transition_id, destination_id)`. Fields: U08.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewDelivery {}

/// The token a claim writes on its rows; it fences the lease against a later reclaim (A §7.2).
/// Representation: U08.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ClaimToken {}

/// A leased row with everything needed to render and send it the same way on every retry: the
/// transition's `facts_json`, the rule version, `render_spec`, `destination_generation`,
/// attempts, transition kind and, for a digest row, its members. Fields: U08.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimedDelivery {}

/// The receiver's id for a sent message, such as a Discord message id. Representation: U08.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalId {}

/// What went wrong with an attempt: an HTTP status, a timeout, a network error, a render bug
/// (`failed(render)` pages the operator, A §7.1). Representation: U08.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryError {}

/// Why a leased row was skipped at send, such as `destination_changed` (A §7.1).
/// Representation: U08.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkipReason {}

/// A digest window whose close time has passed: tenant, destination and digest id.
/// Fields: U08.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DueDigest {}

/// One member of an open digest window: its delivery row, alert and transition, and the facts
/// mutes match on. Fields: U08.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DigestMember {}

/// The closer's decision for one digest window: the member set it read with
/// `DeliveryQueue::digest_members`, and the outcome of each member its re-check excluded, such
/// as `RouteOutcome::Muted(MuteId)`. Fields: U08.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DigestClose {}

/// Whether a fenced write applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LeaseOutcome {
    /// The caller still held the lease and the row changed.
    Applied,
    /// The lease expired and was reclaimed or the row moved on; nothing changed.
    Lost,
}

/// The delivery queue of each destination, used by its delivery actor.
pub trait DeliveryQueue: Send + Sync {
    /// Leases up to `max` rows of the destination with `token` until `now + lease`: rows due by
    /// `now` and rows whose lease expired, by priority then `seq`, skipping any row whose alert
    /// has an earlier unfinished transition to the same destination (A §7.2).
    fn claim(
        &self,
        tenant: TenantId,
        destination: DestinationId,
        token: &ClaimToken,
        now: UtcMillis,
        lease: Duration,
        max: NonZeroU32,
    ) -> impl Future<Output = StoreResult<Vec<ClaimedDelivery>>> + Send;

    /// Records that a request for the row is about to be sent: `attempts` grows only here.
    fn mark_sent(
        &self,
        tenant: TenantId,
        delivery: DeliveryId,
        token: &ClaimToken,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<LeaseOutcome>> + Send;

    /// The receiver accepted the row: `sent`, with its external id when it gave one.
    fn complete(
        &self,
        tenant: TenantId,
        delivery: DeliveryId,
        token: &ClaimToken,
        external: Option<&ExternalId>,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<LeaseOutcome>> + Send;

    /// The attempt failed and may succeed later: `retrying` at `at`, lease released (on 429, `at`
    /// honours `retry_after`; an actor never sleeps holding a lease).
    fn retry_at(
        &self,
        tenant: TenantId,
        delivery: DeliveryId,
        token: &ClaimToken,
        at: UtcMillis,
        error: &DeliveryError,
    ) -> impl Future<Output = StoreResult<LeaseOutcome>> + Send;

    /// The row failed for good: `failed(error)`.
    fn fail(
        &self,
        tenant: TenantId,
        delivery: DeliveryId,
        token: &ClaimToken,
        error: &DeliveryError,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<LeaseOutcome>> + Send;

    /// The row outlived the destination's `max_delivery_delay`: `expired` (A §7.3).
    fn expire(
        &self,
        tenant: TenantId,
        delivery: DeliveryId,
        token: &ClaimToken,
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
    /// expiry), or `None` when it has nothing queued. Actors sleep until then or a commit wakes
    /// them.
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
    /// excluded. The close freezes exactly those members: excluded ones keep their outcome, and
    /// the rest go into the window's one delivery row, which gets a stable id. Members that
    /// joined after the read are not frozen and carry over to the next window. Returns `None`,
    /// sending nothing, when the window was already closed or the re-check left no member.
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
    /// counts them (`POST /v1/destinations/{id}/replay`, U21c).
    fn requeue_skipped(
        &self,
        tenant: TenantId,
        destination: DestinationId,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<u64>> + Send;
}
