//! The sender seam: what a destination kind sends with, and the registry of senders that delivery
//! actors look a destination's kind up in (A §7.2, §7.3).
//!
//! Components contribute their senders keyed by `DestinationKind`, and the app builds the
//! [`SenderRegistry`] from every contribution (BUILD-PLAN 0.1); `crate::actor` sends through it.
//! Frozen by U00b3: [`Sender`], [`SendRequest`], [`SendOutcome`], [`FailureScope`] and
//! [`SenderRegistry`].

use std::time::Duration;

use futures_util::future::BoxFuture;
use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::TenantId;
use polyzing_store::outbox::{ClaimedDelivery, DeliveryError, ExternalId};
use polyzing_store::rules::StoredDestination;

use crate::kinds::KindRegistry;

/// One claimed delivery row to send.
#[derive(Clone, Copy, Debug)]
pub struct SendRequest<'a> {
    /// The tenant that owns the destination.
    pub tenant: TenantId,
    /// The destination, its config still sealed; the sender opens it with its `SecretCipher`.
    pub destination: &'a StoredDestination,
    /// The leased row with its render inputs, fixed at commit, so a retry sends the same bytes
    /// whatever is edited later (A §7.2).
    pub delivery: &'a ClaimedDelivery,
    /// The actor's clock reading, such as a webhook's `webhook-timestamp`.
    pub now: UtcMillis,
}

/// Whether a permanent failure is the row's or the destination's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FailureScope {
    /// Only this row fails, such as `failed(render)`, which is a bug and pages the operator.
    Delivery,
    /// The destination itself is broken, such as Discord's 401, 403 or 404: the actor disables
    /// it and raises `system.destination_disabled` (A §7.3).
    Destination,
}

/// What one send attempt came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SendOutcome {
    /// The receiver accepted it; carries the receiver's id when it gave one, such as a Discord
    /// message id.
    Sent(Option<ExternalId>),
    /// It failed in a way that can pass: a 429, a 5xx, a timeout or a network error.
    Retry {
        /// The receiver's `Retry-After`, when it gave one; otherwise the actor's retry schedule
        /// decides.
        after: Option<Duration>,
        /// What went wrong.
        error: DeliveryError,
    },
    /// It failed for good.
    Permanent {
        /// What went wrong.
        error: DeliveryError,
        /// Whether only the row or the whole destination failed.
        scope: FailureScope,
    },
}

/// Renders and sends claimed rows of one destination kind (U16 webhooks, U17 Discord webhooks,
/// U17b Discord bot channels).
///
/// A sender only sends: claiming, leases, retry times and destination state belong to the actor
/// (U15b). It renders from the row's inputs alone and bounds every request with a timeout.
///
/// The actor calls `DeliveryQueue::mark_sent` immediately before each [`Sender::send`], and
/// calls `send` only when that returns `LeaseOutcome::Applied`, so `attempts` counts every
/// request that may have reached the receiver and a holder whose lease was reclaimed sends
/// nothing (A §7.2). A render failure is a bug: the sender answers [`SendOutcome::Permanent`]
/// with [`FailureScope::Delivery`], the row is recorded as `failed(render)`, which pages the
/// operator (A §7.1), and it counts as one attempt, since `mark_sent` came first.
pub trait Sender: Send + Sync {
    /// Renders `request`'s row for the destination and sends it once.
    fn send<'a>(&'a self, request: SendRequest<'a>) -> BoxFuture<'a, SendOutcome>;
}

/// The sender of every destination kind built in this process.
pub type SenderRegistry = KindRegistry<dyn Sender>;
