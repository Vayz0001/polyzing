//! Route policy (A §7.1): one pure decision per destination of each transition, made by the
//! engine at commit on the compiled snapshot and stored with the delivery row.
//!
//! Stub: U10 fills `RouteCtx`'s fields and `route_policy`. Frozen by U00b2: the names,
//! `route_policy`'s signature and the variants of `RouteOutcome` (BUILD-PLAN 0.1), `Notify` and
//! `DigestCause`.

use std::marker::PhantomData;

use crate::entitlements::LimitKind;
use crate::ids::{DigestId, MuteId};

/// What route policy reads for one destination of one transition: the route (or, for a
/// correction, the firing's delivery row), the destination's class, state and flood state,
/// the alert's severity and facts for mute subjects, the tenant's mutes, the quiet window,
/// delivery limits, and the batch time that mute expiry is compared with. Borrowed from the
/// compiled snapshot and the batch overlay. Fields: U10.
#[derive(Debug)]
pub struct RouteCtx<'a> {
    _borrows: PhantomData<&'a ()>,
}

/// The first stop that applies to one destination of one transition, checked in this order
/// (A §7.1). Variants frozen; there is no throttle outcome.
///
/// The engine stores it on the delivery row. `Pending` rows then move through the outbox's
/// sent, retrying, failed and expired states; every other outcome is final for that row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteOutcome {
    /// Below the route's `min_severity`.
    Filtered,
    /// The destination is disabled or suspended.
    Skipped,
    /// The tenant is over a delivery limit (unreachable on self-host, A §11).
    Held(LimitKind),
    /// A mute covering this route applies and the alert is below its `spare_at`.
    Muted(MuteId),
    /// Quiet hours with behaviour `skip` apply and the alert is below `bypass_at`.
    QuietSkipped,
    /// Joined a digest window instead of being sent now.
    Digested {
        /// The open digest window it joined.
        digest: DigestId,
        /// Why it was digested.
        cause: DigestCause,
    },
    /// To be sent now.
    Pending(Notify),
}

/// Whether a send raises a push notification (Discord's `SUPPRESS_NOTIFICATIONS`, A §7.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Notify {
    /// A normal message.
    Push,
    /// Sent without a push notification: below the route's `silent_below`, or in quiet hours
    /// with behaviour `silent` below `bypass_at`. Never chosen for a message that carries a
    /// mention; Machine destinations always get `Push`.
    Silent,
}

/// Why a delivery joined a digest (A §7.1, §7.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DigestCause {
    /// The route's delivery mode is `digest`.
    Route,
    /// Quiet hours with behaviour `digest`: released as one digest when they end
    /// (`quiet_digest` in A §7.1).
    Quiet,
    /// The destination's flood guard has tripped (A §6.5).
    Flood,
    /// A correction of a firing that was digested follows it into a digest, never ahead of it
    /// (A §7.7).
    Correction,
}

/// Decides the outcome for one destination of one transition (A §7.1).
///
/// Pure: everything it reads is in `ctx`. A correction is decided for the destinations its
/// firing's rows name, with current destination state, mutes and quiet hours.
#[expect(clippy::todo, reason = "stub: U10")]
pub fn route_policy(_ctx: &RouteCtx<'_>) -> RouteOutcome {
    todo!()
}
