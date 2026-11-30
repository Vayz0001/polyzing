//! Route policy (A §7.1): one pure decision per destination of each transition, made by the
//! engine at commit on the compiled snapshot and stored with the delivery row.
//!
//! Frozen by U00b2: the names, `route_policy`'s signature and the variants of `RouteOutcome`
//! (BUILD-PLAN 0.1), `Notify` and `DigestCause`.
//!
//! A transition's destinations come from [`fire_targets`] (a fire: the rule's routes, one row
//! per destination) or [`correction_targets`] (an `updated`, `cleared` or `retracted`
//! transition: the destinations its firing's rows name). [`route_decision`] then gives each
//! the first stop that applies, and the digest window it joins when it is digested:
//!
//! 1. below the route's `min_severity`, or a `cleared` transition whose firing went by a route
//!    without `notify_clear`: `Filtered`;
//! 2. the destination is disabled, suspended or deleted: `Skipped`;
//! 3. the tenant is over its deliveries a day: `Held`;
//! 4. a mute covers the route and the alert is below its `spare_at`: `Muted`;
//! 5. quiet hours below `bypass_at`: `QuietSkipped`, a quiet digest, or sent silent;
//! 6. a correction of a digested firing, a digest route, or a flood-guarded destination:
//!    `Digested`;
//! 7. else `Pending`, silent below `silent_below` unless the message carries a mention.
//!
//! A correction of a digested firing follows it into a digest, never ahead of it (A §7.7): its
//! firing's window while that is open, else the next one. When quiet hours digest it too, it
//! joins whichever of the two windows closes later, so it leaves neither ahead of its firing
//! nor inside quiet hours.
//!
//! Machine destinations never digest and always push: compile refuses digest routes to them,
//! and when a later change makes one inherit a digest or silent schedule, or turns a Human
//! destination into a Machine one, the delivery is sent now. Quiet `silent` is not a stop: a
//! digest still applies after it.

use std::collections::HashMap;
use std::time::Duration;

use crate::clock::UtcMillis;
use crate::destination::{DestinationClass, DestinationStatus};
use crate::entitlements::{Action, Growth, LimitKind, Limits, check};
use crate::event::alert::TransitionKind;
use crate::ids::{DestinationId, DigestId, MuteId, fact_id};
use crate::rules::ast::{DeliveryMode, RouteQuiet};
use crate::rules::compile::CompiledRoute;
use crate::rules::mute::{AlertSubjects, MuteSet};
use crate::schedule::{QuietBehaviour, QuietSchedule, QuietWindow};
use crate::severity::Severity;

/// The digest cadence of a destination that sets none (A §7.7).
pub const DEFAULT_DIGEST_EVERY: Duration = Duration::from_secs(3_600);
/// The cadence of flood digests on a destination that sets none (A §6.5).
pub const FLOOD_DIGEST_EVERY: Duration = Duration::from_secs(600);

/// The destinations and mutes of a tenant at one config revision: what route policy reads
/// besides the alert. Part of the tenant's `CompiledSet`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicySnapshot {
    destinations: HashMap<DestinationId, DestinationPolicy>,
    mutes: MuteSet,
}

impl PolicySnapshot {
    /// The snapshot of the tenant's `destinations` and `mutes`.
    #[must_use]
    pub fn new(destinations: Vec<(DestinationId, DestinationPolicy)>, mutes: MuteSet) -> Self {
        Self {
            destinations: destinations.into_iter().collect(),
            mutes,
        }
    }

    /// The destination `id`, or `None` once it is deleted: its rows are `Skipped`.
    #[must_use]
    pub fn destination(&self, id: DestinationId) -> Option<&DestinationPolicy> {
        self.destinations.get(&id)
    }

    /// The tenant's mutes.
    #[must_use]
    pub const fn mutes(&self) -> &MuteSet {
        &self.mutes
    }
}

/// What route policy reads of a destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DestinationPolicy {
    /// Human or Machine, as the destination is now.
    pub class: DestinationClass,
    /// Whether it receives deliveries.
    pub status: DestinationStatus,
    /// Its digest cadence; `None` uses [`DEFAULT_DIGEST_EVERY`] for route digests and
    /// [`FLOOD_DIGEST_EVERY`] for flood digests.
    pub digest_every: Option<Duration>,
    /// The quiet schedule routes with `quiet: inherit` follow: the destination's, else the
    /// tenant's default. The engine turns it into `RouteCtx::quiet` at the batch time.
    pub quiet: Option<QuietSchedule>,
}

/// A digest window of one destination: clock-aligned on its cadence, or ending with quiet
/// hours. Its id is a UUIDv8 of the destination and close time, so every delivery joining the
/// window names the same digest and closing it twice inserts one row (A §7.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DigestWindow {
    /// The digest.
    pub id: DigestId,
    /// When the window closes and its digest is sent.
    pub closes_at: UtcMillis,
}

impl DigestWindow {
    /// The window of `destination` that closes at `closes_at`.
    #[must_use]
    pub fn closing(destination: DestinationId, closes_at: UtcMillis) -> Self {
        Self {
            id: fact_id(&format!("{destination}|{}", closes_at.as_millis())),
            closes_at,
        }
    }

    /// The window of `destination`, aligned on multiples of `every` since the Unix epoch,
    /// that holds `now`: it closes at the next multiple after `now`.
    #[must_use]
    pub fn aligned(destination: DestinationId, every: Duration, now: UtcMillis) -> Self {
        let every = i64::try_from(every.as_millis()).unwrap_or(i64::MAX).max(1);
        let millis = now.as_millis();
        let start = millis.saturating_sub(millis.rem_euclid(every));
        Self::closing(
            destination,
            UtcMillis::from_millis(start.saturating_add(every)),
        )
    }
}

/// One row of a correction's firing: the destination it went to, the window it joined when it
/// was digested, and whether the route it went by sends `cleared` transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FiringRow {
    /// The destination.
    pub destination: DestinationId,
    /// The digest window, when the firing was digested.
    pub digest: Option<DigestWindow>,
    /// The `notify_clear` of the route the firing went by: [`route_for`] on the routes of the
    /// firing's rule version at the firing's severity. A `cleared` transition follows it, not
    /// the rule's current routes.
    pub notify_clear: bool,
}

/// One destination a transition is decided for, with the route it goes by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteTarget<'a> {
    /// The destination.
    pub destination: DestinationId,
    /// The rule's current route to it; `None` for a correction to a destination the rule no
    /// longer routes to, which then goes with every route setting at its default.
    pub route: Option<&'a CompiledRoute>,
    /// For a correction, its firing's row at this destination.
    pub firing: Option<FiringRow>,
}

/// The route a delivery of an alert of `severity` to `destination` goes by among `routes`:
/// the first route to it whose `min_severity` the alert meets, else the first route to it,
/// which filters the alert.
#[must_use]
pub fn route_for(
    routes: &[CompiledRoute],
    destination: DestinationId,
    severity: Severity,
) -> Option<&CompiledRoute> {
    let mut to = routes
        .iter()
        .filter(|route| route.destination == destination);
    let first = to.clone().next();
    to.find(|route| severity >= route.min_severity).or(first)
}

/// The destinations of a fire: one per destination the rule routes to, in route order, each
/// by its first route that `severity` meets (a destination listed twice yields one row).
#[must_use]
pub fn fire_targets(routes: &[CompiledRoute], severity: Severity) -> Vec<RouteTarget<'_>> {
    let mut targets: Vec<RouteTarget<'_>> = Vec::with_capacity(routes.len());
    for route in routes {
        if targets
            .iter()
            .all(|target| target.destination != route.destination)
        {
            targets.push(RouteTarget {
                destination: route.destination,
                route: route_for(routes, route.destination, severity),
                firing: None,
            });
        }
    }
    targets
}

/// The destinations of a correction: those its firing's rows name, in their order, each by
/// the rule's current route to it when there is one, whatever the rule's routes are now
/// (A §7.1).
#[must_use]
pub fn correction_targets<'a>(
    routes: &'a [CompiledRoute],
    firing: &[FiringRow],
    severity: Severity,
) -> Vec<RouteTarget<'a>> {
    let mut targets: Vec<RouteTarget<'a>> = Vec::with_capacity(firing.len());
    for row in firing {
        if targets
            .iter()
            .all(|target| target.destination != row.destination)
        {
            targets.push(RouteTarget {
                destination: row.destination,
                route: route_for(routes, row.destination, severity),
                firing: Some(*row),
            });
        }
    }
    targets
}

/// What route policy reads for one destination of one transition: the route (or, for a
/// correction, the firing's delivery row), the destination's class, state and flood state,
/// the alert's severity and facts for mute subjects, the tenant's mutes, the quiet window,
/// delivery limits, and the batch time that mute expiry is compared with. Borrowed from the
/// compiled snapshot and the batch overlay.
#[derive(Clone, Copy, Debug)]
pub struct RouteCtx<'a> {
    /// What the transition is.
    pub transition: TransitionKind,
    /// The destination, its route and, for a correction, its firing's digest.
    pub target: &'a RouteTarget<'a>,
    /// The destination as it is now; `None` once deleted.
    pub destination: Option<&'a DestinationPolicy>,
    /// The alert's severity at this transition.
    pub severity: Severity,
    /// What mutes can select in the alert.
    pub subjects: &'a AlertSubjects<'a>,
    /// The tenant's mutes.
    pub mutes: &'a MuteSet,
    /// The destination's quiet schedule at the batch time (`Outside` without one), before the
    /// route's `quiet` setting applies.
    pub quiet: QuietWindow,
    /// The tenant's limits.
    pub limits: &'a Limits,
    /// Deliveries assigned to the tenant today before this one.
    pub delivered_today: u32,
    /// Whether the destination's flood guard digests an immediate delivery now
    /// (`FiringState::flood_guarded`).
    pub flood_guarded: bool,
    /// The batch time.
    pub now: UtcMillis,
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

/// A route decision: the outcome, and the window a digested delivery joined, which the engine
/// stores with the digest so the closer knows when to send it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteDecision {
    /// The outcome.
    pub outcome: RouteOutcome,
    /// The digest window, for `Digested` outcomes.
    pub digest: Option<DigestWindow>,
}

impl RouteDecision {
    const fn final_outcome(outcome: RouteOutcome) -> Self {
        Self {
            outcome,
            digest: None,
        }
    }

    const fn digested(window: DigestWindow, cause: DigestCause) -> Self {
        Self {
            outcome: RouteOutcome::Digested {
                digest: window.id,
                cause,
            },
            digest: Some(window),
        }
    }
}

/// Decides the outcome for one destination of one transition (A §7.1).
///
/// Pure: everything it reads is in `ctx`. A correction is decided for the destinations its
/// firing's rows name, with current destination state, mutes and quiet hours.
#[must_use]
pub fn route_policy(ctx: &RouteCtx<'_>) -> RouteOutcome {
    route_decision(ctx).outcome
}

/// [`route_policy`]'s outcome with the digest window a digested delivery joins.
#[must_use]
pub fn route_decision(ctx: &RouteCtx<'_>) -> RouteDecision {
    let route = ctx.target.route;
    let destination_id = ctx.target.destination;
    let severity = ctx.severity;
    let min_severity = route.map_or(Severity::Info, |route| route.min_severity);
    // A clear follows the route its firing went by; without a firing row, the current route.
    let sends_clear = ctx.target.firing.map_or_else(
        || route.is_none_or(|route| route.notify_clear),
        |row| row.notify_clear,
    );
    let unsent_clear = ctx.transition == TransitionKind::Cleared && !sends_clear;
    if severity < min_severity || unsent_clear {
        return RouteDecision::final_outcome(RouteOutcome::Filtered);
    }
    let Some(destination) = ctx
        .destination
        .filter(|destination| destination.status == DestinationStatus::Active)
    else {
        return RouteDecision::final_outcome(RouteOutcome::Skipped);
    };
    let growth = Growth {
        existing: ctx.delivered_today,
        adding: 1,
    };
    if let Err(exceeded) = check(ctx.limits, Action::Deliver(growth)) {
        return RouteDecision::final_outcome(RouteOutcome::Held(exceeded.kind));
    }
    let class = destination.class;
    if let Some(mute) = ctx
        .mutes
        .covering(ctx.subjects, destination_id, class, severity, ctx.now)
    {
        return RouteDecision::final_outcome(RouteOutcome::Muted(mute));
    }
    let human = class == DestinationClass::Human;
    let cadence = |fallback| destination.digest_every.unwrap_or(fallback);
    let follows_firing = ctx
        .target
        .firing
        .and_then(|row| row.digest)
        .filter(|_| human)
        .map(|firing| {
            if ctx.now < firing.closes_at {
                firing
            } else {
                DigestWindow::aligned(destination_id, cadence(DEFAULT_DIGEST_EVERY), ctx.now)
            }
        });
    let mut notify = Notify::Push;
    if let Some((behaviour, ends_at)) = quiet(route, class, ctx.quiet, severity) {
        match behaviour {
            QuietBehaviour::Skip => {
                return RouteDecision::final_outcome(RouteOutcome::QuietSkipped);
            }
            QuietBehaviour::Digest if human => {
                return match follows_firing {
                    Some(window) if window.closes_at >= ends_at => {
                        RouteDecision::digested(window, DigestCause::Correction)
                    }
                    _ => {
                        let window = DigestWindow::closing(destination_id, ends_at);
                        RouteDecision::digested(window, DigestCause::Quiet)
                    }
                };
            }
            QuietBehaviour::Silent if human => notify = Notify::Silent,
            QuietBehaviour::Digest | QuietBehaviour::Silent => {}
        }
    }
    if let Some(window) = follows_firing {
        return RouteDecision::digested(window, DigestCause::Correction);
    }
    if human && route.is_some_and(|route| route.delivery == DeliveryMode::Digest) {
        let window = DigestWindow::aligned(destination_id, cadence(DEFAULT_DIGEST_EVERY), ctx.now);
        return RouteDecision::digested(window, DigestCause::Route);
    }
    if human && ctx.flood_guarded {
        let window = DigestWindow::aligned(destination_id, cadence(FLOOD_DIGEST_EVERY), ctx.now);
        return RouteDecision::digested(window, DigestCause::Flood);
    }
    let below_silent = route
        .and_then(|route| route.silent_below)
        .is_some_and(|silent_below| severity < silent_below);
    if human && below_silent {
        notify = Notify::Silent;
    }
    if mentions(route, severity) {
        notify = Notify::Push;
    }
    RouteDecision::final_outcome(RouteOutcome::Pending(notify))
}

/// The quiet behaviour that applies to an alert of `severity` on `route`, and when quiet
/// hours end: `None` outside quiet hours, at or above `bypass_at`, or on a route with
/// `quiet: ignore`. A route's `skip`, `digest` or `silent` replaces the schedule's
/// behaviour; without a route the class default applies (Human `inherit`, Machine `ignore`).
fn quiet(
    route: Option<&CompiledRoute>,
    class: DestinationClass,
    window: QuietWindow,
    severity: Severity,
) -> Option<(QuietBehaviour, UtcMillis)> {
    let QuietWindow::Inside {
        ends_at,
        behaviour,
        bypass_at,
    } = window
    else {
        return None;
    };
    if severity >= bypass_at {
        return None;
    }
    let setting = route.map_or(
        match class {
            DestinationClass::Human => RouteQuiet::Inherit,
            DestinationClass::Machine => RouteQuiet::Ignore,
        },
        |route| route.quiet,
    );
    let behaviour = match setting {
        RouteQuiet::Ignore => return None,
        RouteQuiet::Inherit => behaviour,
        RouteQuiet::Skip => QuietBehaviour::Skip,
        RouteQuiet::Digest => QuietBehaviour::Digest,
        RouteQuiet::Silent => QuietBehaviour::Silent,
    };
    Some((behaviour, ends_at))
}

/// Whether a message on `route` at `severity` carries a mention, which is never silent.
fn mentions(route: Option<&CompiledRoute>, severity: Severity) -> bool {
    route
        .and_then(|route| route.mention.as_ref())
        .is_some_and(|mention| {
            (!mention.roles.is_empty() || !mention.users.is_empty())
                && mention.min_severity.is_none_or(|min| severity >= min)
        })
}
