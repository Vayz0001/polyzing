//! Dry-run traces: per-leaf results, gate result and predicted route outcomes (A §6.8).
//!
//! [`dry_run`] decides events with the engine's own pieces, never a copy of them: the set's
//! trigger index ([`CompiledSet::matches`]), `where` ([`eval`]), the gate
//! ([`FiringState::gate`]) on an overlay that carries the frequency state and flood guards of the
//! run's earlier fires, severity, and route policy ([`route_decision`] and [`notify`]). It
//! stores nothing. Events are decided in the order the engine decided them, each alone at its
//! recorded observation time (`observed_at`, a source's timestamp, not the time the engine took
//! it), so cooldowns and `expires_at` read as at that time. A chain fact's `max_age` is measured
//! against the newest block time so far. Deliveries are counted per UTC day of each event's
//! `observed_at`, for the whole run: that order can go back to a day it already left, which
//! keeps what it spent. The engine decides a batch at once: it measures `max_age` against the
//! newest block of the whole batch and counts the day on the batch's clock (A §3.9). Stored
//! rows do not keep their batches, so there a dry run can differ, and its answer says so. What
//! the engine reads from storage is left out: a dry run starts with no frequency state, flood
//! history or deliveries counted today, and it has no earlier alerts, so a revision of a fact is
//! decided as a new fact.
//!
//! [`coverage`] tells "no stored data" from "no match" per trigger kind, so a detector rule
//! reports `none` and suggests a shadow rule instead of 0 matches.

use std::collections::BTreeMap;
use std::time::Duration;

use crate::clock::UtcMillis;
use crate::entitlements::Limits;
use crate::event::alert::TransitionKind;
use crate::event::envelope::Envelope;
use crate::event::kinds::EventKind;
use crate::ids::{DestinationId, RuleId};
use crate::render::format::notify;
use crate::rules::catalog::{FieldId, TriggerKind};
use crate::rules::compile::Predicate;
use crate::rules::eval::{Tri, eval, severity};
use crate::rules::firing::{FiringState, Gate, GateTimes, Matched, Overlay, Suppression};
use crate::rules::index::{CompiledSet, SetRule};
use crate::rules::mute::AlertSubjects;
use crate::rules::policy::{RouteCtx, RouteOutcome, fire_targets, route_decision};
use crate::schedule::{QuietWindow, quiet_window};
use crate::seams::{Coverage, ReplayCoverage};
use crate::severity::Severity;

/// The pointer of a rule's `where` in its document; leaf pointers extend it.
const WHERE: &str = "/where";

/// One rule on one event: each leaf's own result and what the rule did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trace {
    /// The event's index in the slice [`dry_run`] was given.
    pub event: usize,
    /// The rule.
    pub rule: RuleId,
    /// Every leaf of the rule's `where` in document order, each evaluated on its own, whether
    /// or not `all` and `any` needed it; empty when the trigger did not select the event or
    /// the rule has no `where`.
    pub leaves: Vec<LeafTrace>,
    /// What the rule did.
    pub decision: Decision,
}

/// One `where` leaf on one event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeafTrace {
    /// The leaf's JSON pointer in the rule document, such as `/where/all/1`.
    pub pointer: String,
    /// The field it tests.
    pub field: FieldId,
    /// Its result: `Unknown` when the event does not carry the field or carries it unknown.
    pub result: Tri,
}

/// What a rule did with one event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// The trigger did not select the event: another kind, subject or parameter.
    NotTriggered,
    /// The trigger selected it and `where` was `False`.
    NotMatched,
    /// It matched, and the gate stopped it: a `suppressions` row in the engine.
    Suppressed {
        /// `True`, or `Unknown` decided by `on_unknown`.
        matched: Matched,
        /// Why.
        reason: Suppression,
    },
    /// It matched and fires: an alert with one delivery row per route.
    Fires {
        /// `True`, or `Unknown` with `on_unknown: fire`.
        matched: Matched,
        /// The alert's severity.
        severity: Severity,
        /// Each route's predicted outcome, in route order, one per destination.
        routes: Vec<RouteTrace>,
    },
}

impl Decision {
    /// The match, before frequency limits; `None` when the rule did not match.
    #[must_use]
    pub const fn matched(&self) -> Option<Matched> {
        match self {
            Self::NotTriggered | Self::NotMatched => None,
            Self::Suppressed { matched, .. } | Self::Fires { matched, .. } => Some(*matched),
        }
    }
}

/// One destination of a predicted fire and the outcome route policy gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteTrace {
    /// The destination.
    pub destination: DestinationId,
    /// Its outcome: sent now, digested, muted, filtered and so on.
    pub outcome: RouteOutcome,
}

/// A UTC day in milliseconds: the daily delivery cap counts per UTC day.
const DAY_MILLIS: i64 = 86_400_000;

/// Every rule of `set` on every event of `events`, in event order and then rule order, as
/// the engine would decide them one after another under `limits` (see the module docs).
/// `events` are in the order the engine decided them. `seen_horizon` is how long the engine
/// remembers a chain fact (`polyzing_store::seen::SEEN_HORIZON`): it ages an older chain fact
/// against the event's own time instead of the newest block time.
#[must_use]
pub fn dry_run(
    set: &CompiledSet,
    events: &[Envelope],
    limits: &Limits,
    seen_horizon: Duration,
) -> Vec<Trace> {
    let state = FiringState::new();
    let mut run = Run {
        set,
        limits,
        state: &state,
        overlay: Overlay::new(),
        seen_horizon,
        newest_block: None,
        delivered: BTreeMap::new(),
    };
    let mut traces = Vec::with_capacity(events.len().saturating_mul(set.rules().len()));
    for (index, event) in events.iter().enumerate() {
        let times = run.times(event);
        for (slot, rule) in set.rules().iter().enumerate() {
            traces.push(run.trace(index, slot, rule, event, times));
        }
    }
    traces
}

/// A dry run's state between events: the frequency state and flood guards its fires staged,
/// the newest block time so far, and the deliveries it assigned on each UTC day its events were
/// observed on.
struct Run<'a> {
    set: &'a CompiledSet,
    limits: &'a Limits,
    state: &'a FiringState,
    overlay: Overlay,
    seen_horizon: Duration,
    newest_block: Option<UtcMillis>,
    /// Deliveries counted per UTC day, by day number since the epoch: one entry per day the run's
    /// events were observed on.
    delivered: BTreeMap<i64, u32>,
}

impl Run<'_> {
    /// The gate times of `event`, taken at its `observed_at`, as the engine sets them: a chain
    /// fact within the seen horizon is aged against the newest block time so far, never later
    /// than the event's own time, and anything else against that time.
    fn times(&mut self, event: &Envelope) -> GateTimes {
        let now = event.observed_at;
        let chain_time = block_time(event);
        self.newest_block = chain_time
            .into_iter()
            .chain(self.newest_block)
            .max()
            .map(|newest| newest.min(now));
        let age_reference = match chain_time {
            Some(occurred) if occurred >= now.saturating_sub(self.seen_horizon) => {
                self.newest_block.unwrap_or(now)
            }
            Some(_) | None => now,
        };
        GateTimes { now, age_reference }
    }

    fn trace(
        &mut self,
        index: usize,
        slot: usize,
        rule: &SetRule,
        event: &Envelope,
        times: GateTimes,
    ) -> Trace {
        let mut trace = Trace {
            event: index,
            rule: rule.id,
            leaves: Vec::new(),
            decision: Decision::NotTriggered,
        };
        if !self.set.matches(slot, event) {
            return trace;
        }
        if let Some(condition) = &rule.rule.condition {
            leaves(condition, event, WHERE, &mut trace.leaves);
        }
        let condition = rule
            .rule
            .condition
            .as_ref()
            .map_or(Tri::True, |condition| eval(condition, event));
        let Some(matched) = Matched::of(condition) else {
            trace.decision = Decision::NotMatched;
            return trace;
        };
        trace.decision = match self.state.gate(&self.overlay, rule, event, matched, times) {
            Gate::Suppressed(reason) => Decision::Suppressed { matched, reason },
            Gate::Fire { delta, .. } => {
                self.overlay.stage(delta);
                let level = severity(&rule.rule.severity, event);
                Decision::Fires {
                    matched,
                    severity: level,
                    routes: self.routes(rule, event, level),
                }
            }
        };
        trace
    }

    /// The outcome of each route of a fire of `rule` on `event` at `level`, recorded on the
    /// run's flood guards as the engine records a batch's deliveries.
    fn routes(&mut self, rule: &SetRule, event: &Envelope, level: Severity) -> Vec<RouteTrace> {
        let now = event.observed_at;
        let day = now.as_millis().div_euclid(DAY_MILLIS);
        let policy = self.set.policy();
        let subjects = AlertSubjects::of(rule.id, &rule.rule.labels, event);
        let mut routes = Vec::new();
        for target in fire_targets(&rule.rule.routes, level) {
            // A deleted destination gets no delivery row in the engine either.
            let Some(destination) = policy.destination(target.destination) else {
                continue;
            };
            let quiet = destination
                .quiet
                .as_ref()
                .map_or(QuietWindow::Outside, |schedule| quiet_window(schedule, now));
            let ctx = RouteCtx {
                transition: TransitionKind::Fired,
                target: &target,
                destination: Some(destination),
                severity: level,
                subjects: &subjects,
                mutes: policy.mutes(),
                quiet,
                limits: self.limits,
                delivered_today: self.delivered.get(&day).copied().unwrap_or(0),
                flood_guarded: self
                    .state
                    .flood_guarded(&self.overlay, target.destination, now),
                now,
            };
            let mut outcome = route_decision(&ctx).outcome;
            if let (RouteOutcome::Pending(quiet_notify), Some(route)) = (outcome, target.route) {
                outcome = RouteOutcome::Pending(notify(
                    route,
                    level,
                    TransitionKind::Fired,
                    quiet_notify,
                ));
            }
            let _trip = self.overlay.record_delivery(
                self.state,
                target.destination,
                destination.class,
                &outcome,
                now,
            );
            if matches!(
                outcome,
                RouteOutcome::Pending(_) | RouteOutcome::Digested { .. }
            ) {
                let delivered = self.delivered.entry(day).or_insert(0);
                *delivered = delivered.saturating_add(1);
            }
            routes.push(RouteTrace {
                destination: target.destination,
                outcome,
            });
        }
        routes
    }
}

/// The block time of a chain fact, as the engine reads it (`polyzing_engine::dedup`, which
/// this crate cannot reach): trade legs and position changes occur at their block's time.
const fn block_time(event: &Envelope) -> Option<UtcMillis> {
    match event.kind {
        EventKind::TradeLeg(_) | EventKind::PositionChanged(_) => Some(event.occurred_at),
        _ => None,
    }
}

/// Appends every leaf under `predicate`, at `pointer`, in document order.
fn leaves(predicate: &Predicate, event: &Envelope, pointer: &str, out: &mut Vec<LeafTrace>) {
    match predicate {
        Predicate::All(children) | Predicate::Any(children) => {
            let member = if matches!(predicate, Predicate::All(_)) {
                "all"
            } else {
                "any"
            };
            for (index, child) in children.iter().enumerate() {
                leaves(child, event, &format!("{pointer}/{member}/{index}"), out);
            }
        }
        Predicate::Not(child) => leaves(child, event, &format!("{pointer}/not"), out),
        Predicate::Test(test) => out.push(LeafTrace {
            pointer: pointer.to_owned(),
            field: test.field.clone(),
            result: eval(predicate, event),
        }),
    }
}

/// How completely stored rows cover a dry run of a `kind` rule: connector and system events
/// are the tenant's own and always stored for the window; a public kind has the coverage the
/// public replay reported, or none without one.
#[must_use]
pub fn coverage(kind: TriggerKind, public: Option<&ReplayCoverage>) -> Coverage {
    match kind {
        TriggerKind::Connector | TriggerKind::System => Coverage::Full,
        _ => public
            .and_then(|public| public.of(kind))
            .unwrap_or(Coverage::None),
    }
}

/// `fires` over `window` as fires per day, rounded half up; 0 for an empty window.
#[must_use]
pub fn fires_per_day(fires: u64, window: Duration) -> u64 {
    const DAY_MS: u128 = 86_400_000;
    let window = window.as_millis();
    if window == 0 {
        return 0;
    }
    let scaled = u128::from(fires)
        .saturating_mul(DAY_MS)
        .saturating_add(window / 2)
        / window;
    u64::try_from(scaled).unwrap_or(u64::MAX)
}
