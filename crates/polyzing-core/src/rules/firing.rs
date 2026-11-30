//! The firing gate on the batch overlay: frequency, `max_fires`, `expires_at`, `max_age`, shadow
//! suppressions and the per-destination flood guard, staged as state deltas (A §6.3 step 5,
//! §6.5, §6.7).
//!
//! The engine keeps one [`FiringState`]: committed frequency state per `(rule, state
//! generation, group)` and each Human destination's flood guard. A batch reads it through an
//! [`Overlay`] of what earlier items of the same batch staged, so two events for a `once` rule
//! in one batch fire once. After COMMIT the engine applies the overlay; a batch that does not
//! commit drops it, and nothing changes (A §6.7).
//!
//! The flood guard (A §6.5): a Human destination that is assigned more than
//! [`FLOOD_LIMIT`] immediate deliveries within [`FLOOD_WINDOW`], from any mix of rules, trips:
//! route policy digests its deliveries for [`FLOOD_HOLD`], and the engine raises one
//! `system.flood`. The [`FLOOD_LATCH`]th trip within [`FLOOD_LATCH_WINDOW`] holds it on digest
//! until the trip is acknowledged. Machine destinations are exempt, and no rule is paused.

use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use crate::clock::UtcMillis;
use crate::destination::DestinationClass;
use crate::event::envelope::{Envelope, SourceRef};
use crate::event::kinds::{EventKind, GroupKey, side_name};
use crate::ids::{DestinationId, RuleId, StateGeneration};
use crate::rules::ast::{GroupBy, OnUnknown};
use crate::rules::compile::FireMode;
use crate::rules::eval::{Tri, condition_of, event_kind_of, token_of, wallet_of};
use crate::rules::index::{RuleMode, SetRule};
use crate::rules::policy::{DigestCause, RouteOutcome};

/// Immediate deliveries a Human destination takes within [`FLOOD_WINDOW`]; one more trips its
/// flood guard.
pub const FLOOD_LIMIT: usize = 20;
/// The window [`FLOOD_LIMIT`] counts over.
pub const FLOOD_WINDOW: Duration = Duration::from_secs(60);
/// How long a trip keeps a destination on digest.
pub const FLOOD_HOLD: Duration = Duration::from_secs(600);
/// The trip that, counting earlier trips within [`FLOOD_LATCH_WINDOW`], holds a destination
/// on digest until acknowledged.
pub const FLOOD_LATCH: usize = 3;
/// The window [`FLOOD_LATCH`] counts trips over.
pub const FLOOD_LATCH_WINDOW: Duration = Duration::from_secs(24 * 3_600);

/// A `where` result that matched: the only ones the gate takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Matched {
    /// The condition holds.
    True,
    /// The condition could not be decided; the rule's `on_unknown` decides.
    Unknown,
}

impl Matched {
    /// The match `tri` is, or `None` for `False`.
    #[must_use]
    pub const fn of(tri: Tri) -> Option<Self> {
        match tri {
            Tri::True => Some(Self::True),
            Tri::Unknown => Some(Self::Unknown),
            Tri::False => None,
        }
    }
}

/// The times one gate decision reads. The engine supplies both (U13).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GateTimes {
    /// The batch time: `expires_at` and cooldowns are compared with it.
    pub now: UtcMillis,
    /// What an event's age is measured at for `max_age`: the newest block time for chain facts,
    /// so a fact is never aged out by a lagging chain feed (A §3.9), and the batch time for every
    /// other source.
    pub age_reference: UtcMillis,
}

impl GateTimes {
    /// The times for an event from a source without blocks: both are the batch time `now`.
    #[must_use]
    pub const fn batch(now: UtcMillis) -> Self {
        Self {
            now,
            age_reference: now,
        }
    }
}

/// Why the gate stopped a match. A stop is a `suppressions` row and consumes nothing
/// (A §6.3 step 5, §7.8). Checked in this order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Suppression {
    /// The rule's `expires_at` has passed.
    Expired,
    /// The event's `occurred_at` is more than the rule's `max_age` before the age reference
    /// ([`GateTimes::age_reference`]).
    MaxAge,
    /// The match was `Unknown` and the rule's `on_unknown` is `skip`.
    Unknown,
    /// A shadow rule matched: counted before frequency limits, nothing fires.
    Shadow,
    /// A `once` rule has fired.
    Once,
    /// The rule has fired `max_fires` times.
    MaxFires,
    /// The match's group fired within the cooldown window.
    Cooldown,
}

impl Suppression {
    /// The storage and API name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Expired => "expired",
            Self::MaxAge => "max_age",
            Self::Unknown => "unknown",
            Self::Shadow => "shadow",
            Self::Once => "once",
            Self::MaxFires => "max_fires",
            Self::Cooldown => "cooldown",
        }
    }
}

/// Which frequency state an entry is: a rule version's state generation, and a cooldown group,
/// or `None` for the whole rule (its fire count, and the cooldown of a rule without
/// `group_by`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct StateKey {
    /// The rule.
    pub rule: RuleId,
    /// The state generation it belongs to (A §6.6).
    pub generation: StateGeneration,
    /// The cooldown group: the event's `group_by` values joined with `|` (`-` for a missing
    /// one), or their SHA-256 when longer than a group key allows.
    pub group: Option<GroupKey>,
}

/// The frequency state of one rule or group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GroupState {
    /// Fires so far in this generation.
    pub fires: u32,
    /// The batch time of the latest fire.
    pub last_fired_at: UtcMillis,
}

/// The state a passing fire stages: the rule's entry when its mode or `max_fires` needs one,
/// and its cooldown group's. Empty for an `every_time` rule without `max_fires`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StateDelta {
    rule: Option<(StateKey, GroupState)>,
    group: Option<(StateKey, GroupState)>,
}

impl StateDelta {
    /// The entries to write: `commit_batch`'s rule-state items (U12).
    pub fn writes(&self) -> impl Iterator<Item = (&StateKey, &GroupState)> {
        self.rule
            .iter()
            .chain(self.group.iter())
            .map(|(key, state)| (key, state))
    }
}

/// What the gate decided for one match.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Gate {
    /// The match fires: the engine commits an alert and stages `delta` in the batch overlay.
    Fire {
        /// The state the fire consumes.
        delta: StateDelta,
        /// The match was `Unknown` and the rule's `on_unknown` is `fire`: incomplete data.
        incomplete: bool,
    },
    /// The match stops here.
    Suppressed(Suppression),
}

/// A flood-guard trip, for which the engine raises one `system.flood` (A §6.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FloodTripped {
    /// The Human destination.
    pub destination: DestinationId,
    /// The batch time of the trip.
    pub at: UtcMillis,
    /// It is the [`FLOOD_LATCH`]th trip within [`FLOOD_LATCH_WINDOW`]: the destination stays on
    /// digest until it is acknowledged.
    pub until_acknowledged: bool,
}

/// A trip read back from its durable `system.flood` alert (`AlertStore::flood_trips_since`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FloodTripRecord {
    /// The Human destination.
    pub destination: DestinationId,
    /// When it tripped.
    pub at: UtcMillis,
    /// Whether its alert has been acknowledged.
    pub acknowledged: bool,
}

/// What holds a destination on digest.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Hold {
    #[default]
    Released,
    Until(UtcMillis),
    UntilAcknowledged,
}

/// One Human destination's flood guard.
#[derive(Clone, Debug, Default)]
struct Flood {
    /// The latest immediate deliveries, at most [`FLOOD_LIMIT`], oldest first.
    recent: VecDeque<UtcMillis>,
    /// Trips within [`FLOOD_LATCH_WINDOW`], oldest first.
    trips: VecDeque<UtcMillis>,
    hold: Hold,
}

impl Flood {
    fn held(&self, now: UtcMillis) -> bool {
        match self.hold {
            Hold::Released => false,
            Hold::Until(end) => now < end,
            Hold::UntilAcknowledged => true,
        }
    }

    fn guarded(&self, now: UtcMillis) -> bool {
        let recent = self
            .recent
            .iter()
            .filter(|at| now.saturating_duration_since(**at) < FLOOD_WINDOW)
            .count();
        self.held(now) || recent >= FLOOD_LIMIT
    }

    fn deliver(&mut self, now: UtcMillis) {
        if self.recent.len() >= FLOOD_LIMIT {
            self.recent.pop_front();
        }
        self.recent.push_back(now);
    }

    fn trip(&mut self, destination: DestinationId, now: UtcMillis) -> FloodTripped {
        while self
            .trips
            .front()
            .is_some_and(|at| now.saturating_duration_since(*at) >= FLOOD_LATCH_WINDOW)
        {
            self.trips.pop_front();
        }
        self.trips.push_back(now);
        let until_acknowledged = self.trips.len() >= FLOOD_LATCH;
        self.hold = if until_acknowledged {
            Hold::UntilAcknowledged
        } else {
            Hold::Until(now.saturating_add(FLOOD_HOLD))
        };
        self.recent.clear();
        FloodTripped {
            destination,
            at: now,
            until_acknowledged,
        }
    }
}

/// The engine's committed frequency state and flood guards (A §6.7).
#[derive(Clone, Debug, Default)]
pub struct FiringState {
    state: HashMap<StateKey, GroupState>,
    floods: HashMap<DestinationId, Flood>,
}

/// What one batch has staged on top of a [`FiringState`]: frequency state of its passing fires
/// and the flood guards its deliveries moved. Dropped, it changes nothing.
#[derive(Clone, Debug, Default)]
pub struct Overlay {
    state: HashMap<StateKey, GroupState>,
    floods: HashMap<DestinationId, Flood>,
}

impl FiringState {
    /// No state: every rule unfired, every destination unflooded.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether a match of `rule` on `event` fires at `times`, reading this state under
    /// `overlay` (A §6.3 step 5). Stops are checked in [`Suppression`]'s order; routes play no
    /// part, so a fire whose routes are all muted still consumes `once` or a cooldown.
    #[must_use]
    pub fn gate(
        &self,
        overlay: &Overlay,
        rule: &SetRule,
        event: &Envelope,
        matched: Matched,
        times: GateTimes,
    ) -> Gate {
        let now = times.now;
        let body = &rule.rule;
        let frequency = &body.frequency;
        if body.expires_at.is_some_and(|end| now >= end) {
            return Gate::Suppressed(Suppression::Expired);
        }
        if frequency.max_age.is_some_and(|age| {
            times
                .age_reference
                .saturating_duration_since(event.occurred_at)
                > age
        }) {
            return Gate::Suppressed(Suppression::MaxAge);
        }
        if matched == Matched::Unknown && body.on_unknown == OnUnknown::Skip {
            return Gate::Suppressed(Suppression::Unknown);
        }
        if rule.mode == RuleMode::Shadow {
            return Gate::Suppressed(Suppression::Shadow);
        }
        let rule_key = StateKey {
            rule: rule.id,
            generation: rule.generation,
            group: None,
        };
        let rule_state = self.read(overlay, &rule_key);
        let fires = rule_state.map_or(0, |state| state.fires);
        if frequency.mode == FireMode::Once && fires > 0 {
            return Gate::Suppressed(Suppression::Once);
        }
        if frequency.max_fires.is_some_and(|max| fires >= max.get()) {
            return Gate::Suppressed(Suppression::MaxFires);
        }
        let group = match &frequency.mode {
            FireMode::Cooldown { window, group_by } => {
                let group = group_key(group_by, event);
                let last = match &group {
                    None => rule_state,
                    Some(group) => self.read(
                        overlay,
                        &StateKey {
                            group: Some(group.clone()),
                            ..rule_key.clone()
                        },
                    ),
                }
                .map(|state| state.last_fired_at);
                if last.is_some_and(|last| now < last.saturating_add(*window)) {
                    return Gate::Suppressed(Suppression::Cooldown);
                }
                Some(group)
            }
            FireMode::EveryTime | FireMode::Once => None,
        };
        let tracks_rule = frequency.mode == FireMode::Once
            || frequency.max_fires.is_some()
            || matches!(group, Some(None));
        let fired = |previous: Option<&GroupState>| GroupState {
            fires: previous.map_or(0, |state| state.fires).saturating_add(1),
            last_fired_at: now,
        };
        let group = group.flatten().map(|group| {
            let key = StateKey {
                group: Some(group),
                ..rule_key.clone()
            };
            let state = fired(self.read(overlay, &key));
            (key, state)
        });
        Gate::Fire {
            delta: StateDelta {
                rule: tracks_rule.then(|| (rule_key, fired(rule_state))),
                group,
            },
            incomplete: matched == Matched::Unknown,
        }
    }

    /// The committed state of `key`.
    #[must_use]
    pub fn get(&self, key: &StateKey) -> Option<&GroupState> {
        self.state.get(key)
    }

    /// Loads one stored entry, read when the engine activates a set (`load_rule_state`).
    pub fn restore(&mut self, key: StateKey, state: GroupState) {
        self.state.insert(key, state);
    }

    /// Keeps only the entries `keep` accepts, such as those of the generations a newly
    /// activated set runs (A §6.6).
    pub fn retain_state(&mut self, mut keep: impl FnMut(&StateKey) -> bool) {
        self.state.retain(|key, _| keep(key));
    }

    /// Applies what a committed batch staged.
    pub fn apply(&mut self, overlay: Overlay) {
        self.state.extend(overlay.state);
        self.floods.extend(overlay.floods);
    }

    /// Whether `destination`'s flood guard digests an immediate delivery at `now`: it is held,
    /// or one more immediate delivery would trip it. Route policy reads this for Human
    /// destinations (`RouteCtx::flood_guarded`).
    #[must_use]
    pub fn flood_guarded(
        &self,
        overlay: &Overlay,
        destination: DestinationId,
        now: UtcMillis,
    ) -> bool {
        overlay
            .floods
            .get(&destination)
            .or_else(|| self.floods.get(&destination))
            .is_some_and(|flood| flood.guarded(now))
    }

    /// Rebuilds every destination's trips and hold from `trips`, at start and after a flood
    /// acknowledgement (`EngineControl::acknowledge_flood`), keeping the in-memory delivery
    /// counts. Call it between batches.
    ///
    /// A hold after the [`FLOOD_LATCH`]th trip lasts until that trip is acknowledged, however
    /// old it is, and whether a trip latched depends on the trips within
    /// [`FLOOD_LATCH_WINDOW`] before it. So `trips` must hold every trip the store keeps:
    /// read them with `flood_trips_since(UtcMillis::UNIX_EPOCH)`, which alert retention bounds,
    /// never with a 24-hour horizon.
    pub fn rebuild_floods(&mut self, trips: &[FloodTripRecord], now: UtcMillis) {
        for flood in self.floods.values_mut() {
            flood.trips.clear();
            flood.hold = Hold::Released;
        }
        let mut by_destination: HashMap<DestinationId, Vec<FloodTripRecord>> = HashMap::new();
        for trip in trips {
            by_destination
                .entry(trip.destination)
                .or_default()
                .push(*trip);
        }
        for (destination, mut trips) in by_destination {
            trips.sort_unstable_by_key(|trip| trip.at);
            let flood = self.floods.entry(destination).or_default();
            let mut first = 0;
            let mut latched = false;
            for (index, trip) in trips.iter().enumerate() {
                while trips.get(first).is_some_and(|earlier| {
                    trip.at.saturating_duration_since(earlier.at) >= FLOOD_LATCH_WINDOW
                }) {
                    first += 1;
                }
                latched |= !trip.acknowledged && index + 1 - first >= FLOOD_LATCH;
            }
            flood.trips = trips
                .iter()
                .map(|trip| trip.at)
                .filter(|at| now.saturating_duration_since(*at) < FLOOD_LATCH_WINDOW)
                .collect();
            let last = trips.last().map(|trip| trip.at.saturating_add(FLOOD_HOLD));
            flood.hold = match last {
                _ if latched => Hold::UntilAcknowledged,
                Some(end) if now < end => Hold::Until(end),
                _ => Hold::Released,
            };
        }
    }

    fn read<'a>(&'a self, overlay: &'a Overlay, key: &StateKey) -> Option<&'a GroupState> {
        overlay.state.get(key).or_else(|| self.state.get(key))
    }
}

impl Overlay {
    /// Nothing staged.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Stages a passing fire's state, which later items of the batch read.
    pub fn stage(&mut self, delta: StateDelta) {
        self.state.extend(delta.rule);
        self.state.extend(delta.group);
    }

    /// Records the outcome route policy gave one delivery to `destination` at `now`. An
    /// immediate delivery to a Human destination counts towards its flood guard; a flood digest
    /// of an unheld destination is its trip, returned so the engine raises one `system.flood`.
    /// Machine destinations are exempt.
    pub fn record_delivery(
        &mut self,
        committed: &FiringState,
        destination: DestinationId,
        class: DestinationClass,
        outcome: &RouteOutcome,
        now: UtcMillis,
    ) -> Option<FloodTripped> {
        if class == DestinationClass::Machine {
            return None;
        }
        let flood_digest = matches!(
            outcome,
            RouteOutcome::Digested {
                cause: DigestCause::Flood,
                ..
            }
        );
        if !flood_digest && !matches!(outcome, RouteOutcome::Pending(_)) {
            return None;
        }
        let flood = self.floods.entry(destination).or_insert_with(|| {
            committed
                .floods
                .get(&destination)
                .cloned()
                .unwrap_or_default()
        });
        if !flood_digest {
            flood.deliver(now);
            None
        } else if flood.held(now) {
            None
        } else {
            Some(flood.trip(destination, now))
        }
    }
}

/// The cooldown group of `event` for `group_by`, or `None` without `group_by`.
fn group_key(group_by: &[GroupBy], event: &Envelope) -> Option<GroupKey> {
    if group_by.is_empty() {
        return None;
    }
    let mut text = String::new();
    for (index, key) in group_by.iter().enumerate() {
        if index > 0 {
            text.push('|');
        }
        let value = match key {
            GroupBy::Wallet => wallet_of(event).map(|wallet| wallet.to_string()),
            GroupBy::Market => condition_of(event).map(|market| market.to_string()),
            GroupBy::Token => token_of(event).map(|token| token.to_string()),
            GroupBy::Side => match &event.kind {
                EventKind::TradeLeg(leg) => Some(side_name(leg.side).to_owned()),
                _ => None,
            },
            GroupBy::EventKind => event_kind_of(event).map(str::to_owned),
            GroupBy::Source => match &event.source {
                SourceRef::Connector(source) => Some(source.to_string()),
                _ => None,
            },
        };
        text.push_str(value.as_deref().unwrap_or("-"));
    }
    // The keys compile allows per trigger kind fit a group key; only a longer, hand-built
    // combination is hashed, to 71 characters that always do.
    text.parse().ok().or_else(|| {
        let digest = ring::digest::digest(&ring::digest::SHA256, text.as_bytes());
        let mut hashed = String::from("sha256:");
        for digit in digest
            .as_ref()
            .iter()
            .flat_map(|byte| [byte >> 4, byte & 0x0f])
        {
            hashed.extend(char::from_digit(u32::from(digit), 16));
        }
        hashed.parse().ok()
    })
}
