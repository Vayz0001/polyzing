//! Shared observations by detector key and per-rule edge state with incident numbers (A §6.4).
//!
//! A [`Registry`] lives in a market-state shard next to its tokens' [`Book`]s (A §3.6). Rules
//! whose detectors have the same [`DetectorKey`] share one series of observations, across rules
//! and tenants; each registered rule version keeps its own edge state per group, the token, so
//! two rules on one key with different thresholds and `clear_after` fire and clear on their own.
//!
//! A rule fires when it is armed and its signal reaches its threshold, and clears once the signal
//! has stayed below `clear_ratio` of the threshold for `clear_after`. An `Unknown` reading
//! neither fires nor counts towards a clear. A rule starts out waiting and arms at its first
//! reading below its threshold, so a rule created while its condition is true waits for the next
//! crossing. Each crossing opens a new incident, numbered per rule version and token from 1, and
//! its clear carries the same number, so the engine can tell a coalesced open, clear, open from
//! one incident. This is observed state only: the engine owns alert state and drops a clear with
//! no open alert.

use std::collections::HashMap;
use std::time::Duration;

use serde_json::{Map, Value};

use crate::book::{Book, Epoch, Tick};
use crate::clock::UtcMillis;
use crate::detect::depth::{DepthChange, DepthMove, DepthSeries};
use crate::detect::price_move::{Move, PriceMove};
use crate::detect::window::{Bucket, DetectorWindow, Window};
use crate::entitlements::{Action, Growth, LimitExceeded, Limits, check};
use crate::event::kinds::{Edge, GroupKey, SignalEdge, TextError};
use crate::ids::{RuleId, RuleVersion, TenantId, TokenId};
use crate::money::Price;
use crate::rules::catalog::TriggerKind;
use crate::rules::compile::{BookSide, CompiledRule, CompiledTrigger, Rearm};

/// What a detector key measures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Metric {
    /// The best price of a side.
    BestPrice {
        /// Bids or asks.
        side: BookSide,
    },
    /// The dollar depth of a side within a band from its best price.
    Depth {
        /// Bids or asks.
        side: BookSide,
        /// The band's width.
        band_width: Price,
    },
}

/// The key observations are shared by: token, metric (with its side and band) and window
/// (A §6.4). Distinct keys per token count against `Limits::detectors_per_token`; identical
/// keys are shared and free.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DetectorKey {
    /// The token whose book is observed.
    pub token: TokenId,
    /// What is observed.
    pub metric: Metric,
    /// Over how long.
    pub window: DetectorWindow,
}

/// A rule's detector.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Detector {
    /// `book.price_move`.
    PriceMove(PriceMove),
    /// `book.depth_change`.
    DepthChange(DepthChange),
}

impl Detector {
    /// What the detector observes.
    #[must_use]
    pub const fn metric(&self) -> Metric {
        match self {
            Self::PriceMove(detector) => Metric::BestPrice {
                side: detector.side(),
            },
            Self::DepthChange(detector) => Metric::Depth {
                side: detector.side,
                band_width: detector.band_width,
            },
        }
    }

    /// The threshold in micro-units.
    fn threshold(&self) -> i128 {
        match self {
            Self::PriceMove(detector) => detector.threshold(),
            Self::DepthChange(detector) => detector.threshold(),
        }
    }
}

/// A detector rule's detector, window and re-arming, from its compiled rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DetectorSpec {
    /// What it watches and when it crosses.
    pub detector: Detector,
    /// Its window, one of the fixed set.
    pub window: DetectorWindow,
    /// How an open condition clears.
    pub rearm: Rearm,
}

/// Why a compiled rule has no detector spec.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum SpecError {
    /// Not a book trigger.
    #[error("{0} rules have no detector")]
    NotADetector(TriggerKind),
    /// A window outside the fixed set (A §6.5).
    #[error("a {0:?} window is not one of the detector windows")]
    Window(Duration),
    /// No `clear_after` and `clear_ratio`, which compile always gives a detector rule.
    #[error("a detector rule needs clear_after and clear_ratio")]
    NoRearm,
}

impl DetectorSpec {
    /// The detector of `rule`, a `book.price_move` or `book.depth_change` rule.
    ///
    /// # Errors
    ///
    /// [`SpecError`] for another trigger, a window outside the fixed set or a missing rearm.
    pub fn from_rule(rule: &CompiledRule) -> Result<Self, SpecError> {
        let (detector, window) = match &rule.trigger {
            CompiledTrigger::BookPriceMove {
                price,
                direction,
                delta,
                window,
                ..
            } => (
                Detector::PriceMove(PriceMove {
                    price: *price,
                    direction: *direction,
                    delta: *delta,
                }),
                *window,
            ),
            CompiledTrigger::BookDepthChange {
                side,
                band_width,
                direction,
                delta_usd,
                window,
                ..
            } => (
                Detector::DepthChange(DepthChange {
                    side: *side,
                    band_width: *band_width,
                    direction: *direction,
                    delta_usd: *delta_usd,
                }),
                *window,
            ),
            other => return Err(SpecError::NotADetector(other.kind())),
        };
        Ok(Self {
            detector,
            window: DetectorWindow::from_duration(window).ok_or(SpecError::Window(window))?,
            rearm: rule.frequency.rearm.ok_or(SpecError::NoRearm)?,
        })
    }

    /// The key this detector observes `token` by.
    #[must_use]
    pub const fn key(&self, token: TokenId) -> DetectorKey {
        DetectorKey {
            token,
            metric: self.detector.metric(),
            window: self.window,
        }
    }
}

/// One rule version's detector on one token.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Registration {
    /// The rule's tenant, whose `Limits::detectors_per_token` applies.
    pub tenant: TenantId,
    /// The rule.
    pub rule_id: RuleId,
    /// The rule version, whose edge state this is.
    pub rule_version: RuleVersion,
    /// The token watched.
    pub token: TokenId,
    /// The detector.
    pub spec: DetectorSpec,
}

/// Why a registration was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RegisterError {
    /// The tenant would watch more distinct detector keys on the token than its limit.
    #[error("limit exceeded: at most {} detector keys per token", .0.max)]
    Limit(LimitExceeded),
    /// This rule version already watches this token.
    #[error("this rule version already watches this token")]
    Duplicate,
    /// The token's text is not a group key.
    #[error("the token is not a group key: {0}")]
    Group(TextError),
}

/// The detectors of a market-state shard: shared observations by key and edge state per rule
/// version and token (A §6.4).
#[derive(Debug, Default)]
pub struct Registry {
    tokens: HashMap<TokenId, Detectors>,
    late: u64,
}

impl Registry {
    /// A registry without detectors.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a rule version's detector on a token. It shares the series of an existing key;
    /// a new key counts against the tenant's `detectors_per_token`. The rule starts armed when
    /// the key's latest reading is known and below its threshold, and otherwise waits for such a
    /// reading, so a condition already true at creation never fires. A new rule version that
    /// keeps its key should be registered before the old one is unregistered, so the key's
    /// observations carry over and its next crossing fires.
    ///
    /// # Errors
    ///
    /// [`RegisterError`] for a limit, a repeated registration or a token that is no group key.
    pub fn register(
        &mut self,
        registration: Registration,
        limits: &Limits,
    ) -> Result<(), RegisterError> {
        let Registration {
            tenant,
            rule_id,
            rule_version,
            token,
            spec,
        } = registration;
        let group = token
            .to_string()
            .parse::<GroupKey>()
            .map_err(RegisterError::Group)?;
        let key = (spec.detector.metric(), spec.window);
        let mut tenant_keys = Vec::new();
        if let Some(detectors) = self.tokens.get(&token) {
            for rule in &detectors.rules {
                if rule.rule_id == rule_id && rule.rule_version == rule_version {
                    return Err(RegisterError::Duplicate);
                }
                if rule.tenant == tenant && !tenant_keys.contains(&rule.key()) {
                    tenant_keys.push(rule.key());
                }
            }
        }
        if !tenant_keys.contains(&key) {
            // A count past u32::MAX is past every cap, so saturating keeps the check right.
            let existing = u32::try_from(tenant_keys.len()).unwrap_or(u32::MAX);
            let growth = Growth {
                existing,
                adding: 1,
            };
            check(limits, Action::AddDetectorsToToken(growth)).map_err(RegisterError::Limit)?;
        }
        let detectors = self.tokens.entry(token).or_default();
        if !detectors.series.iter().any(|series| series.key() == key) {
            detectors.series.push(Series::new(key.0, key.1));
        }
        let mut rule = RuleEdge {
            tenant,
            rule_id,
            rule_version,
            group,
            spec,
            phase: Phase::Waiting,
            incident: 0,
        };
        if let Some(tick) = detectors.tick {
            let reading = rule.reading(&detectors.series, tick);
            rule.arm_below_threshold(reading.as_ref());
        }
        detectors.rules.push(rule);
        Ok(())
    }

    /// Removes a rule version from every token, and every key no rule watches any more.
    pub fn unregister(&mut self, rule_id: RuleId, rule_version: RuleVersion) {
        self.tokens.retain(|_, detectors| {
            let Detectors { series, rules, .. } = detectors;
            rules.retain(|rule| rule.rule_id != rule_id || rule.rule_version != rule_version);
            series.retain(|series| rules.iter().any(|rule| rule.key() == series.key()));
            !rules.is_empty()
        });
    }

    /// Removes a rule version from `token` only; its other tokens keep their edge state, and the
    /// key the token no longer needs goes. For a token a version's selector dropped while the
    /// version stays, such as a list that lost the token.
    pub fn unregister_token(
        &mut self,
        rule_id: RuleId,
        rule_version: RuleVersion,
        token: &TokenId,
    ) {
        let Some(detectors) = self.tokens.get_mut(token) else {
            return;
        };
        let Detectors { series, rules, .. } = detectors;
        rules.retain(|rule| rule.rule_id != rule_id || rule.rule_version != rule_version);
        series.retain(|series| rules.iter().any(|rule| rule.key() == series.key()));
        if rules.is_empty() {
            self.tokens.remove(token);
        }
    }

    /// Whether any detector watches `token`, so its book is needed.
    #[must_use]
    pub fn watches(&self, token: &TokenId) -> bool {
        self.tokens.contains_key(token)
    }

    /// The distinct detector keys observing `token`.
    #[must_use]
    pub fn key_count(&self, token: &TokenId) -> usize {
        self.tokens
            .get(token)
            .map_or(0, |detectors| detectors.series.len())
    }

    /// Observations that came older than the token's newest one and were counted as the newest.
    #[must_use]
    pub const fn late_observations(&self) -> u64 {
        self.late
    }

    /// Observes `token`'s book at `at`, after it applied a frame, and appends the edges of its
    /// rules to `edges`. `at` is the frame's [`observation_time`](super::window::observation_time);
    /// a time older than the token's newest observation counts as the newest, since the book is
    /// in its latest state. Observing a quiet token again with local time lets its windows move
    /// on, so an open incident can clear without frames.
    pub fn observe(
        &mut self,
        token: &TokenId,
        book: &Book,
        at: UtcMillis,
        edges: &mut Vec<SignalEdge>,
    ) {
        let Some(detectors) = self.tokens.get_mut(token) else {
            return;
        };
        let at = match detectors.latest {
            Some(latest) if at < latest => {
                self.late = self.late.saturating_add(1);
                latest
            }
            _ => at,
        };
        detectors.latest = Some(at);
        let tick = book.tick();
        detectors.tick = Some(tick);
        let bucket = Bucket::of(at);
        for series in &mut detectors.series {
            series.observe(book, bucket);
        }
        for rule in &mut detectors.rules {
            let reading = rule.reading(&detectors.series, tick);
            // Only a known reading crosses or clears, so an edge always has its reading.
            if let Some(edge) = rule.step(reading.as_ref(), at)
                && let Some(reading) = reading
            {
                edges.push(SignalEdge {
                    rule_id: rule.rule_id,
                    rule_version: rule.rule_version,
                    group: rule.group.clone(),
                    token: *token,
                    edge,
                    at,
                    incident: rule.incident,
                    facts: reading.facts(rule.spec.window),
                });
            }
        }
    }
}

/// The detectors on one token.
#[derive(Debug, Default)]
struct Detectors {
    /// The newest observation time.
    latest: Option<UtcMillis>,
    /// The book's tick at the newest observation, which depth readings need.
    tick: Option<Tick>,
    /// One series per distinct key.
    series: Vec<Series>,
    /// Every registered rule version, in registration order.
    rules: Vec<RuleEdge>,
}

/// The shared observations of one key.
#[derive(Debug)]
struct Series {
    window: DetectorWindow,
    /// The book or depth epoch the observations belong to.
    epoch: Epoch,
    data: SeriesData,
}

#[derive(Debug)]
enum SeriesData {
    Price {
        side: BookSide,
        prices: Window<Price>,
    },
    Depth {
        side: BookSide,
        band_width: Price,
        series: DepthSeries,
    },
}

impl Series {
    fn new(metric: Metric, window: DetectorWindow) -> Self {
        let data = match metric {
            Metric::BestPrice { side } => SeriesData::Price {
                side,
                prices: Window::new(window),
            },
            Metric::Depth { side, band_width } => SeriesData::Depth {
                side,
                band_width,
                series: DepthSeries::new(window),
            },
        };
        Self {
            window,
            epoch: Epoch::default(),
            data,
        }
    }

    fn key(&self) -> (Metric, DetectorWindow) {
        let metric = match &self.data {
            SeriesData::Price { side, .. } => Metric::BestPrice { side: *side },
            SeriesData::Depth {
                side, band_width, ..
            } => Metric::Depth {
                side: *side,
                band_width: *band_width,
            },
        };
        (metric, self.window)
    }

    /// Records the book's state at `at`, first clearing observations of an older epoch: the
    /// book epoch for prices, the side's depth epoch for depth.
    fn observe(&mut self, book: &Book, at: Bucket) {
        match &mut self.data {
            SeriesData::Price { side, prices } => {
                if self.epoch != book.epoch() {
                    prices.clear();
                    self.epoch = book.epoch();
                }
                match book.best().of(*side) {
                    Some(price) => prices.observe(at, price),
                    None => prices.interrupt(at),
                }
            }
            SeriesData::Depth {
                side,
                band_width,
                series,
            } => {
                if self.epoch != book.depth_epoch(*side) {
                    series.clear();
                    self.epoch = book.depth_epoch(*side);
                }
                let best = book.best().of(*side);
                series.observe(at, best.zip(book.depth(*side, *band_width)));
            }
        }
    }
}

/// A rule version's reading of its series.
enum Reading {
    Price(Move),
    Depth(DepthMove),
}

impl Reading {
    fn strength(&self) -> i128 {
        match self {
            Self::Price(reading) => reading.strength(),
            Self::Depth(reading) => reading.strength(),
        }
    }

    fn facts(&self, window: DetectorWindow) -> Map<String, Value> {
        match self {
            Self::Price(reading) => reading.facts(window),
            Self::Depth(reading) => reading.facts(window),
        }
    }
}

/// Where a reading stands against a rule's threshold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Level {
    /// At or above the threshold: the condition is true.
    Crossed,
    /// Below the threshold, at or above `clear_ratio` of it.
    Below,
    /// Below `clear_ratio` of the threshold.
    Clear,
}

/// One rule version's edge state on one token.
#[derive(Debug)]
struct RuleEdge {
    tenant: TenantId,
    rule_id: RuleId,
    rule_version: RuleVersion,
    group: GroupKey,
    spec: DetectorSpec,
    phase: Phase,
    /// The latest incident opened; 0 before the first.
    incident: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// Created, or restarted, possibly while the condition is true: arms at the first reading
    /// below the threshold.
    Waiting,
    /// Fires at the next reading at or above the threshold.
    Armed,
    /// Fired; clears once the readings stayed below the clear level for `clear_after`.
    Open {
        /// The first reading of the current run below the clear level.
        below_since: Option<UtcMillis>,
    },
}

impl RuleEdge {
    fn key(&self) -> (Metric, DetectorWindow) {
        (self.spec.detector.metric(), self.spec.window)
    }

    /// The rule's reading of its key's series; `None` is `Unknown`.
    fn reading(&self, series: &[Series], tick: Tick) -> Option<Reading> {
        let series = series.iter().find(|series| series.key() == self.key())?;
        match (&self.spec.detector, &series.data) {
            (Detector::PriceMove(detector), SeriesData::Price { prices, .. }) => {
                detector.reading(prices).map(Reading::Price)
            }
            (Detector::DepthChange(detector), SeriesData::Depth { series, .. }) => {
                detector.reading(series, tick).map(Reading::Depth)
            }
            // Equal keys have equal metrics, and the metric decides the series' kind.
            (Detector::PriceMove(_), SeriesData::Depth { .. })
            | (Detector::DepthChange(_), SeriesData::Price { .. }) => None,
        }
    }

    /// Moves the edge state on by `reading` at `at`, returning the edge it crossed, if any.
    fn step(&mut self, reading: Option<&Reading>, at: UtcMillis) -> Option<Edge> {
        let level = reading.map(|reading| self.level(reading.strength()));
        match (self.phase, level) {
            (Phase::Waiting, _) => {
                self.arm_below_threshold(reading);
                None
            }
            (Phase::Armed, Some(Level::Crossed)) => {
                self.incident = self.incident.saturating_add(1);
                self.phase = Phase::Open { below_since: None };
                Some(Edge::Crossed)
            }
            (Phase::Open { below_since }, Some(Level::Clear)) => {
                let since = below_since.unwrap_or(at);
                if at.saturating_duration_since(since) >= self.spec.rearm.clear_after {
                    self.phase = Phase::Armed;
                    Some(Edge::Cleared)
                } else {
                    self.phase = Phase::Open {
                        below_since: Some(since),
                    };
                    None
                }
            }
            (Phase::Open { .. }, _) => {
                self.phase = Phase::Open { below_since: None };
                None
            }
            (Phase::Armed, _) => None,
        }
    }

    /// Arms a waiting rule when `reading` is known and below its threshold.
    fn arm_below_threshold(&mut self, reading: Option<&Reading>) {
        let below = reading.is_some_and(|reading| self.level(reading.strength()) != Level::Crossed);
        if self.phase == Phase::Waiting && below {
            self.phase = Phase::Armed;
        }
    }

    fn level(&self, strength: i128) -> Level {
        let threshold = self.spec.detector.threshold();
        let ratio = i128::from(self.spec.rearm.clear_ratio.as_micros());
        if strength >= threshold {
            Level::Crossed
        } else if strength.saturating_mul(1_000_000) < threshold.saturating_mul(ratio) {
            Level::Clear
        } else {
            Level::Below
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::book::{Level, Origin, Snapshot, Tick};
    use crate::detect::price_move::PriceMove;
    use crate::money::Shares;
    use crate::rules::ast::BookPrice;
    use crate::rules::compile::MoveDirection;

    use super::*;

    const T0: i64 = 1_764_504_000_000;

    fn at(seconds: i64) -> UtcMillis {
        UtcMillis::from_millis(T0 + seconds * 1_000)
    }

    fn token(text: &str) -> TokenId {
        text.parse().unwrap()
    }

    fn registration(token: TokenId) -> Registration {
        Registration {
            tenant: "ten_00000000000000000000000000000001".parse().unwrap(),
            rule_id: "rul_00000000000000000000000000000001".parse().unwrap(),
            rule_version: RuleVersion::new(1).unwrap(),
            token,
            spec: DetectorSpec {
                detector: Detector::PriceMove(PriceMove {
                    price: BookPrice::BestBid,
                    direction: MoveDirection::Down,
                    delta: Price::from_micros(50_000).unwrap(),
                }),
                window: DetectorWindow::TenSeconds,
                rearm: Rearm {
                    clear_after: Duration::from_secs(10),
                    clear_ratio: "0.8".parse().unwrap(),
                },
            },
        }
    }

    /// `token`'s book at `seconds` with its best bid at `bid` micro-dollars, observed.
    fn bid(
        registry: &mut Registry,
        book: &mut Book,
        token: &TokenId,
        seconds: i64,
        bid: u32,
    ) -> Vec<(Edge, u32)> {
        let level = |price: u32| Level {
            price: Price::from_micros(price).unwrap(),
            size: Shares::from_micros(100_000_000).unwrap(),
        };
        let snapshot = Snapshot {
            timestamp: at(seconds),
            bids: vec![level(bid)],
            asks: vec![level(900_000)],
            tick: None,
        };
        book.apply_snapshot(&snapshot, Origin::Socket);
        let mut edges = Vec::new();
        registry.observe(token, book, at(seconds), &mut edges);
        edges
            .iter()
            .map(|edge| (edge.edge, edge.incident))
            .collect()
    }

    #[test]
    fn unregistering_one_token_keeps_the_versions_others_and_their_incident() {
        let (a, b) = (token("1001"), token("1002"));
        let mut registry = Registry::new();
        for token in [a, b] {
            registry
                .register(registration(token), &Limits::default())
                .unwrap();
        }
        let tick = Tick::new(Price::from_micros(10_000).unwrap()).unwrap();
        let mut book = Book::new(tick);
        assert!(bid(&mut registry, &mut book, &a, 0, 600_000).is_empty());
        assert_eq!(
            bid(&mut registry, &mut book, &a, 1, 500_000),
            [(Edge::Crossed, 1)]
        );

        let version = RuleVersion::new(1).unwrap();
        registry.unregister_token(registration(b).rule_id, version, &b);
        assert!(!registry.watches(&b));
        assert_eq!(registry.key_count(&b), 0);
        assert!(registry.watches(&a));
        assert_eq!(registry.key_count(&a), 1);
        // A keeps its open incident: the window forgets the 0.60 and the clear of incident 1
        // follows, with no second crossing of incident 1.
        let mut edges = Vec::new();
        for second in 2..=40 {
            edges.extend(bid(&mut registry, &mut book, &a, second, 500_000));
        }
        assert_eq!(edges, [(Edge::Cleared, 1)]);
        // Removing a token the version does not watch changes nothing.
        registry.unregister_token(registration(b).rule_id, version, &b);
        assert!(registry.watches(&a));
    }
}
