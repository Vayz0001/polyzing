//! A tenant's compiled rule set and its subject indexes (A §6.3 step 2).
//!
//! [`CompiledSet::build`] files each rule under one narrowing subject of its trigger (wallets
//! first, then tokens, markets, tags, connector sources and event kinds, with lists expanded to
//! their members), keeps trade rules without one sorted by notional floor (the `any` floor
//! scan), and scans the few rules that have neither. [`CompiledSet::candidates`] looks an event
//! up wherever its kind can hit and keeps the rules whose whole trigger matches
//! ([`CompiledSet::matches`]), so its answer is exactly a linear scan's, in rule order.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;

use crate::event::envelope::{Envelope, SourceRef};
use crate::event::kinds::{EventKind, MarketStageKind, Tag};
use crate::ids::{
    ConditionId, ConfigRevision, ListId, RuleId, RuleVersion, SourceId, StateGeneration, TokenId,
    Wallet,
};
use crate::rules::ast::{KindPattern, ListItem, ResolutionStage};
use crate::rules::compile::{CompiledRule, CompiledTrigger, Selector};
use crate::rules::eval::{condition_of, known};
use crate::rules::policy::PolicySnapshot;

/// How a rule of a set is evaluated. Paused and suspended rules are not in a set at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RuleMode {
    /// Passing matches fire.
    Active,
    /// Matches are recorded as `shadow` suppressions, and nothing fires (A §6.3, §6.8).
    Shadow,
}

/// One rule of a set: its id, the version and state generation in effect, and how it runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetRule {
    /// The rule.
    pub id: RuleId,
    /// The version compiled.
    pub version: RuleVersion,
    /// The version's state generation, which keys its frequency state (A §6.6).
    pub generation: StateGeneration,
    /// Active or shadow.
    pub mode: RuleMode,
    /// The compiled version.
    pub rule: CompiledRule,
}

/// A list's members, which the list selectors of a set's rules expand to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListMembers {
    /// The list.
    pub id: ListId,
    /// Its members.
    pub items: Vec<ListItem>,
}

/// Why a rule set did not build.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BuildError {
    /// A rule selects the members of a list the snapshot does not hold.
    #[error("a rule selects list {0}, which is not in the snapshot")]
    UnknownList(ListId),
}

/// Buffers [`CompiledSet::candidates`] reuses across calls, so evaluation allocates nothing
/// once they have grown to the largest set and candidate count seen. One per engine; any set.
#[derive(Debug, Default)]
pub struct Scratch {
    /// Per rule slot, the call that last saw it, so a rule found twice is checked once.
    marks: Vec<u32>,
    /// The current call's mark.
    epoch: u32,
    /// The current call's candidates.
    out: Vec<usize>,
}

impl Scratch {
    /// Empty buffers.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The buffers' capacity, in elements: it stops growing after warm-up.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.marks.capacity() + self.out.capacity()
    }

    fn start(&mut self, rules: usize) {
        if self.marks.len() < rules {
            self.marks.resize(rules, 0);
        }
        self.epoch = self.epoch.wrapping_add(1);
        if self.epoch == 0 {
            self.marks.fill(0);
            self.epoch = 1;
        }
        self.out.clear();
    }
}

/// A tenant's compiled rules at one config revision: indexes by wallet, market, token, tag,
/// source, kind and glob prefix, the `any`-floor scan and the route-policy snapshot. Its
/// [`interest`](Self::interest) is what the rules need from sources, and its detector rules are
/// the ones the market-state task registers (U32). The engine installs it as
/// `(ConfigRevision, Arc<CompiledSet>)`.
#[derive(Debug)]
pub struct CompiledSet {
    revision: ConfigRevision,
    rules: Vec<SetRule>,
    lists: HashMap<ListId, Members>,
    index: Index,
    policy: PolicySnapshot,
}

/// The members of one list, by kind; a list holds one kind, so three of these stay empty.
#[derive(Debug, Default)]
pub(crate) struct Members {
    wallets: HashSet<Wallet>,
    markets: HashSet<ConditionId>,
    tokens: HashSet<TokenId>,
    tags: HashSet<Tag>,
}

/// A subject type a list can hold.
pub(crate) trait Member: Clone + Eq + Hash + Ord {
    /// The members of this type in `members`.
    fn of(members: &Members) -> &HashSet<Self>;
}

impl Member for Wallet {
    fn of(members: &Members) -> &HashSet<Self> {
        &members.wallets
    }
}

impl Member for ConditionId {
    fn of(members: &Members) -> &HashSet<Self> {
        &members.markets
    }
}

impl Member for TokenId {
    fn of(members: &Members) -> &HashSet<Self> {
        &members.tokens
    }
}

impl Member for Tag {
    fn of(members: &Members) -> &HashSet<Self> {
        &members.tags
    }
}

/// Rule slots by subject value for one event family, plus the rules none of them narrows.
#[derive(Debug, Default)]
struct Subjects {
    wallets: HashMap<Wallet, Vec<usize>>,
    tokens: HashMap<TokenId, Vec<usize>>,
    markets: HashMap<ConditionId, Vec<usize>>,
    tags: HashMap<Tag, Vec<usize>>,
    scan: Vec<usize>,
}

#[derive(Debug, Default)]
struct Index {
    trade: Subjects,
    /// Trade rules with no narrowing subject, by notional floor in micro-USD, lowest first.
    trade_floors: Vec<(i64, usize)>,
    position: Subjects,
    created: Subjects,
    resolution: Subjects,
    connector: Subjects,
    sources: HashMap<SourceId, Vec<usize>>,
    kinds: HashMap<String, Vec<usize>>,
    prefixes: HashMap<String, Vec<usize>>,
    /// Detector rules by rule id: their edges name the rule.
    signals: HashMap<RuleId, Vec<usize>>,
    system: Vec<usize>,
}

/// Files `slot` under every value `values` gives.
fn file<K: Eq + Hash>(map: &mut HashMap<K, Vec<usize>>, values: Vec<K>, slot: usize) {
    for value in values {
        map.entry(value).or_default().push(slot);
    }
}

/// Whether a selector narrows the rule to ids or a list.
const fn narrows<T>(selector: Option<&Selector<T>>) -> bool {
    matches!(selector, Some(Selector::Ids(_) | Selector::List(_)))
}

/// The resolution stage a market stage is, if any.
const fn resolution_stage(stage: MarketStageKind) -> Option<ResolutionStage> {
    match stage {
        MarketStageKind::ResolutionProposed => Some(ResolutionStage::Proposed),
        MarketStageKind::ResolutionDisputed => Some(ResolutionStage::Disputed),
        MarketStageKind::Resolved => Some(ResolutionStage::Resolved),
        MarketStageKind::Closed => None,
    }
}

impl CompiledSet {
    /// Builds the set of `rules` (active and shadow ones at their current versions) with the
    /// members of `lists` and the route-policy snapshot (A §6.3 step 2).
    ///
    /// # Errors
    ///
    /// [`BuildError::UnknownList`] when a rule selects a list that `lists` does not hold.
    pub fn build(
        revision: ConfigRevision,
        rules: Vec<SetRule>,
        lists: Vec<ListMembers>,
        policy: PolicySnapshot,
    ) -> Result<Self, BuildError> {
        let lists = lists
            .into_iter()
            .map(|list| {
                let mut members = Members::default();
                for item in list.items {
                    match item {
                        ListItem::Wallet(wallet) => members.wallets.insert(wallet),
                        ListItem::Market(market) => members.markets.insert(market),
                        ListItem::Token(token) => members.tokens.insert(token),
                        ListItem::Tag(tag) => members.tags.insert(tag),
                    };
                }
                (list.id, members)
            })
            .collect();
        let mut set = Self {
            revision,
            rules: Vec::new(),
            lists,
            index: Index::default(),
            policy,
        };
        for (slot, rule) in rules.iter().enumerate() {
            set.check_lists(&rule.rule.trigger)?;
            set.file_rule(slot, rule);
        }
        set.index.trade_floors.sort_unstable();
        set.rules = rules;
        Ok(set)
    }

    /// The config revision the set was compiled at.
    #[must_use]
    pub const fn revision(&self) -> ConfigRevision {
        self.revision
    }

    /// The set's rules; candidates are slots into this slice.
    #[must_use]
    pub fn rules(&self) -> &[SetRule] {
        &self.rules
    }

    /// The route-policy snapshot: destinations and mutes at this revision.
    #[must_use]
    pub const fn policy(&self) -> &PolicySnapshot {
        &self.policy
    }

    /// The slots of the rules whose trigger matches `event`, ascending: exactly
    /// `(0..rules().len()).filter(|slot| matches(slot, event))`, found through the indexes.
    /// A retraction has none; its alerts are found by fact key (A §6.7).
    pub fn candidates<'s>(&self, event: &Envelope, scratch: &'s mut Scratch) -> &'s [usize] {
        scratch.start(self.rules.len());
        let index = &self.index;
        match &event.kind {
            EventKind::TradeLeg(leg) => {
                self.visit(index.trade.wallets.get(&leg.wallet), event, scratch);
                self.visit(index.trade.tokens.get(&leg.token), event, scratch);
                if let Some(market) = known(&leg.market) {
                    self.visit(
                        index.trade.markets.get(&market.condition_id),
                        event,
                        scratch,
                    );
                    for tag in &market.tags {
                        self.visit(index.trade.tags.get(tag), event, scratch);
                    }
                }
                let notional = leg.notional.as_micros();
                let reached = index
                    .trade_floors
                    .partition_point(|(floor, _)| *floor <= notional);
                for (_, slot) in index.trade_floors.get(..reached).unwrap_or_default() {
                    self.consider(*slot, event, scratch);
                }
            }
            EventKind::PositionChanged(change) => {
                self.visit(index.position.wallets.get(&change.wallet), event, scratch);
                self.visit(Some(&index.position.scan), event, scratch);
            }
            EventKind::SignalEdge(edge) => {
                self.visit(index.signals.get(&edge.rule_id), event, scratch)
            }
            EventKind::MarketListed(market) => {
                for tag in &market.tags {
                    self.visit(index.created.tags.get(tag), event, scratch);
                }
                self.visit(Some(&index.created.scan), event, scratch);
            }
            EventKind::MarketLifecycle(stage) => {
                self.visit(
                    index.resolution.markets.get(&stage.condition_id),
                    event,
                    scratch,
                );
                self.visit(Some(&index.resolution.scan), event, scratch);
            }
            EventKind::Connector(connector) => {
                if let SourceRef::Connector(source) = &event.source {
                    self.visit(index.sources.get(source), event, scratch);
                }
                if let Some(wallet) = &connector.subject().wallet {
                    self.visit(index.connector.wallets.get(wallet), event, scratch);
                }
                if let Some(market) = condition_of(event) {
                    self.visit(index.connector.markets.get(&market), event, scratch);
                }
                let kind = connector.kind().as_str();
                self.visit(index.kinds.get(kind), event, scratch);
                for (end, _) in kind.match_indices('.') {
                    let prefix = kind
                        .get(..end)
                        .and_then(|prefix| index.prefixes.get(prefix));
                    self.visit(prefix, event, scratch);
                }
                self.visit(Some(&index.connector.scan), event, scratch);
            }
            EventKind::System(_) => self.visit(Some(&index.system), event, scratch),
            EventKind::Retraction { .. } => {}
        }
        scratch.out.sort_unstable();
        &scratch.out
    }

    /// Whether the trigger of the rule in `slot` matches `event`: its kind, every subject it
    /// sets (subjects are ANDed, lists by membership), its trigger parameters and, for trade
    /// rules, its notional floor, which the rule's `where` would refuse anyway.
    ///
    /// A detector edge matches only the rule version whose detector produced it, so an edge
    /// still queued when a new version activates never fires the new one.
    ///
    /// Trade subjects `markets` and `tags` match resolved markets only, never a combo leg or
    /// an unresolved one, unless they are `any`; resolution events carry no tags, so a
    /// resolution rule that selects tags waits for enrichment that v1 lacks.
    #[must_use]
    pub fn matches(&self, slot: usize, event: &Envelope) -> bool {
        let Some(rule) = self.rules.get(slot) else {
            return false;
        };
        match (&rule.rule.trigger, &event.kind) {
            (
                CompiledTrigger::Trade {
                    wallets,
                    markets,
                    tokens,
                    tags,
                    side,
                    role,
                },
                EventKind::TradeLeg(leg),
            ) => {
                let market = known(&leg.market);
                self.has(wallets.as_ref(), Some(&leg.wallet))
                    && self.has(tokens.as_ref(), Some(&leg.token))
                    && self.has(markets.as_ref(), market.map(|market| &market.condition_id))
                    && self.has_any(
                        tags.as_ref(),
                        market.map_or(&[][..], |market| market.tags.as_slice()),
                    )
                    && side.is_none_or(|side| side == leg.side)
                    && role.is_none_or(|role| role == leg.role)
                    && rule
                        .rule
                        .notional_floor
                        .is_none_or(|floor| leg.notional >= floor)
            }
            (
                CompiledTrigger::PositionChanged { wallets, actions },
                EventKind::PositionChanged(change),
            ) => self.has(Some(wallets), Some(&change.wallet)) && actions.contains(&change.change),
            (
                CompiledTrigger::BookPriceMove { tokens, .. }
                | CompiledTrigger::BookDepthChange { tokens, .. },
                EventKind::SignalEdge(edge),
            ) => {
                edge.rule_id == rule.id
                    && edge.rule_version == rule.version
                    && self.has(Some(tokens), Some(&edge.token))
            }
            (CompiledTrigger::MarketCreated { tags }, EventKind::MarketListed(market)) => {
                self.has_any(tags.as_ref(), &market.tags)
            }
            (
                CompiledTrigger::MarketResolution {
                    markets,
                    tags,
                    stages,
                },
                EventKind::MarketLifecycle(stage),
            ) => {
                self.has(markets.as_ref(), Some(&stage.condition_id))
                    && self.has_any(tags.as_ref(), &[])
                    && resolution_stage(stage.stage).is_some_and(|stage| stages.contains(&stage))
            }
            (
                CompiledTrigger::Connector {
                    sources,
                    event_kinds,
                    wallets,
                    markets,
                },
                EventKind::Connector(connector),
            ) => {
                let SourceRef::Connector(source) = &event.source else {
                    return false;
                };
                let kind = connector.kind().as_str();
                let source_matches = match sources {
                    Selector::Any => true,
                    Selector::Ids(ids) => ids.binary_search(source).is_ok(),
                    // Compile refuses source lists: lists never hold sources.
                    Selector::List(_) => false,
                };
                source_matches
                    && (event_kinds.is_empty()
                        || event_kinds.iter().any(|pattern| pattern.matches(kind)))
                    && self.has(wallets.as_ref(), connector.subject().wallet.as_ref())
                    && self.has(markets.as_ref(), condition_of(event).as_ref())
            }
            (CompiledTrigger::System { kinds }, EventKind::System(system)) => {
                kinds.is_empty() || kinds.contains(&system.kind)
            }
            _ => false,
        }
    }

    /// Checks each rule in `slots`.
    fn visit(&self, slots: Option<&Vec<usize>>, event: &Envelope, scratch: &mut Scratch) {
        for slot in slots.into_iter().flatten() {
            self.consider(*slot, event, scratch);
        }
    }

    /// Checks the rule in `slot` once per call to [`Self::candidates`].
    fn consider(&self, slot: usize, event: &Envelope, scratch: &mut Scratch) {
        let Some(mark) = scratch.marks.get_mut(slot) else {
            return;
        };
        if *mark != scratch.epoch {
            *mark = scratch.epoch;
            if self.matches(slot, event) {
                scratch.out.push(slot);
            }
        }
    }

    /// Whether `value` passes an optional selector: an absent selector and `any` pass every
    /// event, even one without the subject; ids and lists need the subject.
    fn has<T: Member>(&self, selector: Option<&Selector<T>>, value: Option<&T>) -> bool {
        match selector {
            None | Some(Selector::Any) => true,
            Some(selector) => value.is_some_and(|value| self.selected(selector, value)),
        }
    }

    /// Whether one of `values` passes an optional selector, as [`Self::has`].
    fn has_any<T: Member>(&self, selector: Option<&Selector<T>>, values: &[T]) -> bool {
        match selector {
            None | Some(Selector::Any) => true,
            Some(selector) => values.iter().any(|value| self.selected(selector, value)),
        }
    }

    fn selected<T: Member>(&self, selector: &Selector<T>, value: &T) -> bool {
        match selector {
            Selector::Any => true,
            Selector::Ids(ids) => ids.binary_search(value).is_ok(),
            Selector::List(list) => self
                .lists
                .get(list)
                .is_some_and(|members| T::of(members).contains(value)),
        }
    }

    /// The values a narrowing selector selects: its ids, or its list's members. Empty for `any`.
    pub(crate) fn values<T: Member>(&self, selector: &Selector<T>) -> Vec<T> {
        match selector {
            Selector::Any => Vec::new(),
            Selector::Ids(ids) => ids.clone(),
            Selector::List(list) => self
                .lists
                .get(list)
                .map(|members| T::of(members).iter().cloned().collect())
                .unwrap_or_default(),
        }
    }

    fn check_lists(&self, trigger: &CompiledTrigger) -> Result<(), BuildError> {
        fn list<T>(selector: Option<&Selector<T>>) -> Option<ListId> {
            match selector {
                Some(Selector::List(list)) => Some(*list),
                _ => None,
            }
        }
        let lists = match trigger {
            CompiledTrigger::Trade {
                wallets,
                markets,
                tokens,
                tags,
                ..
            } => [
                list(wallets.as_ref()),
                list(markets.as_ref()),
                list(tokens.as_ref()),
                list(tags.as_ref()),
            ],
            CompiledTrigger::PositionChanged { wallets, .. } => {
                [list(Some(wallets)), None, None, None]
            }
            CompiledTrigger::BookPriceMove { tokens, .. }
            | CompiledTrigger::BookDepthChange { tokens, .. } => {
                [list(Some(tokens)), None, None, None]
            }
            CompiledTrigger::MarketCreated { tags } => [list(tags.as_ref()), None, None, None],
            CompiledTrigger::MarketResolution { markets, tags, .. } => {
                [list(markets.as_ref()), list(tags.as_ref()), None, None]
            }
            CompiledTrigger::Connector {
                wallets, markets, ..
            } => [list(wallets.as_ref()), list(markets.as_ref()), None, None],
            CompiledTrigger::System { .. } => [None; 4],
        };
        lists
            .into_iter()
            .flatten()
            .find(|list| !self.lists.contains_key(list))
            .map_or(Ok(()), |list| Err(BuildError::UnknownList(list)))
    }

    /// Files `rule` under one narrowing subject, or in its family's scan.
    fn file_rule(&mut self, slot: usize, rule: &SetRule) {
        let mut index = std::mem::take(&mut self.index);
        match &rule.rule.trigger {
            CompiledTrigger::Trade {
                wallets,
                markets,
                tokens,
                tags,
                ..
            } => match (wallets, tokens, markets, tags) {
                (Some(wallets), ..) if narrows(Some(wallets)) => {
                    file(&mut index.trade.wallets, self.values(wallets), slot);
                }
                (_, Some(tokens), ..) if narrows(Some(tokens)) => {
                    file(&mut index.trade.tokens, self.values(tokens), slot);
                }
                (_, _, Some(markets), _) if narrows(Some(markets)) => {
                    file(&mut index.trade.markets, self.values(markets), slot);
                }
                (.., Some(tags)) if narrows(Some(tags)) => {
                    file(&mut index.trade.tags, self.values(tags), slot);
                }
                _ => {
                    let floor = rule
                        .rule
                        .notional_floor
                        .map_or(0, |floor| floor.as_micros());
                    index.trade_floors.push((floor, slot));
                }
            },
            CompiledTrigger::PositionChanged { wallets, .. } => match wallets {
                Selector::Any => index.position.scan.push(slot),
                wallets => file(&mut index.position.wallets, self.values(wallets), slot),
            },
            CompiledTrigger::BookPriceMove { .. } | CompiledTrigger::BookDepthChange { .. } => {
                index.signals.entry(rule.id).or_default().push(slot);
            }
            CompiledTrigger::MarketCreated { tags } => match tags {
                Some(tags) if narrows(Some(tags)) => {
                    file(&mut index.created.tags, self.values(tags), slot);
                }
                _ => index.created.scan.push(slot),
            },
            CompiledTrigger::MarketResolution { markets, .. } => match markets {
                Some(markets) if narrows(Some(markets)) => {
                    file(&mut index.resolution.markets, self.values(markets), slot);
                }
                _ => index.resolution.scan.push(slot),
            },
            CompiledTrigger::Connector {
                sources,
                event_kinds,
                wallets,
                markets,
            } => match (sources, wallets, markets) {
                (Selector::Ids(sources), ..) => file(&mut index.sources, sources.clone(), slot),
                (_, Some(wallets), _) if narrows(Some(wallets)) => {
                    file(&mut index.connector.wallets, self.values(wallets), slot);
                }
                (.., Some(markets)) if narrows(Some(markets)) => {
                    file(&mut index.connector.markets, self.values(markets), slot);
                }
                _ if event_kinds.is_empty() => index.connector.scan.push(slot),
                _ => {
                    for pattern in event_kinds {
                        match pattern {
                            KindPattern::Exact(kind) => {
                                file(&mut index.kinds, vec![kind.as_str().to_owned()], slot);
                            }
                            KindPattern::Prefix(prefix) => {
                                file(&mut index.prefixes, vec![prefix.as_str().to_owned()], slot);
                            }
                        }
                    }
                }
            },
            CompiledTrigger::System { .. } => index.system.push(slot),
        }
        self.index = index;
    }
}
