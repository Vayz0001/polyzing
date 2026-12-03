//! U10: index equals scan, Kleene logic, the gate on the overlay, the flood guard, interest.
//!
//! Shared fixtures for both U10 test modules live here.

#![cfg(test)]

use std::num::{NonZeroU64, NonZeroUsize};
use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_core::destination::{DestinationClass, DestinationStatus};
use polyzing_core::entitlements::Limits;
use polyzing_core::event::alert::TransitionKind;
use polyzing_core::event::connector::ConnectorEventIn;
use polyzing_core::event::envelope::{Envelope, Finality, SchemaVersion, SourceRef};
use polyzing_core::event::fact::{ChainId, FactKey};
use polyzing_core::event::kinds::{
    Edge, EventKind, MarketLink, MarketRef, MarketStage, MarketStageKind, PositionChange,
    PositionChangeKind, Role, SignalEdge, SystemEvent, Tag, TradeLeg,
};
use polyzing_core::ids::{
    BlockNumber, ConditionId, ConfigRevision, DestinationId, EventId, ListId, ProtocolVersion,
    RuleId, RuleVersion, SourceId, StateGeneration, TenantId, TokenId, TxHash, Wallet,
};
use polyzing_core::money::{Price, Shares, Side, Usdc};
use polyzing_core::rules::ast::{
    BookPrice, KindPattern, ListItem, ListKind, OnUnknown, ResolutionStage, RuleBody,
};
use polyzing_core::rules::catalog::{
    POSITION_ACTIONS, SYSTEM_KINDS, TriggerKind, example_envelope,
};
use polyzing_core::rules::compile::{
    AnyRules, CompiledFrequency, CompiledRule, CompiledSeverity, CompiledTrigger, DestinationRef,
    FireMode, MoveDirection, Predicate, RefResolver, Selector, compile, parse_json,
};
use polyzing_core::rules::eval::{Tri, eval, eval_where, severity};
use polyzing_core::rules::firing::{
    FiringState, FloodTripRecord, FloodTripped, Gate, GateTimes, Matched, Overlay, StateDelta,
    StateKey, Suppression,
};
use polyzing_core::rules::index::{CompiledSet, ListMembers, RuleMode, Scratch, SetRule};
use polyzing_core::rules::interest::{SourceInterest, SourcePart};
use polyzing_core::rules::mute::{AlertSubjects, MuteSet};
use polyzing_core::rules::policy::{
    DestinationPolicy, DigestCause, Notify, PolicySnapshot, RouteCtx, RouteDecision, RouteOutcome,
    fire_targets, route_decision,
};
use polyzing_core::schedule::QuietWindow;
use polyzing_core::severity::{Scope, Severity};
use serde_json::{Map, Value, json};
use uuid::Uuid;

/// The U0T PRNG, compiled in from the testkit: polyzing-core cannot take the testkit as a
/// dev-dependency without a manifest change, and this reuses its source as is.
#[path = "../../../polyzing-testkit/src/prng.rs"]
mod prng;

use prng::XorShift64;

pub(crate) const S: &str = "polyzing.rule/v1";
/// 2025-11-30T12:00:00Z, on an hour boundary.
pub(crate) const T0: UtcMillis = UtcMillis::from_millis(1_764_504_000_000);
pub(crate) const DISCORD: &str = "dst_0190f0e4b9a87c3d8e2f1a2b3c4d0001";
pub(crate) const DISCORD_2: &str = "dst_0190f0e4b9a87c3d8e2f1a2b3c4d0002";
pub(crate) const HOOK: &str = "dst_0190f0e4b9a87c3d8e2f1a2b3c4d0003";
pub(crate) const SRC_A: &str = "src_0190f0e4b9a87c3d8e2f1a2b3c4d0011";

pub(crate) fn at(seconds: u64) -> UtcMillis {
    T0.saturating_add(Duration::from_secs(seconds))
}

pub(crate) fn dst(id: &str) -> DestinationId {
    id.parse().unwrap()
}

pub(crate) fn wallet(n: u8) -> Wallet {
    Wallet::from_bytes([n; 20])
}

pub(crate) fn market(n: u8) -> ConditionId {
    ConditionId::from_bytes([n; 32])
}

pub(crate) fn token(n: u8) -> TokenId {
    let mut bytes = [0; 32];
    bytes[0] = 0x9d;
    bytes[31] = n;
    TokenId::from_be_bytes(bytes)
}

pub(crate) fn tag(name: &str) -> Tag {
    name.parse().unwrap()
}

pub(crate) fn rule_id(n: u128) -> RuleId {
    RuleId::from_uuid(Uuid::from_u128(n))
}

fn source(n: u128) -> SourceId {
    SourceId::from_uuid(Uuid::from_u128(0x5000 + n))
}

fn list(n: u128) -> ListId {
    ListId::from_uuid(Uuid::from_u128(0x7000 + n))
}

pub(crate) fn tenant() -> TenantId {
    TenantId::from_uuid(Uuid::from_u128(0x7e))
}

/// The test tenant: two Human Discord destinations, a Machine webhook and source A.
struct Refs;

impl RefResolver for Refs {
    fn destination(&self, id: DestinationId) -> Option<DestinationRef<'_>> {
        let class = match id.to_string().as_str() {
            DISCORD | DISCORD_2 => DestinationClass::Human,
            HOOK => DestinationClass::Machine,
            _ => return None,
        };
        Some(DestinationRef {
            class,
            mention_roles: &[],
            mention_users: &[],
            inherited_quiet: None,
        })
    }

    fn list(&self, _id: ListId) -> Option<ListKind> {
        None
    }

    fn has_source(&self, id: SourceId) -> bool {
        id.to_string() == SRC_A
    }

    fn auto_route(&self) -> &[DestinationId] {
        &[]
    }

    fn any_rules(&self) -> AnyRules {
        AnyRules {
            tenant: 0,
            instance: 0,
            instance_cap: polyzing_core::entitlements::Cap::Unlimited,
        }
    }
}

/// `json` compiled for the test tenant.
pub(crate) fn compiled(json: Value) -> CompiledRule {
    let body: RuleBody = parse_json(&json).unwrap();
    compile(&body, &Refs, &Limits::default()).unwrap()
}

/// A connector rule on source A with `extra` merged into the document.
pub(crate) fn connector_rule(extra: Value) -> CompiledRule {
    let mut rule = json!({
        "schema": S,
        "name": "test",
        "trigger": {"kind": "connector", "sources": {"ids": [SRC_A]}},
        "routes": [],
    });
    for (key, value) in extra.as_object().unwrap() {
        rule[key] = value.clone();
    }
    compiled(rule)
}

pub(crate) fn set_rule(n: u128, mode: RuleMode, rule: CompiledRule) -> SetRule {
    SetRule {
        id: rule_id(n),
        version: RuleVersion::FIRST,
        generation: StateGeneration::FIRST,
        mode,
        rule,
    }
}

/// A connector event from source A, received at `received`.
pub(crate) fn connector_event(body: Value, received: UtcMillis) -> Envelope {
    connector_event_from(SRC_A.parse().unwrap(), body, received)
}

fn connector_event_from(source: SourceId, body: Value, received: UtcMillis) -> Envelope {
    let id = EventId::new(received);
    let event = serde_json::from_value::<ConnectorEventIn>(body)
        .unwrap()
        .parse(id, received)
        .unwrap();
    Envelope::connector(id, tenant(), source, received, event)
}

fn envelope(kind: EventKind, scope: Scope, source: SourceRef, n: u128) -> Envelope {
    let id = EventId::from_uuid(Uuid::from_u128(0xe000 + n));
    Envelope {
        schema: SchemaVersion::V1,
        id,
        fact_key: FactKey::event(id),
        revision: 0,
        scope,
        source,
        occurred_at: T0,
        observed_at: T0,
        finality: Finality::NotApplicable,
        delayed: false,
        kind,
    }
}

fn market_ref(condition: ConditionId, tags: &[&str]) -> MarketRef {
    MarketRef {
        condition_id: condition,
        question: "Will it rain?".to_owned(),
        outcome: Some("Yes".to_owned()),
        tags: tags.iter().map(|name| tag(name)).collect(),
        end_date: None,
        protocol: ProtocolVersion::PmV2,
    }
}

pub(crate) fn known(condition: ConditionId, tags: &[&str]) -> MarketLink {
    MarketLink::Known(market_ref(condition, tags))
}

/// A taker buy of `notional` whole dollars by `by` in `link`, transaction `tx`.
pub(crate) fn trade(by: Wallet, of: TokenId, link: MarketLink, notional: i64, tx: u8) -> Envelope {
    trade_leg(TradeLeg {
        protocol: ProtocolVersion::PmV2,
        exchange: Wallet::from_bytes([0xe0; 20]),
        tx: TxHash::from_bytes([tx; 32]),
        block: BlockNumber::new(1),
        block_hash: None,
        wallet: by,
        role: Role::Taker,
        side: Side::Buy,
        token: of,
        shares: Shares::from_micros(2 * notional * 1_000_000).unwrap(),
        notional: Usdc::from_micros(notional * 1_000_000).unwrap(),
        price: Price::from_micros(500_000).unwrap(),
        fills: 1,
        market: link,
    })
}

fn trade_leg(leg: TradeLeg) -> Envelope {
    let mut event = envelope(
        EventKind::TradeLeg(leg.clone()),
        Scope::Public,
        SourceRef::Chain {
            provider: "test".to_owned(),
        },
        0,
    );
    event.fact_key = leg.fact_key(ChainId::POLYGON);
    event.finality = Finality::Pending;
    event
}

/// A rule with every setting at its default but its trigger and notional floor.
fn bare(trigger: CompiledTrigger, floor: Option<Usdc>) -> CompiledRule {
    CompiledRule {
        any_subject: trigger.any_subject(),
        trigger,
        condition: None,
        notional_floor: floor,
        frequency: CompiledFrequency {
            mode: FireMode::EveryTime,
            max_fires: None,
            max_age: None,
            rearm: None,
        },
        severity: CompiledSeverity::Fixed(Severity::Info),
        on_unknown: OnUnknown::Skip,
        expires_at: None,
        routes: Vec::new(),
        labels: Vec::new(),
    }
}

// ---- Generated rule sets and events -------------------------------------------------------

const KINDS: [&str; 5] = [
    "app.deploy",
    "app.fill",
    "ci.build",
    "app.deploy.prod",
    "ops.page",
];
const PATTERNS: [&str; 6] = [
    "app.deploy",
    "ci.build",
    "app.*",
    "app.deploy.*",
    "ci.*",
    "ops.page",
];
const TAGS: [&str; 4] = ["a", "b", "c", "d"];

struct Gen {
    rng: XorShift64,
}

impl Gen {
    fn below(&mut self, bound: u64) -> u64 {
        self.rng.below(NonZeroU64::new(bound).unwrap())
    }

    fn pick<T: Clone>(&mut self, items: &[T]) -> T {
        items[self
            .rng
            .index_below(NonZeroUsize::new(items.len()).unwrap())]
        .clone()
    }

    /// A non-empty subset, sorted and without duplicates.
    fn subset<T: Clone + Ord>(&mut self, items: &[T]) -> Vec<T> {
        let mut picked: Vec<T> = (0..=self.below(3)).map(|_| self.pick(items)).collect();
        picked.sort();
        picked.dedup();
        picked
    }

    fn selector<T: Clone + Ord>(&mut self, items: &[T], members: ListId) -> Option<Selector<T>> {
        match self.below(4) {
            0 => None,
            1 => Some(Selector::Any),
            2 => Some(Selector::Ids(self.subset(items))),
            _ => Some(Selector::List(members)),
        }
    }

    fn required<T: Clone + Ord>(&mut self, items: &[T], members: ListId) -> Selector<T> {
        self.selector(items, members).unwrap_or(Selector::Any)
    }

    /// The followed wallets, and one random wallet no rule selects.
    fn wallets(&mut self) -> Vec<Wallet> {
        let mut stranger = [0; 20];
        self.rng.fill_bytes(&mut stranger);
        (1..=6)
            .map(wallet)
            .chain([Wallet::from_bytes(stranger)])
            .collect()
    }

    fn markets(&self) -> Vec<ConditionId> {
        (1..=4).map(market).collect()
    }

    fn tokens(&self) -> Vec<TokenId> {
        (1..=6).map(token).collect()
    }

    fn tags(&self) -> Vec<Tag> {
        TAGS.map(tag).to_vec()
    }

    fn rule(&mut self) -> CompiledRule {
        let (wallets, markets, tokens, tags) =
            (self.wallets(), self.markets(), self.tokens(), self.tags());
        let floor = [None, Some(100), Some(1_000), Some(10_000)]
            [self.rng.index_below(NonZeroUsize::new(4).unwrap())]
        .map(|dollars: i64| Usdc::from_micros(dollars * 1_000_000).unwrap());
        let trigger = match self.below(7) {
            0 => CompiledTrigger::Trade {
                wallets: self.selector(&wallets, list(1)),
                markets: self.selector(&markets, list(2)),
                tokens: self.selector(&tokens, list(3)),
                tags: self.selector(&tags, list(4)),
                side: self.pick(&[None, Some(Side::Buy), Some(Side::Sell)]),
                role: self.pick(&[None, Some(Role::Taker), Some(Role::Maker)]),
            },
            1 => CompiledTrigger::PositionChanged {
                wallets: self.required(&wallets, list(1)),
                actions: self
                    .subset(&POSITION_ACTIONS.map(|kind| kind.as_str()))
                    .into_iter()
                    .filter_map(|name| {
                        POSITION_ACTIONS
                            .into_iter()
                            .find(|kind| kind.as_str() == name)
                    })
                    .collect(),
            },
            2 => CompiledTrigger::BookPriceMove {
                tokens: self.required(&tokens, list(3)),
                price: BookPrice::BestBid,
                direction: MoveDirection::Down,
                delta: Price::from_micros(50_000).unwrap(),
                window: Duration::from_secs(60),
            },
            3 => CompiledTrigger::MarketCreated {
                tags: self.selector(&tags, list(4)),
            },
            4 => CompiledTrigger::MarketResolution {
                markets: self.selector(&markets, list(2)),
                tags: if self.below(4) == 0 {
                    Some(Selector::Ids(vec![tag("a")]))
                } else {
                    None
                },
                stages: self.subset(&ResolutionStage::ALL),
            },
            5 => {
                let sources: Vec<SourceId> = (1..=3).map(source).collect();
                CompiledTrigger::Connector {
                    sources: if self.below(2) == 0 {
                        Selector::Any
                    } else {
                        Selector::Ids(self.subset(&sources))
                    },
                    event_kinds: if self.below(3) == 0 {
                        Vec::new()
                    } else {
                        self.subset(
                            &PATTERNS.map(|pattern| pattern.parse::<KindPattern>().unwrap()),
                        )
                    },
                    wallets: self.selector(&wallets, list(1)),
                    markets: self.selector(&markets, list(2)),
                }
            }
            _ => CompiledTrigger::System {
                kinds: if self.below(2) == 0 {
                    Vec::new()
                } else {
                    self.subset(&SYSTEM_KINDS.map(|kind| kind.as_str()))
                        .into_iter()
                        .filter_map(|name| {
                            SYSTEM_KINDS.into_iter().find(|kind| kind.as_str() == name)
                        })
                        .collect()
                },
            },
        };
        let floor = matches!(trigger, CompiledTrigger::Trade { .. })
            .then_some(floor)
            .flatten();
        bare(trigger, floor)
    }

    fn link(&mut self) -> MarketLink {
        let condition = self.pick(&self.markets());
        match self.below(4) {
            0 => MarketLink::Unknown,
            1 => MarketLink::Combo {
                condition_id: condition,
            },
            _ => {
                let tags: Vec<&str> = self.subset(&TAGS);
                known(condition, &tags)
            }
        }
    }

    fn event(&mut self, n: u128, rules: &[RuleId]) -> Envelope {
        let (wallets, markets, tokens) = (self.wallets(), self.markets(), self.tokens());
        match self.below(7) {
            0 => trade_leg(TradeLeg {
                protocol: ProtocolVersion::PmV2,
                exchange: Wallet::from_bytes([0xe0; 20]),
                tx: TxHash::from_bytes([0xaa; 32]),
                block: BlockNumber::new(1),
                block_hash: None,
                wallet: self.pick(&wallets),
                role: self.pick(&[Role::Taker, Role::Maker]),
                side: self.pick(&[Side::Buy, Side::Sell]),
                token: self.pick(&tokens),
                shares: Shares::from_micros(1_000_000).unwrap(),
                notional: Usdc::from_micros(self.pick(&[50, 500, 5_000, 50_000]) * 1_000_000)
                    .unwrap(),
                price: Price::from_micros(500_000).unwrap(),
                fills: 1,
                market: self.link(),
            }),
            1 => envelope(
                EventKind::PositionChanged(PositionChange {
                    wallet: self.pick(&wallets),
                    token: self.pick(&tokens),
                    tx: TxHash::from_bytes([0xab; 32]),
                    block: BlockNumber::new(1),
                    change: self.pick(&POSITION_ACTIONS),
                    size_before: Shares::ZERO,
                    size_after: Shares::from_micros(1_000_000).unwrap(),
                    fill: None,
                    cost_before: None,
                    cost_after: None,
                    market: self.link(),
                }),
                Scope::Public,
                SourceRef::Chain {
                    provider: "test".to_owned(),
                },
                n,
            ),
            2 => {
                let mut ids = rules.to_vec();
                ids.push(rule_id(999_999));
                envelope(
                    EventKind::SignalEdge(SignalEdge {
                        rule_id: self.pick(&ids),
                        // Every generated rule is at version 1; version 2 edges are stale.
                        rule_version: self
                            .pick(&[RuleVersion::FIRST, RuleVersion::new(2).unwrap()]),
                        group: "g".parse().unwrap(),
                        token: self.pick(&tokens),
                        edge: Edge::Crossed,
                        at: T0,
                        incident: 1,
                        facts: Map::new(),
                    }),
                    Scope::Public,
                    SourceRef::Clob,
                    n,
                )
            }
            3 => {
                let listed = market_ref(self.pick(&markets), &self.subset(&TAGS));
                envelope(
                    EventKind::MarketListed(listed),
                    Scope::Public,
                    SourceRef::Gamma,
                    n,
                )
            }
            4 => envelope(
                EventKind::MarketLifecycle(MarketStage {
                    condition_id: self.pick(&markets),
                    stage: self.pick(&[
                        MarketStageKind::Closed,
                        MarketStageKind::ResolutionProposed,
                        MarketStageKind::ResolutionDisputed,
                        MarketStageKind::Resolved,
                    ]),
                    revision: 0,
                    outcome: None,
                    tags: Vec::new(),
                }),
                Scope::Public,
                SourceRef::DataApi,
                n,
            ),
            5 => {
                let mut subject = Map::new();
                if self.below(2) == 0 {
                    subject.insert("wallet".to_owned(), self.pick(&wallets).to_string().into());
                }
                if self.below(2) == 0 {
                    subject.insert(
                        "market".to_owned(),
                        json!({"condition_id": self.pick(&markets).to_string()}),
                    );
                }
                let body = json!({"kind": self.pick(&KINDS), "title": "t", "subject": subject});
                connector_event_from(source(1 + u128::from(self.below(3))), body, T0)
            }
            _ => envelope(
                EventKind::System(SystemEvent {
                    kind: self.pick(&SYSTEM_KINDS),
                    severity: Severity::Warn,
                    title: "t".to_owned(),
                    details: Map::new(),
                }),
                Scope::Tenant(tenant()),
                SourceRef::System,
                n,
            ),
        }
    }
}

fn generated_lists() -> Vec<ListMembers> {
    vec![
        ListMembers {
            id: list(1),
            items: vec![ListItem::Wallet(wallet(1)), ListItem::Wallet(wallet(2))],
        },
        ListMembers {
            id: list(2),
            items: vec![ListItem::Market(market(1))],
        },
        ListMembers {
            id: list(3),
            items: vec![ListItem::Token(token(2)), ListItem::Token(token(3))],
        },
        ListMembers {
            id: list(4),
            items: vec![ListItem::Tag(tag("a")), ListItem::Tag(tag("c"))],
        },
    ]
}

#[test]
fn candidates_equal_a_linear_scan_on_generated_rule_sets() {
    let mut matched_kinds = std::collections::BTreeSet::new();
    for seed in 0..25 {
        let mut generator = Gen {
            rng: XorShift64::new(seed),
        };
        let mut rules: Vec<SetRule> = (0..80)
            .map(|n| {
                let mode = if n % 5 == 0 {
                    RuleMode::Shadow
                } else {
                    RuleMode::Active
                };
                set_rule(n, mode, generator.rule())
            })
            .collect();
        // Slots follow input order, whatever it is.
        generator.rng.shuffle(&mut rules);
        let ids: Vec<RuleId> = rules.iter().map(|rule| rule.id).collect();
        let set = CompiledSet::build(
            ConfigRevision::new(1),
            rules,
            generated_lists(),
            PolicySnapshot::default(),
        )
        .unwrap();
        let events: Vec<Envelope> = (0..400).map(|n| generator.event(n, &ids)).collect();
        let mut scratch = Scratch::new();
        for event in &events {
            let scan: Vec<usize> = (0..set.rules().len())
                .filter(|&slot| set.matches(slot, event))
                .collect();
            if !scan.is_empty() {
                matched_kinds.insert(event.kind.type_name());
            }
            assert_eq!(
                set.candidates(event, &mut scratch),
                scan.as_slice(),
                "seed {seed}: {event:?}"
            );
        }
        let warm = scratch.capacity();
        for event in &events {
            let _ = set.candidates(event, &mut scratch);
        }
        assert_eq!(
            scratch.capacity(),
            warm,
            "seed {seed}: scratch grew after warm-up"
        );
    }
    let all = [
        "trade_leg",
        "position_changed",
        "signal_edge",
        "market_listed",
        "market_lifecycle",
        "connector",
        "system",
    ];
    assert_eq!(
        matched_kinds.into_iter().collect::<Vec<_>>().len(),
        all.len()
    );
}

#[test]
fn trigger_subjects_are_anded_lists_expand_and_combos_never_match_markets() {
    let in_market = |selector| {
        bare(
            CompiledTrigger::Trade {
                wallets: Some(Selector::List(list(1))),
                markets: Some(selector),
                tokens: None,
                tags: None,
                side: Some(Side::Buy),
                role: None,
            },
            Some(Usdc::from_micros(1_000_000_000).unwrap()),
        )
    };
    let set = CompiledSet::build(
        ConfigRevision::new(1),
        vec![
            set_rule(
                1,
                RuleMode::Active,
                in_market(Selector::Ids(vec![market(1)])),
            ),
            set_rule(2, RuleMode::Active, in_market(Selector::Any)),
        ],
        generated_lists(),
        PolicySnapshot::default(),
    )
    .unwrap();
    let mut scratch = Scratch::new();
    let mut candidates = |event: &Envelope| set.candidates(event, &mut scratch).to_vec();
    assert_eq!(
        candidates(&trade(wallet(1), token(1), known(market(1), &[]), 5_000, 1)),
        [0, 1]
    );
    // A wallet outside the list, another market, a combo leg, a trade under the floor.
    assert_eq!(
        candidates(&trade(wallet(3), token(1), known(market(1), &[]), 5_000, 1)),
        [] as [usize; 0]
    );
    assert_eq!(
        candidates(&trade(wallet(2), token(1), known(market(2), &[]), 5_000, 1)),
        [1]
    );
    let combo = MarketLink::Combo {
        condition_id: market(1),
    };
    assert_eq!(
        candidates(&trade(wallet(2), token(1), combo, 5_000, 1)),
        [1]
    );
    assert_eq!(
        candidates(&trade(wallet(1), token(1), known(market(1), &[]), 999, 1)),
        [] as [usize; 0]
    );
}

#[test]
fn a_resolution_rule_selecting_tags_matches_only_stages_carrying_one() {
    let by_tag = bare(
        CompiledTrigger::MarketResolution {
            markets: None,
            tags: Some(Selector::Ids(vec![tag("politics")])),
            stages: ResolutionStage::ALL.to_vec(),
        },
        None,
    );
    let set = CompiledSet::build(
        ConfigRevision::new(1),
        vec![set_rule(1, RuleMode::Active, by_tag)],
        generated_lists(),
        PolicySnapshot::default(),
    )
    .unwrap();
    let resolved = |tags: &[&str]| {
        envelope(
            EventKind::MarketLifecycle(MarketStage {
                condition_id: market(1),
                stage: MarketStageKind::Resolved,
                revision: 0,
                outcome: None,
                tags: tags.iter().map(|name| tag(name)).collect(),
            }),
            Scope::Public,
            SourceRef::DataApi,
            1,
        )
    };
    let mut scratch = Scratch::new();
    let mut candidates = |event: &Envelope| set.candidates(event, &mut scratch).to_vec();
    assert_eq!(candidates(&resolved(&["politics"])), [0]);
    assert_eq!(candidates(&resolved(&["sports", "politics"])), [0]);
    assert_eq!(candidates(&resolved(&["sports"])), [] as [usize; 0]);
    assert_eq!(candidates(&resolved(&[])), [] as [usize; 0]);
}

#[test]
fn building_with_an_unknown_list_fails() {
    let rule = bare(
        CompiledTrigger::PositionChanged {
            wallets: Selector::List(list(9)),
            actions: POSITION_ACTIONS.to_vec(),
        },
        None,
    );
    let built = CompiledSet::build(
        ConfigRevision::new(1),
        vec![set_rule(1, RuleMode::Active, rule)],
        Vec::new(),
        PolicySnapshot::default(),
    );
    assert_eq!(
        built.err(),
        Some(polyzing_core::rules::index::BuildError::UnknownList(list(
            9
        )))
    );
}

// ---- Three-valued logic ------------------------------------------------------------------

#[test]
fn tri_follows_the_kleene_truth_tables() {
    use Tri::{False as F, True as T, Unknown as U};
    let values = [F, U, T];
    let and = [[F, F, F], [F, U, U], [F, U, T]];
    let or = [[F, U, T], [U, U, T], [T, T, T]];
    for (row, left) in values.into_iter().enumerate() {
        for (column, right) in values.into_iter().enumerate() {
            assert_eq!(left.and(right), and[row][column], "{left:?} and {right:?}");
            assert_eq!(left.or(right), or[row][column], "{left:?} or {right:?}");
        }
    }
    assert_eq!([!F, !U, !T], [T, U, F]);
    assert_eq!([Tri::from(false), Tri::from(true)], [F, T]);
}

/// A connector rule's `where` compiled from `condition`, evaluated on `event`.
fn eval_on(condition: Value, event: &Envelope) -> Tri {
    eval(
        &connector_rule(json!({"where": condition}))
            .condition
            .unwrap(),
        event,
    )
}

#[test]
fn where_trees_combine_unknown_leaves_in_kleene_logic() {
    // A warn event without a wallet: the wallet leaf is Unknown.
    let event = connector_event(
        json!({"kind": "app.deploy", "title": "x", "severity": "warn"}),
        T0,
    );
    let t = json!({"field": "event.severity", "op": "eq", "value": "warn"});
    let f = json!({"field": "event.kind", "op": "glob", "value": "ci.*"});
    let u = json!({"field": "wallet", "op": "eq", "value": wallet(1).to_string()});
    for (condition, expected) in [
        (t.clone(), Tri::True),
        (f.clone(), Tri::False),
        (u.clone(), Tri::Unknown),
        (json!({"all": [t, u]}), Tri::Unknown),
        (json!({"all": [f, u]}), Tri::False),
        (json!({"any": [t, u]}), Tri::True),
        (json!({"any": [f, u]}), Tri::Unknown),
        (json!({"not": u}), Tri::Unknown),
        (json!({"not": f}), Tri::True),
        (
            json!({"field": "event.amount.notional", "op": "gt", "value": "1"}),
            Tri::Unknown,
        ),
        (
            json!({"not": {"field": "wallet", "op": "not_in", "value": [wallet(1).to_string()]}}),
            Tri::Unknown,
        ),
    ] {
        assert_eq!(eval_on(condition.clone(), &event), expected, "{condition}");
    }
    let rule = connector_rule(json!({}));
    assert_eq!(eval_where(&rule, &event), Tri::True);
    // Compile refuses empty groups, but the identities hold: all of none is true.
    assert_eq!(eval(&Predicate::All(Vec::new()), &event), Tri::True);
    assert_eq!(eval(&Predicate::Any(Vec::new()), &event), Tri::False);
}

/// A rule of `kind` whose `where` is `condition`, evaluated on the catalog's example event.
fn on_example(kind: &str, trigger: Value, condition: Value) -> Tri {
    let mut trigger = trigger;
    trigger["kind"] = kind.into();
    let rule = compiled(
        json!({"schema": S, "name": "t", "trigger": trigger, "where": condition, "routes": []}),
    );
    let kind: TriggerKind = serde_json::from_value(kind.into()).unwrap();
    eval(&rule.condition.unwrap(), &example_envelope(kind).unwrap())
}

#[test]
fn leaves_read_every_field_type_from_events() {
    let trade = json!({"wallets": "any", "markets": {"ids": [market(0xcc).to_string()]}});
    let position = json!({"wallets": {"ids": [wallet(0x11).to_string()]}});
    for (kind, trigger, condition, expected) in [
        (
            "trade",
            &trade,
            json!({"field": "trade.notional_usd", "op": "gt", "value": "62499.999999"}),
            Tri::True,
        ),
        (
            "trade",
            &trade,
            json!({"field": "trade.notional_usd", "op": "between", "value": ["0", "62500"]}),
            Tri::True,
        ),
        (
            "trade",
            &trade,
            json!({"field": "trade.price", "op": "lt", "value": "0.5"}),
            Tri::False,
        ),
        (
            "trade",
            &trade,
            json!({"field": "trade.side", "op": "eq", "value": "buy"}),
            Tri::True,
        ),
        (
            "trade",
            &trade,
            json!({"field": "trade.role", "op": "in", "value": ["maker"]}),
            Tri::False,
        ),
        (
            "trade",
            &trade,
            json!({"field": "wallet", "op": "in", "value": [wallet(0x11).to_string()]}),
            Tri::True,
        ),
        (
            "trade",
            &trade,
            json!({"field": "market.tags", "op": "contains_all", "value": ["weather", "europe"]}),
            Tri::True,
        ),
        (
            "trade",
            &trade,
            json!({"field": "market.tags", "op": "contains_none", "value": ["europe"]}),
            Tri::False,
        ),
        (
            "trade",
            &trade,
            json!({"field": "market.question", "op": "contains_text", "value": "RAIN"}),
            Tri::True,
        ),
        (
            "trade",
            &trade,
            json!({"field": "market.outcome", "op": "eq", "value": "Yes"}),
            Tri::True,
        ),
        (
            "trade",
            &trade,
            json!({"field": "market.end_date", "op": "within", "value": "2d"}),
            Tri::True,
        ),
        (
            "trade",
            &trade,
            json!({"field": "market.end_date", "op": "within", "value": "1d"}),
            Tri::False,
        ),
        (
            "trade",
            &trade,
            json!({"field": "market.end_date", "op": "after", "value": "2025-12-01T00:00:00Z"}),
            Tri::True,
        ),
        (
            "trade",
            &trade,
            json!({"field": "wallet.is_new", "op": "is_true"}),
            Tri::Unknown,
        ),
        (
            "position.changed",
            &position,
            json!({"field": "position.size", "op": "crosses_above", "value": "12500"}),
            Tri::True,
        ),
        (
            "position.changed",
            &position,
            json!({"field": "position.size", "op": "crosses_below", "value": "1"}),
            Tri::False,
        ),
        (
            "position.changed",
            &position,
            json!({"field": "position.size", "op": "gte", "value": "12500"}),
            Tri::True,
        ),
        (
            "position.changed",
            &position,
            json!({"field": "position.action", "op": "eq", "value": "open"}),
            Tri::True,
        ),
        (
            "position.changed",
            &position,
            json!({"field": "fill.notional_usd", "op": "gt", "value": "1"}),
            Tri::Unknown,
        ),
    ] {
        assert_eq!(
            on_example(kind, trigger.clone(), condition.clone()),
            expected,
            "{kind}: {condition}"
        );
    }
}

#[test]
fn the_first_matching_tier_wins_and_unknown_tiers_do_not_match() {
    let rule = connector_rule(json!({"severity": {"default": "info", "tiers": [
        {"when": {"field": "event.amount.notional", "op": "gt", "value": "1000"}, "level": "warn"},
        {"when": {"field": "event.amount.notional", "op": "gt", "value": "100"}, "level": "critical"},
    ]}}));
    let with_notional = |amount: &str| {
        connector_event(
            json!({"kind": "app.fill", "title": "x", "amounts": {"notional": amount}}),
            T0,
        )
    };
    assert_eq!(
        severity(&rule.severity, &with_notional("5000")),
        Severity::Warn
    );
    assert_eq!(
        severity(&rule.severity, &with_notional("500")),
        Severity::Critical
    );
    assert_eq!(
        severity(&rule.severity, &with_notional("50")),
        Severity::Info
    );
    let without = connector_event(json!({"kind": "app.fill", "title": "x"}), T0);
    assert_eq!(severity(&rule.severity, &without), Severity::Info);
    let from_event = connector_rule(json!({}));
    let error = connector_event(
        json!({"kind": "app.fill", "title": "x", "severity": "error"}),
        T0,
    );
    assert_eq!(severity(&from_event.severity, &error), Severity::Error);
    assert_eq!(
        severity(&CompiledSeverity::Fixed(Severity::Warn), &error),
        Severity::Warn
    );
}

// ---- The gate on the overlay -------------------------------------------------------------

fn deploy(title: &str, received: UtcMillis) -> Envelope {
    connector_event(json!({"kind": "app.deploy", "title": title}), received)
}

/// The delta of a complete fire; fails the test on anything else.
pub(crate) fn fire(gate: Gate) -> StateDelta {
    let shown = format!("expected a complete fire, got {gate:?}");
    match gate {
        Gate::Fire {
            delta,
            incomplete: false,
        } => Some(delta),
        Gate::Fire { .. } | Gate::Suppressed(_) => None,
    }
    .expect(&shown)
}

#[test]
fn two_events_for_a_once_rule_in_one_batch_give_one_fire_through_the_overlay() {
    let rule = set_rule(
        1,
        RuleMode::Active,
        connector_rule(json!({"frequency": {"mode": "once"}})),
    );
    let mut state = FiringState::new();
    let mut overlay = Overlay::new();
    let delta = fire(state.gate(
        &overlay,
        &rule,
        &deploy("a", T0),
        Matched::True,
        GateTimes::batch(T0),
    ));
    assert_eq!(delta.writes().count(), 1);
    overlay.stage(delta);
    let second = state.gate(
        &overlay,
        &rule,
        &deploy("b", T0),
        Matched::True,
        GateTimes::batch(T0),
    );
    assert_eq!(second, Gate::Suppressed(Suppression::Once));
    state.apply(overlay);
    let later = state.gate(
        &Overlay::new(),
        &rule,
        &deploy("c", at(60)),
        Matched::True,
        GateTimes::batch(at(60)),
    );
    assert_eq!(later, Gate::Suppressed(Suppression::Once));
}

#[test]
fn discarded_deltas_and_overlays_change_nothing() {
    let rule = set_rule(
        1,
        RuleMode::Active,
        connector_rule(json!({"frequency": {"mode": "once"}})),
    );
    let key = StateKey {
        rule: rule.id,
        generation: rule.generation,
        group: None,
    };
    let mut state = FiringState::new();
    let mut overlay = Overlay::new();
    drop(fire(state.gate(
        &overlay,
        &rule,
        &deploy("a", T0),
        Matched::True,
        GateTimes::batch(T0),
    )));
    let delta = fire(state.gate(
        &overlay,
        &rule,
        &deploy("a", T0),
        Matched::True,
        GateTimes::batch(T0),
    ));
    overlay.stage(delta);
    drop(overlay);
    assert_eq!(state.get(&key), None);
    let delta = fire(state.gate(
        &Overlay::new(),
        &rule,
        &deploy("b", T0),
        Matched::True,
        GateTimes::batch(T0),
    ));
    let mut overlay = Overlay::new();
    overlay.stage(delta);
    state.apply(overlay);
    assert_eq!(state.get(&key).map(|group| group.fires), Some(1));
}

#[test]
fn shadow_rules_suppress_as_shadow_and_stage_no_state() {
    let body = connector_rule(json!({"frequency": {"mode": "once"}}));
    let shadow = set_rule(1, RuleMode::Shadow, body.clone());
    let state = FiringState::new();
    let overlay = Overlay::new();
    for title in ["a", "b"] {
        let gate = state.gate(
            &overlay,
            &shadow,
            &deploy(title, T0),
            Matched::True,
            GateTimes::batch(T0),
        );
        assert_eq!(gate, Gate::Suppressed(Suppression::Shadow));
    }
    // Promoted, the same rule still has its one fire.
    let active = set_rule(1, RuleMode::Active, body);
    fire(state.gate(
        &overlay,
        &active,
        &deploy("c", T0),
        Matched::True,
        GateTimes::batch(T0),
    ));
}

#[test]
fn cooldowns_hold_per_group_and_reopen_after_the_window() {
    let rule = set_rule(
        1,
        RuleMode::Active,
        connector_rule(json!({
            "frequency": {"mode": "cooldown", "window": "10m", "group_by": ["event.kind"]},
        })),
    );
    let mut state = FiringState::new();
    let kind =
        |name: &str, seconds| connector_event(json!({"kind": name, "title": "x"}), at(seconds));
    let mut step = |event: Envelope, seconds| {
        let mut overlay = Overlay::new();
        let gate = state.gate(
            &overlay,
            &rule,
            &event,
            Matched::True,
            GateTimes::batch(at(seconds)),
        );
        if let Gate::Fire { delta, .. } = gate.clone() {
            overlay.stage(delta);
        }
        state.apply(overlay);
        gate
    };
    let delta = fire(step(kind("app.a", 0), 0));
    let keys: Vec<_> = delta
        .writes()
        .map(|(key, _)| key.group.as_ref().map(|group| group.to_string()))
        .collect();
    assert_eq!(keys, [Some("app.a".to_owned())]);
    assert_eq!(
        step(kind("app.a", 60), 60),
        Gate::Suppressed(Suppression::Cooldown)
    );
    assert!(matches!(step(kind("app.b", 60), 60), Gate::Fire { .. }));
    assert_eq!(
        step(kind("app.a", 599), 599),
        Gate::Suppressed(Suppression::Cooldown)
    );
    assert!(matches!(step(kind("app.a", 600), 600), Gate::Fire { .. }));
}

#[test]
fn max_fires_caps_fires_across_groups() {
    let rule = set_rule(
        1,
        RuleMode::Active,
        connector_rule(json!({
            "frequency": {"mode": "cooldown", "window": "1s", "group_by": ["event.kind"], "max_fires": 2},
        })),
    );
    let mut state = FiringState::new();
    let mut overlay = Overlay::new();
    for name in ["app.a", "app.b"] {
        let event = connector_event(json!({"kind": name, "title": "x"}), T0);
        overlay.stage(fire(state.gate(
            &overlay,
            &rule,
            &event,
            Matched::True,
            GateTimes::batch(T0),
        )));
    }
    state.apply(overlay);
    let third = connector_event(json!({"kind": "app.c", "title": "x"}), T0);
    let gate = state.gate(
        &Overlay::new(),
        &rule,
        &third,
        Matched::True,
        GateTimes::batch(at(5)),
    );
    assert_eq!(gate, Gate::Suppressed(Suppression::MaxFires));
}

#[test]
fn age_expiry_and_unknown_stops_consume_nothing() {
    let state = FiringState::new();
    let overlay = Overlay::new();
    let old = deploy("a", T0);
    let aged = set_rule(
        1,
        RuleMode::Active,
        connector_rule(json!({"frequency": {"mode": "once", "max_age": "30s"}})),
    );
    assert_eq!(
        state.gate(
            &overlay,
            &aged,
            &old,
            Matched::True,
            GateTimes::batch(at(31)),
        ),
        Gate::Suppressed(Suppression::MaxAge)
    );
    fire(state.gate(
        &overlay,
        &aged,
        &old,
        Matched::True,
        GateTimes::batch(at(30)),
    ));
    let expiring = set_rule(
        2,
        RuleMode::Active,
        connector_rule(json!({"expires_at": "2025-11-30T13:00:00Z"})),
    );
    assert_eq!(
        state.gate(
            &overlay,
            &expiring,
            &old,
            Matched::True,
            GateTimes::batch(at(3_600)),
        ),
        Gate::Suppressed(Suppression::Expired)
    );
    fire(state.gate(
        &overlay,
        &expiring,
        &old,
        Matched::True,
        GateTimes::batch(at(3_599)),
    ));
    let skip = set_rule(
        3,
        RuleMode::Active,
        connector_rule(json!({"frequency": {"mode": "once"}})),
    );
    assert_eq!(
        state.gate(
            &overlay,
            &skip,
            &old,
            Matched::Unknown,
            GateTimes::batch(T0),
        ),
        Gate::Suppressed(Suppression::Unknown)
    );
    fire(state.gate(&overlay, &skip, &old, Matched::True, GateTimes::batch(T0)));
    let fires = set_rule(
        4,
        RuleMode::Active,
        connector_rule(json!({"on_unknown": "fire"})),
    );
    assert!(matches!(
        state.gate(
            &overlay,
            &fires,
            &old,
            Matched::Unknown,
            GateTimes::batch(T0),
        ),
        Gate::Fire {
            incomplete: true,
            ..
        }
    ));
    assert_eq!(Matched::of(Tri::False), None);
    assert_eq!(Matched::of(Tri::Unknown), Some(Matched::Unknown));
    assert_eq!(Matched::of(Tri::True), Some(Matched::True));
}

// ---- The flood guard ---------------------------------------------------------------------

pub(crate) fn destinations() -> PolicySnapshot {
    let human = DestinationPolicy {
        class: DestinationClass::Human,
        status: DestinationStatus::Active,
        digest_every: None,
        quiet: None,
    };
    let machine = DestinationPolicy {
        class: DestinationClass::Machine,
        ..human.clone()
    };
    PolicySnapshot::new(
        vec![
            (dst(DISCORD), human.clone()),
            (dst(DISCORD_2), human),
            (dst(HOOK), machine),
        ],
        MuteSet::default(),
    )
}

/// Runs route policy for a fire of `rule` on `event` at `now` and records each outcome in the
/// overlay, as the engine does: every destination's decision and any flood trip.
pub(crate) fn deliver(
    state: &FiringState,
    overlay: &mut Overlay,
    policy: &PolicySnapshot,
    rule: &SetRule,
    event: &Envelope,
    now: UtcMillis,
) -> Vec<(DestinationId, RouteDecision, Option<FloodTripped>)> {
    let level = severity(&rule.rule.severity, event);
    let subjects = AlertSubjects::of(rule.id, &rule.rule.labels, event);
    let limits = Limits::default();
    fire_targets(&rule.rule.routes, level)
        .iter()
        .map(|target| {
            let destination = policy.destination(target.destination);
            let ctx = RouteCtx {
                transition: TransitionKind::Fired,
                target,
                destination,
                severity: level,
                subjects: &subjects,
                mutes: policy.mutes(),
                quiet: QuietWindow::Outside,
                limits: &limits,
                delivered_today: 0,
                flood_guarded: state.flood_guarded(overlay, target.destination, now),
                now,
            };
            let decision = route_decision(&ctx);
            let class =
                destination.map_or(DestinationClass::Human, |destination| destination.class);
            let trip =
                overlay.record_delivery(state, target.destination, class, &decision.outcome, now);
            (target.destination, decision, trip)
        })
        .collect()
}

/// Five rules routed to the Human Discord destination and the Machine webhook.
fn five_rules() -> Vec<SetRule> {
    (1..=5)
        .map(|n| {
            set_rule(
                n,
                RuleMode::Active,
                connector_rule(json!({
                    "routes": [{"destination": DISCORD}, {"destination": HOOK}],
                })),
            )
        })
        .collect()
}

/// `count` fires spread over the five rules from `start`, one a second, in one batch each,
/// committed after each batch. Returns the outcomes per destination and the trips.
fn burst(
    state: &mut FiringState,
    rules: &[SetRule],
    start: u64,
    count: u64,
) -> (Vec<RouteOutcome>, Vec<RouteOutcome>, Vec<FloodTripped>) {
    let policy = destinations();
    let (mut human, mut machine, mut trips) = (Vec::new(), Vec::new(), Vec::new());
    for n in 0..count {
        let now = at(start + n);
        let rule = &rules[usize::try_from(n).unwrap() % rules.len()];
        let mut overlay = Overlay::new();
        let event = deploy("burst", now);
        let delta = fire(state.gate(&overlay, rule, &event, Matched::True, GateTimes::batch(now)));
        overlay.stage(delta);
        for (destination, decision, trip) in
            deliver(state, &mut overlay, &policy, rule, &event, now)
        {
            if destination == dst(HOOK) {
                machine.push(decision.outcome);
            } else {
                human.push(decision.outcome);
            }
            trips.extend(trip);
        }
        state.apply(overlay);
    }
    (human, machine, trips)
}

fn flood_digested(outcome: &RouteOutcome) -> bool {
    matches!(
        outcome,
        RouteOutcome::Digested {
            cause: DigestCause::Flood,
            ..
        }
    )
}

#[test]
fn the_flood_guard_digests_the_twenty_first_delivery_in_a_minute_with_one_trip() {
    let rules = five_rules();
    let mut state = FiringState::new();
    let (human, machine, trips) = burst(&mut state, &rules, 0, 21);
    assert!(
        human[..20]
            .iter()
            .all(|outcome| *outcome == RouteOutcome::Pending(Notify::Push))
    );
    assert!(flood_digested(&human[20]), "{:?}", human[20]);
    assert!(
        machine
            .iter()
            .all(|outcome| *outcome == RouteOutcome::Pending(Notify::Push))
    );
    assert_eq!(
        trips,
        [FloodTripped {
            destination: dst(DISCORD),
            at: at(20),
            until_acknowledged: false
        }]
    );
    // Held for 10 minutes, without another trip.
    let (human, _, trips) = burst(&mut state, &rules, 300, 3);
    assert!(human.iter().all(flood_digested));
    assert!(trips.is_empty());
    let (human, _, _) = burst(&mut state, &rules, 20 + 600, 1);
    assert_eq!(human, [RouteOutcome::Pending(Notify::Push)]);
    // Twenty spread over more than a minute never trip.
    let mut spread = FiringState::new();
    for n in 0..40 {
        let (_, _, trips) = burst(&mut spread, &rules, n * 4, 1);
        assert!(trips.is_empty());
    }
}

#[test]
fn a_third_trip_in_24_hours_holds_until_acknowledged() {
    let rules = five_rules();
    let mut state = FiringState::new();
    let mut trips = Vec::new();
    for start in [0, 700, 1_400] {
        trips.extend(burst(&mut state, &rules, start, 21).2);
    }
    let latched: Vec<bool> = trips.iter().map(|trip| trip.until_acknowledged).collect();
    assert_eq!(latched, [false, false, true]);
    // An hour later the destination is still on digest, and the webhook still delivers.
    let (human, machine, more) = burst(&mut state, &rules, 5_000, 2);
    assert!(human.iter().all(flood_digested));
    assert!(
        machine
            .iter()
            .all(|outcome| *outcome == RouteOutcome::Pending(Notify::Push))
    );
    assert!(more.is_empty());
    let records = |acknowledged: bool| -> Vec<FloodTripRecord> {
        trips
            .iter()
            .enumerate()
            .map(|(n, trip)| FloodTripRecord {
                destination: trip.destination,
                at: trip.at,
                acknowledged: acknowledged && n == 2,
            })
            .collect()
    };
    // A restart 30 hours later rebuilds the hold from the unacknowledged third trip.
    let late = at(30 * 3_600);
    let mut restarted = FiringState::new();
    let reversed: Vec<FloodTripRecord> = records(false).into_iter().rev().collect();
    restarted.rebuild_floods(&reversed, late);
    assert!(restarted.flood_guarded(&Overlay::new(), dst(DISCORD), late));
    assert!(!restarted.flood_guarded(&Overlay::new(), dst(HOOK), late));
    // Acknowledging the third trip releases it.
    state.rebuild_floods(&records(true), at(5_010));
    assert!(!state.flood_guarded(&Overlay::new(), dst(DISCORD), at(5_010)));
    let (human, _, _) = burst(&mut state, &rules, 5_010, 1);
    assert_eq!(human, [RouteOutcome::Pending(Notify::Push)]);
}

// ---- Source interest ---------------------------------------------------------------------

#[test]
fn the_interest_of_an_empty_set_is_empty() {
    let set = CompiledSet::build(
        ConfigRevision::new(1),
        Vec::new(),
        Vec::new(),
        PolicySnapshot::default(),
    )
    .unwrap();
    assert_eq!(set.interest(), SourceInterest::default());
    let connector_only = CompiledSet::build(
        ConfigRevision::new(2),
        vec![set_rule(1, RuleMode::Active, connector_rule(json!({})))],
        Vec::new(),
        PolicySnapshot::default(),
    )
    .unwrap();
    assert_eq!(connector_only.interest(), SourceInterest::default());
}

#[test]
fn interest_counts_active_and_shadow_rules_subjects() {
    let wallet_trades = bare(
        CompiledTrigger::Trade {
            wallets: Some(Selector::List(list(1))),
            markets: None,
            tokens: None,
            tags: None,
            side: None,
            role: None,
        },
        None,
    );
    let positions = bare(
        CompiledTrigger::PositionChanged {
            wallets: Selector::Ids(vec![wallet(1)]),
            actions: POSITION_ACTIONS.to_vec(),
        },
        None,
    );
    let book = bare(
        CompiledTrigger::BookPriceMove {
            tokens: Selector::Ids(vec![token(1)]),
            price: BookPrice::BestBid,
            direction: MoveDirection::Down,
            delta: Price::from_micros(50_000).unwrap(),
            window: Duration::from_secs(60),
        },
        None,
    );
    let resolution = bare(
        CompiledTrigger::MarketResolution {
            markets: Some(Selector::Ids(vec![market(1)])),
            tags: None,
            stages: ResolutionStage::ALL.to_vec(),
        },
        None,
    );
    let set = CompiledSet::build(
        ConfigRevision::new(1),
        vec![
            set_rule(1, RuleMode::Active, wallet_trades),
            set_rule(2, RuleMode::Shadow, positions),
            set_rule(3, RuleMode::Active, book),
            set_rule(4, RuleMode::Active, resolution),
        ],
        generated_lists(),
        PolicySnapshot::default(),
    )
    .unwrap();
    let interest = set.interest();
    assert_eq!(
        interest.wallets.into_iter().collect::<Vec<_>>(),
        [(wallet(1), 2), (wallet(2), 1)]
    );
    assert_eq!(
        interest.tokens.into_iter().collect::<Vec<_>>(),
        [(token(1), 1)]
    );
    assert_eq!(
        interest.markets.into_iter().collect::<Vec<_>>(),
        [(market(1), 1)]
    );
    assert_eq!(
        interest.parts.into_iter().collect::<Vec<_>>(),
        [
            SourcePart::WalletActivity,
            SourcePart::Resolutions,
            SourcePart::BookShards,
            SourcePart::Lifecycle,
            SourcePart::Catalogue,
        ]
    );
}

// ---- Review round 1 ----------------------------------------------------------------------

fn edge(version: RuleVersion) -> Envelope {
    envelope(
        EventKind::SignalEdge(SignalEdge {
            rule_id: rule_id(1),
            rule_version: version,
            group: "g".parse().unwrap(),
            token: token(1),
            edge: Edge::Crossed,
            at: T0,
            incident: 1,
            facts: Map::new(),
        }),
        Scope::Public,
        SourceRef::Clob,
        1,
    )
}

#[test]
fn a_detector_edge_fires_only_the_rule_version_that_produced_it() {
    let detector = bare(
        CompiledTrigger::BookPriceMove {
            tokens: Selector::Ids(vec![token(1)]),
            price: BookPrice::BestBid,
            direction: MoveDirection::Down,
            delta: Price::from_micros(50_000).unwrap(),
            window: Duration::from_secs(60),
        },
        None,
    );
    let version_2 = RuleVersion::new(2).unwrap();
    let rule = SetRule {
        version: version_2,
        ..set_rule(1, RuleMode::Active, detector)
    };
    let set = CompiledSet::build(
        ConfigRevision::new(2),
        vec![rule],
        Vec::new(),
        PolicySnapshot::default(),
    )
    .unwrap();
    let mut scratch = Scratch::new();
    // An edge the detector produced under version 1, still queued after the threshold change.
    let stale = edge(RuleVersion::FIRST);
    assert!(!set.matches(0, &stale));
    assert!(set.candidates(&stale, &mut scratch).is_empty());
    assert_eq!(set.candidates(&edge(version_2), &mut scratch), [0]);
}

/// A followed wallet's position going from `before` to `after` micro-shares.
fn position(before: i64, after: i64) -> Envelope {
    envelope(
        EventKind::PositionChanged(PositionChange {
            wallet: wallet(1),
            token: token(1),
            tx: TxHash::from_bytes([0xab; 32]),
            block: BlockNumber::new(1),
            change: PositionChangeKind::Add,
            size_before: Shares::from_micros(before).unwrap(),
            size_after: Shares::from_micros(after).unwrap(),
            fill: None,
            cost_before: None,
            cost_after: None,
            market: MarketLink::Unknown,
        }),
        Scope::Public,
        SourceRef::Chain {
            provider: "test".to_owned(),
        },
        1,
    )
}

#[test]
fn position_change_pct_is_the_signed_change_in_basis_points() {
    let pct = |op: &str, value: &str, event: &Envelope| {
        let rule = compiled(json!({
            "schema": S,
            "name": "t",
            "trigger": {"kind": "position.changed", "wallets": {"ids": [wallet(1).to_string()]}},
            "where": {"field": "position.change_pct", "op": op, "value": value},
            "routes": [],
        }));
        eval(&rule.condition.unwrap(), event)
    };
    let share = 1_000_000;
    let grew = position(100 * share, 150 * share);
    assert_eq!(pct("eq", "50", &grew), Tri::True);
    assert_eq!(pct("gt", "50", &grew), Tri::False);
    assert_eq!(pct("eq", "-100", &position(150 * share, 0)), Tri::True);
    assert_eq!(
        pct("eq", "-33.33", &position(3 * share, 2 * share)),
        Tri::True
    );
    // Half a basis point rounds to even: 0.5 to 0, 1.5 to 2.
    assert_eq!(pct("eq", "0", &position(20_000, 20_001)), Tri::True);
    assert_eq!(pct("eq", "0.02", &position(20_000, 20_003)), Tri::True);
    // From zero the change has no percentage, and one past the integer range is not guessed.
    assert_eq!(pct("gt", "0", &position(0, share)), Tri::Unknown);
    assert_eq!(pct("gt", "0", &position(1, i64::MAX)), Tri::Unknown);
}

#[test]
fn max_age_measures_chain_facts_at_the_newest_block_time() {
    let trade_rule = |extra: Value| {
        let mut rule = json!({
            "schema": S,
            "name": "t",
            "trigger": {"kind": "trade", "wallets": {"ids": [wallet(1).to_string()]}},
            "routes": [],
        });
        for (key, value) in extra.as_object().unwrap() {
            rule[key] = value.clone();
        }
        compiled(rule)
    };
    // Trade rules default to a 2 minute max_age; the leg happened at T0.
    let leg = trade(wallet(1), token(1), known(market(1), &[]), 5_000, 1);
    let state = FiringState::new();
    let every = set_rule(1, RuleMode::Active, trade_rule(json!({})));
    // The batch runs 10 minutes later, but the chain feed's newest block is from T0 + 30 s.
    let lagging = GateTimes {
        now: at(600),
        age_reference: at(30),
    };
    fire(state.gate(&Overlay::new(), &every, &leg, Matched::True, lagging));
    let caught_up = GateTimes {
        now: at(600),
        age_reference: at(121),
    };
    assert_eq!(
        state.gate(&Overlay::new(), &every, &leg, Matched::True, caught_up),
        Gate::Suppressed(Suppression::MaxAge)
    );
    // Expiry and cooldowns keep to the batch time.
    let expiring = set_rule(
        2,
        RuleMode::Active,
        trade_rule(json!({"expires_at": "2025-11-30T12:05:00Z"})),
    );
    assert_eq!(
        state.gate(&Overlay::new(), &expiring, &leg, Matched::True, lagging),
        Gate::Suppressed(Suppression::Expired)
    );
    let cooled = set_rule(
        3,
        RuleMode::Active,
        trade_rule(json!({"frequency": {"mode": "cooldown", "window": "5m"}})),
    );
    let mut overlay = Overlay::new();
    overlay.stage(fire(state.gate(
        &overlay,
        &cooled,
        &leg,
        Matched::True,
        lagging,
    )));
    let held = GateTimes {
        now: at(899),
        age_reference: at(31),
    };
    assert_eq!(
        state.gate(&overlay, &cooled, &leg, Matched::True, held),
        Gate::Suppressed(Suppression::Cooldown)
    );
    let reopened = GateTimes {
        now: at(900),
        age_reference: at(31),
    };
    fire(state.gate(&overlay, &cooled, &leg, Matched::True, reopened));
}
