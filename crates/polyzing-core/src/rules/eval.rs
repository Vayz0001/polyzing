//! Evaluating compiled `where` trees in three-valued logic, and severity tiers (A §6.3 step 4).
//!
//! A leaf whose field the event does not carry, or carries as `Unknown` (an unresolved market,
//! a value no source reports yet), is [`Tri::Unknown`]; `all`, `any` and `not` combine
//! leaves in Kleene's strong three-valued logic. What an `Unknown` match does is the rule's
//! `on_unknown`, applied by the gate ([`crate::rules::firing`]).

use std::cmp::Ordering;
use std::ops::Not;

use crate::clock::UtcMillis;
use crate::event::envelope::{Envelope, SourceRef};
use crate::event::kinds::{EventKind, MarketLink, MarketRef, Tag, side_name};
use crate::ids::{ConditionId, TokenId, Wallet};
use crate::money::Bps;
use crate::rules::catalog::{FieldId, FieldType, stage_name};
use crate::rules::compile::{
    CompiledRule, CompiledSeverity, EnumTest, FieldTest, IdTest, IdValue, NumberTest, Predicate,
    TagTest, Test, TimeTest,
};
use crate::severity::Severity;

/// A truth value of three-valued logic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Tri {
    /// Does not hold.
    False,
    /// Cannot be decided: a field the test reads is `Unknown`.
    Unknown,
    /// Holds.
    True,
}

impl Tri {
    /// Kleene conjunction: `False` if either side is, else `Unknown` if either side is.
    #[must_use]
    pub const fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::False, _) | (_, Self::False) => Self::False,
            (Self::True, Self::True) => Self::True,
            _ => Self::Unknown,
        }
    }

    /// Kleene disjunction: `True` if either side is, else `Unknown` if either side is.
    #[must_use]
    pub const fn or(self, other: Self) -> Self {
        match (self, other) {
            (Self::True, _) | (_, Self::True) => Self::True,
            (Self::False, Self::False) => Self::False,
            _ => Self::Unknown,
        }
    }
}

impl Not for Tri {
    type Output = Self;

    /// Kleene negation: `Unknown` stays `Unknown`.
    fn not(self) -> Self {
        match self {
            Self::False => Self::True,
            Self::Unknown => Self::Unknown,
            Self::True => Self::False,
        }
    }
}

impl From<bool> for Tri {
    fn from(value: bool) -> Self {
        if value { Self::True } else { Self::False }
    }
}

/// `predicate` on `event`. `all` stops at the first `False` child and `any` at the first
/// `True` one; an empty `all` is `True` and an empty `any` `False`.
#[must_use]
pub fn eval(predicate: &Predicate, event: &Envelope) -> Tri {
    match predicate {
        Predicate::All(children) => {
            let mut result = Tri::True;
            for child in children {
                result = result.and(eval(child, event));
                if result == Tri::False {
                    break;
                }
            }
            result
        }
        Predicate::Any(children) => {
            let mut result = Tri::False;
            for child in children {
                result = result.or(eval(child, event));
                if result == Tri::True {
                    break;
                }
            }
            result
        }
        Predicate::Not(child) => !eval(child, event),
        Predicate::Test(test) => leaf(test, event),
    }
}

/// A rule's `where` on `event`; a rule without one matches every event of its trigger.
#[must_use]
pub fn eval_where(rule: &CompiledRule, event: &Envelope) -> Tri {
    rule.condition
        .as_ref()
        .map_or(Tri::True, |condition| eval(condition, event))
}

/// The severity an alert of `spec` on `event` gets: the fixed level, the event's own, or the
/// level of the first tier whose `when` is `True` (an `Unknown` tier does not match), else
/// the default (A §6.1).
///
/// Compile allows `from_event` only on connector and system triggers, whose events always
/// carry a severity; on any other event it gives `info`.
#[must_use]
pub fn severity(spec: &CompiledSeverity, event: &Envelope) -> Severity {
    match spec {
        CompiledSeverity::Fixed(level) => *level,
        CompiledSeverity::FromEvent => event_severity(event).unwrap_or(Severity::Info),
        CompiledSeverity::Tiered { default, tiers } => tiers
            .iter()
            .find(|(when, _)| eval(when, event) == Tri::True)
            .map_or(*default, |(_, level)| *level),
    }
}

/// The market a market link resolved to.
pub(crate) const fn known(link: &MarketLink) -> Option<&MarketRef> {
    match link {
        MarketLink::Known(market) => Some(market),
        MarketLink::Combo { .. } | MarketLink::Unknown => None,
    }
}

/// The condition a market link names: a resolved market's, or a combo's own.
const fn link_condition(link: &MarketLink) -> Option<ConditionId> {
    match link {
        MarketLink::Known(market) => Some(market.condition_id),
        MarketLink::Combo { condition_id } => Some(*condition_id),
        MarketLink::Unknown => None,
    }
}

/// The resolved market an event is about, with its question, outcome, tags and end date.
pub(crate) fn market_of(event: &Envelope) -> Option<&MarketRef> {
    match &event.kind {
        EventKind::TradeLeg(leg) => known(&leg.market),
        EventKind::PositionChanged(change) => known(&change.market),
        EventKind::MarketListed(market) => Some(market),
        EventKind::Connector(connector) => known(connector.market()),
        EventKind::MarketLifecycle(_)
        | EventKind::SignalEdge(_)
        | EventKind::System(_)
        | EventKind::Retraction { .. } => None,
    }
}

/// The market condition an event names, resolved or not: a combo leg's own condition, and a
/// connector event's `subject.market` before enrichment resolves it.
pub(crate) fn condition_of(event: &Envelope) -> Option<ConditionId> {
    match &event.kind {
        EventKind::TradeLeg(leg) => link_condition(&leg.market),
        EventKind::PositionChanged(change) => link_condition(&change.market),
        EventKind::MarketListed(market) => Some(market.condition_id),
        EventKind::MarketLifecycle(stage) => Some(stage.condition_id),
        EventKind::Connector(connector) => link_condition(connector.market()).or_else(|| {
            connector
                .subject()
                .market
                .and_then(|market| market.condition_id())
        }),
        EventKind::SignalEdge(_) | EventKind::System(_) | EventKind::Retraction { .. } => None,
    }
}

/// The wallet an event is about: the trading or followed wallet, or `subject.wallet`.
pub(crate) fn wallet_of(event: &Envelope) -> Option<Wallet> {
    match &event.kind {
        EventKind::TradeLeg(leg) => Some(leg.wallet),
        EventKind::PositionChanged(change) => Some(change.wallet),
        EventKind::Connector(connector) => connector.subject().wallet,
        _ => None,
    }
}

/// The outcome token an event is about.
pub(crate) fn token_of(event: &Envelope) -> Option<TokenId> {
    match &event.kind {
        EventKind::TradeLeg(leg) => Some(leg.token),
        EventKind::PositionChanged(change) => Some(change.token),
        EventKind::SignalEdge(edge) => Some(edge.token),
        EventKind::Connector(connector) => connector
            .subject()
            .market
            .and_then(|market| market.token_id()),
        _ => None,
    }
}

/// The kind of a connector or system event, as rules name it.
pub(crate) fn event_kind_of(event: &Envelope) -> Option<&str> {
    match &event.kind {
        EventKind::Connector(connector) => Some(connector.kind().as_str()),
        EventKind::System(system) => Some(system.kind.as_str()),
        _ => None,
    }
}

/// The severity a connector or system event carries.
fn event_severity(event: &Envelope) -> Option<Severity> {
    match &event.kind {
        EventKind::Connector(connector) => Some(connector.severity()),
        EventKind::System(system) => Some(system.severity),
        _ => None,
    }
}

/// One field's value in an event, typed as the catalog types the field.
enum FieldValue<'a> {
    /// Money, prices and shares in micro-units.
    Number(i64),
    /// A crossable number: the value before the event and after it.
    Crossing {
        before: i64,
        after: i64,
    },
    /// An enum name's index in the field's `EnumValues`.
    Enum(u8),
    Id(IdValue),
    Tags(&'a [Tag]),
    Text(&'a str),
    Time(UtcMillis),
}

/// `field` in `event`, or `None` when the event does not carry it or it is `Unknown`.
fn value<'a>(field: &FieldId, event: &'a Envelope) -> Option<FieldValue<'a>> {
    let trade = match &event.kind {
        EventKind::TradeLeg(leg) => Some(leg),
        _ => None,
    };
    let position = match &event.kind {
        EventKind::PositionChanged(change) => Some(change),
        _ => None,
    };
    let connector = match &event.kind {
        EventKind::Connector(connector) => Some(connector),
        _ => None,
    };
    match field {
        FieldId::Wallet => wallet_of(event).map(|wallet| FieldValue::Id(IdValue::Wallet(wallet))),
        FieldId::Market => {
            condition_of(event).map(|market| FieldValue::Id(IdValue::Market(market)))
        }
        FieldId::Token => token_of(event).map(|token| FieldValue::Id(IdValue::Token(token))),
        FieldId::Source => match &event.source {
            SourceRef::Connector(source) => Some(FieldValue::Id(IdValue::Source(*source))),
            _ => None,
        },
        FieldId::TradeRole => trade.and_then(|leg| named(field, leg.role.as_str())),
        FieldId::TradeSide => trade.and_then(|leg| named(field, side_name(leg.side))),
        FieldId::TradePrice => {
            trade.map(|leg| FieldValue::Number(i64::from(leg.price.as_micros())))
        }
        FieldId::TradeSize => trade.map(|leg| FieldValue::Number(leg.shares.as_micros())),
        FieldId::TradeNotionalUsd => trade.map(|leg| FieldValue::Number(leg.notional.as_micros())),
        FieldId::PositionAction => position.and_then(|change| named(field, change.change.as_str())),
        FieldId::PositionSize => position.map(|change| FieldValue::Crossing {
            before: change.size_before.as_micros(),
            after: change.size_after.as_micros(),
        }),
        FieldId::PositionChangePct => position
            .and_then(|change| {
                change_pct(
                    change.size_before.as_micros(),
                    change.size_after.as_micros(),
                )
            })
            .map(|pct| FieldValue::Number(i64::from(pct.as_bps()))),
        FieldId::FillNotionalUsd => position
            .and_then(|change| change.fill)
            .map(|fill| FieldValue::Number(fill.amounts.notional.as_micros())),
        FieldId::FillPrice => position
            .and_then(|change| change.fill)
            .map(|fill| FieldValue::Number(i64::from(fill.amounts.price.as_micros()))),
        FieldId::FillSize => position
            .and_then(|change| change.fill)
            .map(|fill| FieldValue::Number(fill.amounts.shares.as_micros())),
        FieldId::FillSide => position
            .and_then(|change| change.fill)
            .and_then(|fill| named(field, side_name(fill.side))),
        FieldId::PositionCostUsd => position.and_then(|change| {
            let after = change.cost_after?.as_micros();
            Some(
                change
                    .cost_before
                    .map_or(FieldValue::Number(after), |before| FieldValue::Crossing {
                        before: before.as_micros(),
                        after,
                    }),
            )
        }),
        // No source reports these yet; the facts carry them as null too. The two flags are the
        // only boolean fields, so no boolean value exists yet and `is_true` and `is_false` are
        // always Unknown.
        FieldId::WalletIsNew | FieldId::MarketNegRisk => None,
        FieldId::MarketQuestion => {
            market_of(event).map(|market| FieldValue::Text(&market.question))
        }
        FieldId::MarketOutcome => match &event.kind {
            EventKind::MarketLifecycle(stage) => stage.outcome.as_deref(),
            _ => market_of(event).and_then(|market| market.outcome.as_deref()),
        }
        .map(FieldValue::Text),
        FieldId::MarketTags => market_of(event).map(|market| FieldValue::Tags(&market.tags)),
        FieldId::MarketEndDate => market_of(event)
            .and_then(|market| market.end_date)
            .map(FieldValue::Time),
        FieldId::MarketStage => match &event.kind {
            EventKind::MarketLifecycle(stage) => named(field, stage_name(stage.stage)),
            _ => None,
        },
        FieldId::EventKind => event_kind_of(event).map(FieldValue::Text),
        FieldId::EventSeverity => {
            event_severity(event).and_then(|level| named(field, level.as_str()))
        }
        FieldId::EventTitle => match &event.kind {
            EventKind::Connector(connector) => Some(connector.title()),
            EventKind::System(system) => Some(system.title.as_str()),
            _ => None,
        }
        .map(FieldValue::Text),
        FieldId::EventBody => connector
            .and_then(|event| event.body())
            .map(FieldValue::Text),
        FieldId::EventTags => connector.map(|event| FieldValue::Tags(event.tags())),
        FieldId::EventAmount(name) => connector
            .and_then(|event| event.amounts().get(name))
            .map(|amount| FieldValue::Number(amount.as_micros())),
    }
}

/// `position.change_pct`, as facts write it and where-eval compares it: the signed change from
/// `before` to `after` in basis points of `before`, rounded half to even. `None` from a zero
/// baseline, which has no percentage, and past what a percentage holds.
pub(crate) fn change_pct(before: i64, after: i64) -> Option<Bps> {
    change_bps(before, after)
        .and_then(|bps| i32::try_from(bps).ok())
        .map(Bps::from_bps)
}

/// The signed change from `before` to `after` in basis points of `before`, rounded half to
/// even; `None` from a zero baseline and past the `i64` range.
fn change_bps(before: i64, after: i64) -> Option<i64> {
    if before == 0 {
        return None;
    }
    let base = i128::from(before);
    let scaled = i128::from(after).checked_sub(base)?.checked_mul(10_000)?;
    let quotient = scaled.checked_div(base)?;
    let twice_remainder = scaled.checked_rem(base)?.checked_abs()?.checked_mul(2)?;
    let away_from_zero = match twice_remainder.cmp(&base.checked_abs()?) {
        Ordering::Greater => true,
        Ordering::Less => false,
        Ordering::Equal => quotient.rem_euclid(2) == 1,
    };
    let rounded = if away_from_zero {
        quotient.checked_add(scaled.signum().checked_mul(base.signum())?)?
    } else {
        quotient
    };
    i64::try_from(rounded).ok()
}

/// The index of enum name `name` in `field`'s values.
fn named(field: &FieldId, name: &str) -> Option<FieldValue<'static>> {
    match field.field_type() {
        FieldType::Enum(values) => values.index(name).map(FieldValue::Enum),
        _ => None,
    }
}

fn leaf(test: &FieldTest, event: &Envelope) -> Tri {
    value(&test.field, event).map_or(Tri::Unknown, |value| {
        check(&test.test, &value, event.occurred_at)
    })
}

/// `test` on a known `value`. Compile types each test for its field and [`value`] reads each
/// field as the catalog types it, so a test never meets a value of another type; if one did, it
/// could not be decided.
fn check(test: &Test, value: &FieldValue<'_>, occurred_at: UtcMillis) -> Tri {
    match (test, value) {
        (Test::Number(test), FieldValue::Number(number)) => number_test(*test, None, *number),
        (Test::Number(test), FieldValue::Crossing { before, after }) => {
            number_test(*test, Some(*before), *after)
        }
        (Test::Enum(test), FieldValue::Enum(index)) => enum_test(test, *index).into(),
        (Test::Id(test), FieldValue::Id(id)) => id_test(test, id).into(),
        (Test::Tags(test), FieldValue::Tags(tags)) => tag_test(test, tags).into(),
        (Test::Text(test), FieldValue::Text(text)) => test.matches(text).into(),
        (Test::Time(test), FieldValue::Time(time)) => time_test(*test, *time, occurred_at).into(),
        _ => Tri::Unknown,
    }
}

/// A numeric test of `value`; the crossing tests need the value before the event too.
fn number_test(test: NumberTest, before: Option<i64>, value: i64) -> Tri {
    match test {
        NumberTest::Eq(operand) => (value == operand).into(),
        NumberTest::Gt(operand) => (value > operand).into(),
        NumberTest::Gte(operand) => (value >= operand).into(),
        NumberTest::Lt(operand) => (value < operand).into(),
        NumberTest::Lte(operand) => (value <= operand).into(),
        NumberTest::Between(low, high) => (low <= value && value <= high).into(),
        NumberTest::CrossesAbove(operand) => before.map_or(Tri::Unknown, |before| {
            (before < operand && value >= operand).into()
        }),
        NumberTest::CrossesBelow(operand) => before.map_or(Tri::Unknown, |before| {
            (before >= operand && value < operand).into()
        }),
    }
}

fn enum_test(test: &EnumTest, index: u8) -> bool {
    match test {
        EnumTest::Eq(operand) => index == *operand,
        EnumTest::Ne(operand) => index != *operand,
        EnumTest::In(operands) => operands.binary_search(&index).is_ok(),
        EnumTest::NotIn(operands) => operands.binary_search(&index).is_err(),
        EnumTest::Gt(operand) => index > *operand,
        EnumTest::Gte(operand) => index >= *operand,
        EnumTest::Lt(operand) => index < *operand,
        EnumTest::Lte(operand) => index <= *operand,
    }
}

fn id_test(test: &IdTest, id: &IdValue) -> bool {
    match test {
        IdTest::Eq(operand) => id == operand,
        IdTest::In(operands) => operands.binary_search(id).is_ok(),
        IdTest::NotIn(operands) => operands.binary_search(id).is_err(),
    }
}

fn tag_test(test: &TagTest, tags: &[Tag]) -> bool {
    match test {
        TagTest::ContainsAny(operands) => operands.iter().any(|tag| tags.contains(tag)),
        TagTest::ContainsAll(operands) => operands.iter().all(|tag| tags.contains(tag)),
        TagTest::ContainsNone(operands) => !operands.iter().any(|tag| tags.contains(tag)),
    }
}

/// `within` holds for a time no later than its duration after the event's own time, as the
/// catalog defines it (U07).
fn time_test(test: TimeTest, time: UtcMillis, occurred_at: UtcMillis) -> bool {
    match test {
        TimeTest::Before(operand) => time < operand,
        TimeTest::After(operand) => time > operand,
        TimeTest::Within(duration) => time <= occurred_at.saturating_add(duration),
    }
}
