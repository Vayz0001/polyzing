//! The compiled set of a tenant's active mutes that route policy consults (A §6.1, §7.1).
//!
//! A mute never stops a fire: route policy gives a route it covers `muted` while the alert is
//! below the mute's `spare_at`, so the alert exists, other routes deliver, and SSE and pull
//! keep receiving.
//!
//! An alert's subjects come from its envelope when it fires ([`AlertSubjects::of`]) and from its
//! stored facts afterwards ([`FactSubjects`]): the engine's corrections and the digest closer's
//! re-check both read them that way, so they select the same alerts.

use crate::clock::UtcMillis;
use crate::destination::DestinationClass;
use crate::event::envelope::{Envelope, SourceKind, SourceRef};
use crate::event::kinds::{EventKind, Tag};
use crate::ids::{ConditionId, DestinationId, MuteId, RuleId, SourceId, Wallet};
use crate::money::{Usdc, parse_strict};
use crate::rules::ast::{Label, MuteBody, MuteSubject, MuteTarget};
use crate::rules::eval::{condition_of, market_of, wallet_of};
use crate::severity::Severity;
use serde_json::{Map, Value};

/// What mutes can select in one alert: its rule and the rule's labels, the wallet, market and
/// market tags of its fact, its source, and the notional of a trade (A §6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlertSubjects<'a> {
    /// The alert's rule.
    pub rule: RuleId,
    /// The rule's labels.
    pub labels: &'a [Label],
    /// The trading or followed wallet, or a connector event's `subject.wallet`.
    pub wallet: Option<Wallet>,
    /// The market condition, resolved or not, combos included.
    pub market: Option<ConditionId>,
    /// The resolved market's tags; none when the market is unresolved.
    pub tags: &'a [Tag],
    /// The connector source.
    pub source: Option<SourceId>,
    /// The kind of source the fact came from.
    pub source_kind: SourceKind,
    /// A trade's notional; `below_usd` mutes never cover an alert without one.
    pub notional: Option<Usdc>,
}

impl<'a> AlertSubjects<'a> {
    /// The subjects of an alert of rule `rule`, labelled `labels`, on `event`.
    #[must_use]
    pub fn of(rule: RuleId, labels: &'a [Label], event: &'a Envelope) -> Self {
        Self {
            rule,
            labels,
            wallet: wallet_of(event),
            market: condition_of(event),
            tags: market_of(event).map_or(&[], |market| market.tags.as_slice()),
            source: match &event.source {
                SourceRef::Connector(source) => Some(*source),
                _ => None,
            },
            source_kind: event.source.kind(),
            notional: match &event.kind {
                EventKind::TradeLeg(leg) => Some(leg.notional),
                _ => None,
            },
        }
    }
}

/// What mutes can select in an alert, read from its stored facts (A §6.1, §7.5): the wallet,
/// market, market tags, connector source and trade notional it was raised with. A fact that is
/// absent, null or does not parse selects nothing. The rule, its labels and the source kind are
/// not facts: [`FactSubjects::subjects`] takes them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FactSubjects {
    wallet: Option<Wallet>,
    market: Option<ConditionId>,
    tags: Vec<Tag>,
    source: Option<SourceId>,
    notional: Option<Usdc>,
}

impl FactSubjects {
    /// The subjects `facts` name: `wallet`, `market`, `market_tags`, `source` and
    /// `notional_usd`.
    #[must_use]
    pub fn of(facts: &Map<String, Value>) -> Self {
        let text = |key: &str| facts.get(key).and_then(Value::as_str);
        Self {
            wallet: text("wallet").and_then(|wallet| wallet.parse().ok()),
            market: text("market").and_then(|market| market.parse().ok()),
            tags: facts
                .get("market_tags")
                .and_then(Value::as_array)
                .map(|tags| {
                    tags.iter()
                        .filter_map(|tag| tag.as_str()?.parse().ok())
                        .collect()
                })
                .unwrap_or_default(),
            source: text("source").and_then(|source| source.parse().ok()),
            notional: text("notional_usd").and_then(|notional| parse_strict(notional).ok()),
        }
    }

    /// The connector source the facts name, if any.
    #[must_use]
    pub const fn source(&self) -> Option<SourceId> {
        self.source
    }

    /// The subjects of an alert of rule `rule`, labelled `labels`, from a source of kind
    /// `source_kind`, with these facts.
    #[must_use]
    pub fn subjects<'a>(
        &'a self,
        rule: RuleId,
        labels: &'a [Label],
        source_kind: SourceKind,
    ) -> AlertSubjects<'a> {
        AlertSubjects {
            rule,
            labels,
            wallet: self.wallet,
            market: self.market,
            tags: &self.tags,
            source: self.source,
            source_kind,
            notional: self.notional,
        }
    }
}

/// A tenant's mutes at one config revision, expired ones included: expiry is compared with the
/// batch time on each decision.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MuteSet {
    /// By id, so the lowest id is reported when several mutes cover a route.
    mutes: Vec<(MuteId, MuteBody)>,
}

impl MuteSet {
    /// The set of `mutes`.
    #[must_use]
    pub fn new(mut mutes: Vec<(MuteId, MuteBody)>) -> Self {
        mutes.sort_unstable_by_key(|(id, _)| *id);
        Self { mutes }
    }

    /// The lowest-id mute that silences an alert of `severity` with `subjects` on the route
    /// to `destination` of class `class` at `now`: its subject matches, its target is that
    /// destination or `human` on a Human destination, it has not expired (it applies while
    /// `now` is before `expires_at`), and the alert is below its `spare_at`.
    #[must_use]
    pub fn covering(
        &self,
        subjects: &AlertSubjects<'_>,
        destination: DestinationId,
        class: DestinationClass,
        severity: Severity,
        now: UtcMillis,
    ) -> Option<MuteId> {
        self.mutes
            .iter()
            .find(|(_, mute)| {
                severity < mute.spare_at
                    && mute.expires_at.is_none_or(|end| now < end)
                    && match mute.target {
                        MuteTarget::Human => class == DestinationClass::Human,
                        MuteTarget::Destination(target) => target == destination,
                    }
                    && selects(&mute.subject, subjects)
            })
            .map(|(id, _)| *id)
    }
}

fn selects(subject: &MuteSubject, subjects: &AlertSubjects<'_>) -> bool {
    match subject {
        MuteSubject::Wallet(wallet) => subjects.wallet == Some(*wallet),
        MuteSubject::Market(market) => subjects.market == Some(*market),
        MuteSubject::Rule(rule) => subjects.rule == *rule,
        MuteSubject::Tag(tag) => subjects.tags.contains(tag),
        MuteSubject::Label(label) => subjects.labels.contains(label),
        MuteSubject::Source(source) => subjects.source == Some(*source),
        MuteSubject::SourceKind(kind) => subjects.source_kind == *kind,
        MuteSubject::BelowUsd(floor) => subjects.notional.is_some_and(|notional| notional < *floor),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mute_subjects_come_from_the_alerts_facts() {
        let facts = serde_json::json!({
            "wallet": "0x1111111111111111111111111111111111111111",
            "market": format!("0x{}", "cc".repeat(32)),
            "market_tags": ["weather", 7, "europe"],
            "source": null,
            "notional_usd": "60000.000000",
        });
        let facts = FactSubjects::of(facts.as_object().unwrap());
        let rule = RuleId::from_uuid(uuid::Uuid::from_u128(7));
        let labels: Vec<Label> = vec!["whales".parse().unwrap()];
        let subjects = facts.subjects(rule, &labels, SourceKind::Chain);
        assert_eq!(
            subjects.wallet,
            "0x1111111111111111111111111111111111111111".parse().ok()
        );
        assert_eq!(subjects.market, Some(ConditionId::from_bytes([0xcc; 32])));
        let tags: Vec<&str> = subjects.tags.iter().map(Tag::as_str).collect();
        assert_eq!(tags, ["weather", "europe"]);
        assert_eq!(subjects.source, None);
        assert_eq!(subjects.notional, Usdc::from_micros(60_000_000_000));
        assert_eq!(subjects.rule, rule);
        assert_eq!(subjects.labels, labels.as_slice());
        assert_eq!(subjects.source_kind, SourceKind::Chain);
        let empty = FactSubjects::of(&Map::new());
        assert_eq!(empty, FactSubjects::default());
        let bad = serde_json::json!({"wallet": "not a wallet", "notional_usd": "1e5", "source": 3});
        let bad = FactSubjects::of(bad.as_object().unwrap());
        assert_eq!(bad, FactSubjects::default());
    }

    #[test]
    fn a_connector_source_in_the_facts_is_selected() {
        let source = SourceId::from_uuid(uuid::Uuid::from_u128(9));
        let facts = serde_json::json!({"source": source.to_string()});
        let facts = FactSubjects::of(facts.as_object().unwrap());
        assert_eq!(facts.source(), Some(source));
        let subjects = facts.subjects(
            RuleId::from_uuid(uuid::Uuid::from_u128(1)),
            &[],
            SourceKind::Connector,
        );
        assert!(selects(&MuteSubject::Source(source), &subjects));
        assert!(selects(
            &MuteSubject::SourceKind(SourceKind::Connector),
            &subjects
        ));
        assert!(!selects(
            &MuteSubject::SourceKind(SourceKind::System),
            &subjects
        ));
    }
}
