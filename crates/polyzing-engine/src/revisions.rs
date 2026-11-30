//! Revisions of seen facts: no-op, `updated` (incl. `matches: false`), reinstatement after a
//! retraction, finality-only changes (A §6.7 Revisions), and the other corrections: retractions,
//! and detector clears with incident numbers (A §3.6, §6.4).
//!
//! Alerts are found by fact key, never through current candidates, so a revision below every
//! threshold still reaches them. A correction is built from its alert's stored firing (A §7.1):
//! it goes to the destinations the firing's rows name, a `cleared` one only where the route the
//! firing went by sends clears, by the version that fired, whatever the rule is now (edited,
//! paused or deleted). The rule's current route there, the destination as it is now, mutes and
//! quiet hours then decide each row. Mutes match the alert's own subjects, read from its facts.
//!
//! A confirmation only moves an alert's finality forward (pending, provisional, final): a replay
//! of an older sighting never downgrades it. A retracted alert seen again is reinstated, and a
//! retraction is always explicit.

use polyzing_core::event::alert::{AlertTransition, TransitionKind, transition_id};
use polyzing_core::event::envelope::{Envelope, Finality, SourceKind};
use polyzing_core::event::fact::{ContentHash, FactKey};
use polyzing_core::event::kinds::{Edge, RetractReason, SignalEdge, Tag};
use polyzing_core::ids::{ConditionId, EventId, RuleVersion, SourceId, Wallet};
use polyzing_core::money::{Usdc, parse_strict};
use polyzing_core::rules::ast::{Label, OnUnknown};
use polyzing_core::rules::catalog::{TriggerKind, facts};
use polyzing_core::rules::compile::CompiledRoute;
use polyzing_core::rules::eval::{eval_where, severity};
use polyzing_core::rules::firing::Matched;
use polyzing_core::rules::mute::AlertSubjects;
use polyzing_core::rules::policy::{FiringRow, correction_targets, route_for};
use polyzing_core::severity::Severity;
use polyzing_store::alerts::{AlertFinalityChange, AlertMatch, AlertState, NewTransition};
use polyzing_store::batch::BatchItem;
use polyzing_store::outbox::DeliveryStatus;
use polyzing_store::seen::{SeenChange, SeenFactWrite};
use serde_json::{Map, Value};
use tracing::warn;

use crate::batch::{OpenSignal, Planner, Row};
use crate::dedup::SignalKey;

/// A later transition of an alert.
pub(crate) struct Correction {
    kind: TransitionKind,
    severity: Severity,
    rule_version: RuleVersion,
    facts: Map<String, Value>,
    fact_revision: u16,
    content_hash: ContentHash,
    finality: Finality,
    event: Option<EventId>,
}

impl Correction {
    /// A correction that leaves the alert's fact as it is: a clear or a retraction.
    fn of(alert: &AlertMatch, kind: TransitionKind, facts: Map<String, Value>) -> Self {
        Self {
            kind,
            severity: alert.severity,
            rule_version: alert.rule_version,
            facts,
            fact_revision: alert.fact_revision,
            content_hash: alert.content_hash,
            finality: alert.finality,
            event: None,
        }
    }
}

impl Planner<'_> {
    /// Brings one alert in line with a sighting of its fact: nothing for the same content, a
    /// forward finality change for a confirmation, `updated` for a new revision or a
    /// reinstatement.
    pub(crate) fn revise(&mut self, alert: &AlertMatch, envelope: &Envelope, hash: ContentHash) {
        let reinstated = alert.state == AlertState::Retracted;
        if alert.state == AlertState::Cleared {
            return;
        }
        if !reinstated && alert.content_hash == hash {
            if advances(alert.finality, envelope.finality) {
                self.push(BatchItem::AlertFinality(AlertFinalityChange {
                    tenant: alert.tenant,
                    alert: alert.id,
                    finality: envelope.finality,
                }));
                let facts = self.lookups.latest_facts(alert.id).unwrap_or_default();
                self.lookups.record_alert(
                    AlertMatch {
                        finality: envelope.finality,
                        ..alert.clone()
                    },
                    &facts,
                );
            }
            return;
        }
        if !reinstated && envelope.revision < alert.fact_revision {
            return;
        }
        let mut facts = match facts(envelope) {
            Ok(facts) => facts,
            Err(error) => {
                warn!(fact = %envelope.fact_key, %error, "a revision's facts could not be made");
                return;
            }
        };
        // Severity and match under the rule's installed version; a rule no longer installed
        // keeps the alert's severity and no longer matches.
        let tenants = self.tenants;
        let installed = tenants.get(&alert.tenant);
        let current = installed.and_then(|installed| {
            installed
                .rule(alert.rule)
                .map(|(slot, rule)| (installed, slot, rule))
        });
        let (level, version, matches) = match current {
            Some((installed, slot, rule)) => {
                let matched = Matched::of(eval_where(&rule.rule, envelope));
                let matches = installed.set.matches(slot, envelope)
                    && matched.is_some_and(|matched| {
                        matched == Matched::True || rule.rule.on_unknown == OnUnknown::Fire
                    });
                (
                    severity(&rule.rule.severity, envelope),
                    rule.version,
                    matches,
                )
            }
            None => (alert.severity, alert.rule_version, false),
        };
        facts.insert("matches".to_owned(), matches.into());
        let event = self.event_row(envelope, Row::Public);
        self.correct(
            alert,
            envelope.source.kind(),
            Correction {
                kind: TransitionKind::Updated,
                severity: level,
                rule_version: version,
                facts,
                fact_revision: envelope.revision,
                content_hash: hash,
                finality: envelope.finality,
                event,
            },
        );
    }

    /// Commits a later transition of `alert` with delivery rows to its firing's destinations.
    /// `source_kind` is the kind of source the alert's fact came from, for mutes.
    fn correct(&mut self, alert: &AlertMatch, source_kind: SourceKind, correction: Correction) {
        let Some(n) = alert.last_n.checked_add(1) else {
            warn!(alert = %alert.id, "an alert has no transition number left");
            return;
        };
        // No receiver saw the firing, nor will: the correction names what it corrects (A §7.2).
        // A pending or digested firing still goes out first, since the outbox sends one
        // alert's transitions to a destination in order.
        let unsent = alert.firing.deliveries.iter().all(|row| {
            matches!(
                row.status,
                DeliveryStatus::Filtered
                    | DeliveryStatus::Skipped(_)
                    | DeliveryStatus::Muted(_)
                    | DeliveryStatus::QuietSkipped
                    | DeliveryStatus::Failed(_)
                    | DeliveryStatus::Expired
            )
        });
        let transition = AlertTransition {
            alert_id: alert.id,
            id: transition_id(alert.id, n),
            n,
            kind: correction.kind,
            at: self.now,
            rule_id: alert.rule,
            rule_version: correction.rule_version,
            severity: correction.severity,
            facts: correction.facts,
            corrects: unsent.then(|| transition_id(alert.id, alert.last_n)),
        };
        let (tenants, versions) = (self.tenants, self.versions);
        let current = tenants
            .get(&alert.tenant)
            .and_then(|installed| installed.rule(alert.rule))
            .map(|(_, rule)| rule);
        let fired_by = versions.get(&(alert.rule, alert.firing.rule_version));
        let firing_routes: &[CompiledRoute] = fired_by.map_or(&[], |info| &info.routes);
        let rows: Vec<FiringRow> = alert
            .firing
            .deliveries
            .iter()
            .map(|row| FiringRow {
                destination: row.destination,
                digest: row.digest,
                notify_clear: route_for(firing_routes, row.destination, alert.firing.severity)
                    .is_none_or(|route| route.notify_clear),
            })
            .collect();
        let current_routes: &[CompiledRoute] = current.map_or(&[], |rule| &rule.rule.routes);
        let targets = correction_targets(current_routes, &rows, transition.severity);
        let kind = fired_by
            .map(|info| info.kind)
            .or_else(|| current.map(|rule| rule.rule.trigger.kind()))
            .unwrap_or_else(|| trigger_kind_of(&alert.fact_key, &transition.facts));
        let labels: &[Label] = current
            .map(|rule| rule.rule.labels.as_slice())
            .or_else(|| fired_by.map(|info| info.labels.as_slice()))
            .unwrap_or_default();
        let subjects = FactSubjects::of(&transition.facts);
        let deliveries = self.deliveries(
            alert.tenant,
            kind,
            &targets,
            &transition,
            &subjects.of_alert(alert, labels, source_kind),
        );
        self.lookups.record_alert(
            AlertMatch {
                rule_version: transition.rule_version,
                fact_revision: correction.fact_revision,
                content_hash: correction.content_hash,
                finality: correction.finality,
                severity: transition.severity,
                state: AlertState::after(transition.kind),
                last_n: n,
                ..alert.clone()
            },
            &transition.facts,
        );
        self.push(BatchItem::Transition(NewTransition {
            tenant: alert.tenant,
            fact_revision: correction.fact_revision,
            content_hash: correction.content_hash,
            finality: correction.finality,
            transition,
            event: correction.event,
            deliveries,
        }));
    }

    /// A retraction: `retracted` for every alert on the fact, which keeps the facts of what it
    /// retracts, and the seen fact marked retracted.
    pub(crate) fn retraction(&mut self, of: &FactKey, reason: RetractReason, envelope: &Envelope) {
        self.push(BatchItem::SeenFact(SeenFactWrite {
            fact_key: of.clone(),
            at: self.now,
            change: SeenChange::Retract,
        }));
        self.lookups.retract(of);
        for alert in self.lookups.alerts(of) {
            if alert.state == AlertState::Retracted {
                continue;
            }
            let Some(mut facts) = self.lookups.latest_facts(alert.id) else {
                warn!(alert = %alert.id, "a retracted alert's facts were not found; it stays");
                continue;
            };
            facts.insert("retract_reason".to_owned(), reason.as_str().into());
            self.correct(
                &alert,
                envelope.source.kind(),
                Correction::of(&alert, TransitionKind::Retracted, facts),
            );
        }
    }

    /// A detector edge (A §3.6, §6.4). An edge of a rule version no longer installed is refused
    /// before it changes anything. A crossing while the group's alert is open belongs to a newer
    /// incident whose clear was coalesced away: the open alert clears as `coalesced` first. A
    /// clear closes the open alert; a clear with none open, or for an older incident, is dropped
    /// and counted. Incidents count per rule version, so an alert still open from an older
    /// version is retired as `superseded` instead of compared.
    pub(crate) fn edge(&mut self, edge: &SignalEdge, envelope: &Envelope, hash: ContentHash) {
        let tenants = self.tenants;
        let owner = tenants.iter().find_map(|(tenant, installed)| {
            installed
                .rule(edge.rule_id)
                .map(|(_, rule)| (*tenant, rule.version))
        });
        let Some((tenant, version)) = owner else {
            return;
        };
        if version != edge.rule_version {
            metrics::counter!("signal_edge_stale_total").increment(1);
            return;
        }
        let Some(with_alert) = self.sight(envelope, hash) else {
            return;
        };
        let key = (edge.rule_id, edge.group.clone());
        let mut open = self.open_signal(&key);
        if open
            .as_ref()
            .is_some_and(|open| open.rule_version != edge.rule_version)
        {
            self.retire(&key);
            open = None;
        }
        match (edge.edge, open) {
            (Edge::Crossed, Some(open)) if edge.incident <= open.incident => {
                metrics::counter!("signal_edge_stale_total").increment(1);
            }
            (Edge::Crossed, open) => {
                if let Some(open) = open {
                    let mut facts = open.facts.clone();
                    facts.insert("edge".to_owned(), Edge::Cleared.as_str().into());
                    facts.insert("clear_reason".to_owned(), "coalesced".into());
                    self.clear_signal(&open, SourceKind::Clob, facts);
                    self.signals.insert(key, None);
                }
                self.evaluate(tenant, envelope, hash, Row::Public, &with_alert);
            }
            (Edge::Cleared, Some(open)) if open.incident <= edge.incident => {
                match facts(envelope) {
                    Ok(facts) => self.clear_signal(&open, SourceKind::Clob, facts),
                    Err(error) => {
                        warn!(fact = %envelope.fact_key, %error, "a clear's facts could not be made");
                        return;
                    }
                }
                self.signals.insert(key, None);
            }
            (Edge::Cleared, _) => {
                metrics::counter!("signal_clear_dropped_total").increment(1);
            }
        }
    }

    /// The group's open detector incident, as the batch has left it so far.
    fn open_signal(&self, key: &SignalKey) -> Option<OpenSignal> {
        match self.signals.get(key) {
            Some(open) => open.clone(),
            None => self.base_signals.get(key).cloned(),
        }
    }

    /// Clears the open incident of a rule version no longer installed, as `superseded`.
    pub(crate) fn retire(&mut self, key: &SignalKey) {
        let Some(open) = self.open_signal(key) else {
            return;
        };
        let mut facts = open.facts.clone();
        facts.insert("edge".to_owned(), Edge::Cleared.as_str().into());
        facts.insert("clear_reason".to_owned(), "superseded".into());
        self.clear_signal(&open, SourceKind::Clob, facts);
        self.signals.insert(key.clone(), None);
    }

    /// Clears the open detector alert `open` names.
    fn clear_signal(
        &mut self,
        open: &OpenSignal,
        source_kind: SourceKind,
        facts: Map<String, Value>,
    ) {
        let alert = self
            .lookups
            .alerts(&open.fact_key)
            .into_iter()
            .find(|alert| alert.tenant == open.tenant && alert.state == AlertState::Open);
        match alert {
            Some(alert) => {
                self.correct(
                    &alert,
                    source_kind,
                    Correction::of(&alert, TransitionKind::Cleared, facts),
                );
            }
            None => warn!(fact = %open.fact_key, "an open detector alert was not found"),
        }
    }

    /// Clears a detector alert left open by the previous run, with reason `restart` (A §6.4).
    pub(crate) fn restart_clear(&mut self, alert: &AlertMatch, mut facts: Map<String, Value>) {
        facts.insert("edge".to_owned(), Edge::Cleared.as_str().into());
        facts.insert("clear_reason".to_owned(), "restart".into());
        self.correct(
            alert,
            SourceKind::Clob,
            Correction::of(alert, TransitionKind::Cleared, facts),
        );
    }
}

/// Whether a confirmation moves finality forward: pending, then provisional, then final. Facts
/// without finality never change.
const fn advances(from: Finality, to: Finality) -> bool {
    const fn rank(finality: Finality) -> Option<u8> {
        match finality {
            Finality::Pending => Some(0),
            Finality::Provisional => Some(1),
            Finality::Final => Some(2),
            Finality::NotApplicable => None,
        }
    }
    matches!((rank(from), rank(to)), (Some(from), Some(to)) if to > from)
}

/// What mutes can select in an alert, read from its facts (A §6.1): the wallet, market, market
/// tags, connector source and trade notional it was raised with. A fact that is absent, null or
/// does not parse selects nothing.
struct FactSubjects {
    wallet: Option<Wallet>,
    market: Option<ConditionId>,
    tags: Vec<Tag>,
    source: Option<SourceId>,
    notional: Option<Usdc>,
}

impl FactSubjects {
    fn of(facts: &Map<String, Value>) -> Self {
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

    fn of_alert<'a>(
        &'a self,
        alert: &AlertMatch,
        labels: &'a [Label],
        source_kind: SourceKind,
    ) -> AlertSubjects<'a> {
        AlertSubjects {
            rule: alert.rule,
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

/// The trigger kind an alert's facts were made for, when no version of its rule is known any
/// more (a rule deleted before a restart): from its fact key, and for detector and tenant events
/// from the keys its facts carry.
fn trigger_kind_of(fact_key: &FactKey, facts: &Map<String, Value>) -> TriggerKind {
    let key = fact_key.as_str();
    if key.starts_with("leg:") {
        TriggerKind::Trade
    } else if key.starts_with("pos:") {
        TriggerKind::PositionChanged
    } else if key.starts_with("sig:") {
        if facts.contains_key("depth_usd") {
            TriggerKind::BookDepthChange
        } else {
            TriggerKind::BookPriceMove
        }
    } else if key.starts_with("mkt:") {
        if key.contains(":listed:") {
            TriggerKind::MarketCreated
        } else {
            TriggerKind::MarketResolution
        }
    } else if facts.contains_key("source") {
        TriggerKind::Connector
    } else {
        TriggerKind::System
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finality_only_moves_forward() {
        use Finality::{Final, NotApplicable, Pending, Provisional};
        let forward = [
            (Pending, Provisional),
            (Pending, Final),
            (Provisional, Final),
        ];
        for (from, to) in forward {
            assert!(advances(from, to), "{from:?} to {to:?}");
        }
        let all = [Pending, Provisional, Final, NotApplicable];
        for from in all {
            for to in all {
                if !forward.contains(&(from, to)) {
                    assert!(!advances(from, to), "{from:?} to {to:?}");
                }
            }
        }
    }

    #[test]
    fn mute_subjects_come_from_the_alerts_facts() {
        let facts = serde_json::json!({
            "wallet": "0x1111111111111111111111111111111111111111",
            "market": format!("0x{}", "cc".repeat(32)),
            "market_tags": ["weather", 7, "europe"],
            "source": null,
            "notional_usd": "60000.000000",
        });
        let subjects = FactSubjects::of(facts.as_object().unwrap());
        assert_eq!(
            subjects.wallet,
            "0x1111111111111111111111111111111111111111".parse().ok()
        );
        assert_eq!(subjects.market, Some(ConditionId::from_bytes([0xcc; 32])));
        let tags: Vec<&str> = subjects.tags.iter().map(Tag::as_str).collect();
        assert_eq!(tags, ["weather", "europe"]);
        assert_eq!(subjects.source, None);
        assert_eq!(subjects.notional, Usdc::from_micros(60_000_000_000));
        let empty = FactSubjects::of(&Map::new());
        assert!(empty.wallet.is_none() && empty.market.is_none() && empty.tags.is_empty());
        let bad = serde_json::json!({"wallet": "not a wallet", "notional_usd": "1e5"});
        let bad = FactSubjects::of(bad.as_object().unwrap());
        assert!(bad.wallet.is_none() && bad.notional.is_none());
    }

    #[test]
    fn a_deleted_rules_trigger_kind_is_read_from_its_fact() {
        let kind = |key: &str, facts: serde_json::Value| {
            trigger_kind_of(&key.parse().unwrap(), facts.as_object().unwrap())
        };
        let none = serde_json::json!({});
        assert_eq!(kind("leg:137:0xaa", none.clone()), TriggerKind::Trade);
        assert_eq!(
            kind("pos:0x11:1:0xaa", none.clone()),
            TriggerKind::PositionChanged
        );
        assert_eq!(kind("sig:r:g:1", none.clone()), TriggerKind::BookPriceMove);
        assert_eq!(
            kind("sig:r:g:1", serde_json::json!({"depth_usd": "1"})),
            TriggerKind::BookDepthChange
        );
        assert_eq!(
            kind("mkt:0xcc:listed:0", none.clone()),
            TriggerKind::MarketCreated
        );
        assert_eq!(
            kind("mkt:0xcc:resolved:0", none.clone()),
            TriggerKind::MarketResolution
        );
        assert_eq!(
            kind("evt:evt_1", serde_json::json!({"source": "src_1"})),
            TriggerKind::Connector
        );
        assert_eq!(kind("evt:evt_1", none), TriggerKind::System);
    }
}
