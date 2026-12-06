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
//! of an older sighting never downgrades it. A chain trade leg that confirms the Data API's
//! provisional leg with the same trade is a confirmation too, though its content hash differs in
//! block, block hash and exchange (decision D4); it gives the alert the chain's finality, pending
//! included. A retracted alert seen again is reinstated, and a retraction is always explicit.

use polyzing_core::event::alert::{AlertTransition, TransitionKind, transition_id};
use polyzing_core::event::envelope::{Envelope, Finality, SourceKind};
use polyzing_core::event::fact::{ContentHash, FactKey};
use polyzing_core::event::kinds::{Edge, RetractReason, SignalEdge};
use polyzing_core::ids::{EventId, RuleVersion};
use polyzing_core::rules::ast::{Label, OnUnknown};
use polyzing_core::rules::catalog::{TriggerKind, facts};
use polyzing_core::rules::compile::CompiledRoute;
use polyzing_core::rules::eval::{eval_where, severity};
use polyzing_core::rules::firing::Matched;
use polyzing_core::rules::mute::FactSubjects;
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
                self.set_finality(alert, envelope.finality);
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
        let event = self.event_row(envelope, hash, Row::Public);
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

    /// Brings an open alert in line with a chain trade leg that confirms the sighting it reflects
    /// (`Lookups::confirms`): when the leg's revision and trade are the alert's, only its finality
    /// changes, to the chain's ([`chain_confirms`]), with no transition and no delivery. Returns
    /// whether that was all it needed; otherwise the leg revises it.
    pub(crate) fn confirm(
        &mut self,
        alert: &AlertMatch,
        envelope: &Envelope,
        hash: ContentHash,
    ) -> bool {
        if alert.state != AlertState::Open
            || alert.fact_revision != envelope.revision
            || alert.content_hash == hash
        {
            return false;
        }
        // A leg whose facts cannot be made is left to `revise`, which reports it.
        let same = facts(envelope).is_ok_and(|facts| same_trade(&alert.latest_facts, &facts));
        if same && chain_confirms(alert.finality, envelope.finality) {
            self.set_finality(alert, envelope.finality);
        }
        same
    }

    /// Gives an alert `finality`, without a transition.
    fn set_finality(&mut self, alert: &AlertMatch, finality: Finality) {
        self.push(BatchItem::AlertFinality(AlertFinalityChange {
            tenant: alert.tenant,
            alert: alert.id,
            finality,
        }));
        self.lookups.record_alert(AlertMatch {
            finality,
            ..alert.clone()
        });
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
        let facts = FactSubjects::of(&transition.facts);
        let deliveries = self.deliveries(
            alert.tenant,
            kind,
            &targets,
            &transition,
            &facts.subjects(alert.rule, labels, source_kind),
        );
        self.lookups.record_alert(AlertMatch {
            rule_version: transition.rule_version,
            fact_revision: correction.fact_revision,
            content_hash: correction.content_hash,
            finality: correction.finality,
            severity: transition.severity,
            state: AlertState::after(transition.kind),
            last_n: n,
            latest_facts: transition.facts.clone(),
            ..alert.clone()
        });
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
            let mut facts = alert.latest_facts.clone();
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
    pub(crate) fn restart_clear(&mut self, alert: &AlertMatch) {
        let mut facts = alert.latest_facts.clone();
        facts.insert("edge".to_owned(), Edge::Cleared.as_str().into());
        facts.insert("clear_reason".to_owned(), "restart".into());
        self.correct(
            alert,
            SourceKind::Clob,
            Correction::of(alert, TransitionKind::Cleared, facts),
        );
    }
}

/// Facts that never tell two sightings of a trade apart: `block`, where the chain put the leg,
/// which the Data API reports otherwise, and `matches`, which an `updated` transition adds.
const NOT_TRADE: [&str; 2] = ["block", "matches"];

/// Whether an alert's latest facts and a sighting's facts describe the same trade: every fact
/// but [`NOT_TRADE`] is equal (wallet, role, side, token, price, size, notional, fills, tx and
/// the market's). The leg's chain metadata is left out on purpose: protocol, exchange, block,
/// block hash and the market's protocol tell where and how the chain recorded the trade, not
/// what was traded, and the Data API reports them otherwise or not at all. Only `block` is a
/// trade fact; the rest never reach the facts.
fn same_trade(alert: &Map<String, Value>, sighting: &Map<String, Value>) -> bool {
    let traded = |facts: &Map<String, Value>| {
        facts
            .iter()
            .filter(|(key, _)| !NOT_TRADE.contains(&key.as_str()))
            .count()
    };
    traded(alert) == traded(sighting)
        && sighting
            .iter()
            .filter(|(key, _)| !NOT_TRADE.contains(&key.as_str()))
            .all(|(key, value)| alert.get(key) == Some(value))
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

/// Whether a chain leg that confirms an alert changes its finality: forward as [`advances`]
/// goes, and also from the Data API's provisional to the chain's pending, since the chain has the
/// leg now. Final never changes.
const fn chain_confirms(from: Finality, to: Finality) -> bool {
    advances(from, to) || matches!((from, to), (Finality::Provisional, Finality::Pending))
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
    fn a_chain_confirmation_moves_a_provisional_alert_to_the_chains_finality() {
        use Finality::{Final, NotApplicable, Pending, Provisional};
        let moves = [
            (Pending, Provisional),
            (Pending, Final),
            (Provisional, Pending),
            (Provisional, Final),
        ];
        let all = [Pending, Provisional, Final, NotApplicable];
        for from in all {
            for to in all {
                let expected = moves.contains(&(from, to));
                assert_eq!(chain_confirms(from, to), expected, "{from:?} to {to:?}");
            }
        }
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

    #[test]
    fn a_trade_is_the_same_whatever_its_block_and_match() {
        let facts = |value: serde_json::Value| value.as_object().unwrap().clone();
        let fired = facts(serde_json::json!({"size": "1", "notional_usd": "2", "block": 100}));
        let same = [
            facts(serde_json::json!({"size": "1", "notional_usd": "2", "block": 123})),
            facts(serde_json::json!({"size": "1", "notional_usd": "2", "block": 100})),
        ];
        for sighting in &same {
            assert!(same_trade(&fired, sighting), "{sighting:?}");
        }
        let updated = facts(
            serde_json::json!({"size": "1", "notional_usd": "2", "block": 100, "matches": false}),
        );
        assert!(same_trade(&updated, &same[0]));
        let other = [
            facts(serde_json::json!({"size": "1", "notional_usd": "3", "block": 100})),
            facts(serde_json::json!({"size": "1", "block": 100})),
            facts(serde_json::json!({"size": "1", "notional_usd": "2", "fills": 2})),
            facts(serde_json::json!({})),
        ];
        for sighting in &other {
            assert!(!same_trade(&fired, sighting), "{sighting:?}");
            assert!(!same_trade(sighting, &fired), "{sighting:?}");
        }
    }
}
