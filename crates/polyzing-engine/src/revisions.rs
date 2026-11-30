//! Revisions of seen facts: no-op, `updated` (incl. `matches: false`), reinstatement after a
//! retraction, finality-only changes (A §6.7 Revisions), and the other corrections: retractions,
//! and detector clears with incident numbers (A §3.6, §6.4).
//!
//! Alerts are found by fact key, never through current candidates, so a revision below every
//! threshold still reaches them. A correction goes to the destinations its firing's rows name
//! (A §7.1), each by the rule's current route there.

use polyzing_core::event::alert::{AlertTransition, TransitionKind, transition_id};
use polyzing_core::event::envelope::{Envelope, Finality, SourceKind};
use polyzing_core::event::fact::{ContentHash, FactKey};
use polyzing_core::event::kinds::{Edge, RetractReason, SignalEdge};
use polyzing_core::ids::{EventId, RuleVersion};
use polyzing_core::rules::ast::OnUnknown;
use polyzing_core::rules::catalog::facts;
use polyzing_core::rules::compile::CompiledRoute;
use polyzing_core::rules::eval::{eval_where, severity};
use polyzing_core::rules::firing::Matched;
use polyzing_core::rules::mute::AlertSubjects;
use polyzing_core::rules::policy::{FiringRow, correction_targets, route_for};
use polyzing_core::severity::Severity;
use polyzing_store::alerts::{AlertMatch, AlertState, NewTransition};
use polyzing_store::batch::BatchItem;
use polyzing_store::outbox::DeliveryStatus;
use polyzing_store::seen::{SeenChange, SeenFactWrite};
use serde_json::{Map, Value};
use tracing::warn;

use crate::batch::{OpenSignal, Planner, Row};

/// What mutes read for a correction: the event it reflects, or only the kind of source its fact
/// came from when there is no event at hand.
#[derive(Clone, Copy)]
pub(crate) enum About<'e> {
    Event(&'e Envelope),
    Source(SourceKind),
}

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
    /// finality change for a confirmation, `updated` for a new revision or a reinstatement.
    pub(crate) fn revise(&mut self, alert: &AlertMatch, envelope: &Envelope, hash: ContentHash) {
        let reinstated = alert.state == AlertState::Retracted;
        if alert.state == AlertState::Cleared {
            return;
        }
        if !reinstated && alert.content_hash == hash {
            if alert.finality != envelope.finality {
                self.push(BatchItem::AlertFinality(
                    polyzing_store::alerts::AlertFinalityChange {
                        tenant: alert.tenant,
                        alert: alert.id,
                        finality: envelope.finality,
                    },
                ));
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
            About::Event(envelope),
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
    fn correct(&mut self, alert: &AlertMatch, about: About<'_>, correction: Correction) {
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
        let tenants = self.tenants;
        let rule = tenants
            .get(&alert.tenant)
            .and_then(|installed| installed.rule(alert.rule))
            .map(|(_, rule)| rule);
        // A rule no longer installed has no routes to resolve formats with: its corrections
        // reach the inbox, SSE and pull only.
        let deliveries = match rule {
            Some(rule) => {
                let routes: &[CompiledRoute] = &rule.rule.routes;
                let rows: Vec<FiringRow> = alert
                    .firing
                    .deliveries
                    .iter()
                    .map(|row| FiringRow {
                        destination: row.destination,
                        digest: row.digest,
                        notify_clear: route_for(routes, row.destination, alert.firing.severity)
                            .is_none_or(|route| route.notify_clear),
                    })
                    .collect();
                let targets = correction_targets(routes, &rows, transition.severity);
                let subjects = match about {
                    About::Event(envelope) => {
                        AlertSubjects::of(rule.id, &rule.rule.labels, envelope)
                    }
                    About::Source(source_kind) => AlertSubjects {
                        rule: rule.id,
                        labels: &rule.rule.labels,
                        wallet: None,
                        market: None,
                        tags: &[],
                        source: None,
                        source_kind,
                        notional: None,
                    },
                };
                self.deliveries(
                    alert.tenant,
                    rule.rule.trigger.kind(),
                    &targets,
                    &transition,
                    &subjects,
                )
            }
            None => Vec::new(),
        };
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
                About::Event(envelope),
                Correction::of(&alert, TransitionKind::Retracted, facts),
            );
        }
    }

    /// A detector edge (A §3.6, §6.4). A crossing while the group's alert is open belongs to a
    /// newer incident whose clear was coalesced away: the open alert clears as `coalesced`
    /// first. A clear closes the open alert; a clear with none open, or for an older incident,
    /// is dropped and counted.
    pub(crate) fn edge(&mut self, edge: &SignalEdge, envelope: &Envelope, hash: ContentHash) {
        let Some(with_alert) = self.sight(envelope, hash) else {
            return;
        };
        let tenants = self.tenants;
        let Some(tenant) = tenants
            .iter()
            .find(|(_, installed)| installed.has_rule(edge.rule_id))
            .map(|(tenant, _)| *tenant)
        else {
            return;
        };
        let key = (edge.rule_id, edge.group.clone());
        let open = match self.signals.get(&key) {
            Some(open) => open.clone(),
            None => self.base_signals.get(&key).cloned(),
        };
        match (edge.edge, open) {
            (Edge::Crossed, Some(open)) if edge.incident <= open.incident => {
                metrics::counter!("signal_edge_stale_total").increment(1);
            }
            (Edge::Crossed, open) => {
                if let Some(open) = open {
                    let mut facts = open.facts.clone();
                    facts.insert("edge".to_owned(), Edge::Cleared.as_str().into());
                    facts.insert("clear_reason".to_owned(), "coalesced".into());
                    self.clear_signal(&open, envelope, facts);
                    self.signals.insert(key, None);
                }
                self.evaluate(tenant, envelope, hash, Row::Public, &with_alert);
            }
            (Edge::Cleared, Some(open)) if open.incident <= edge.incident => {
                match facts(envelope) {
                    Ok(facts) => self.clear_signal(&open, envelope, facts),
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

    /// Clears the open detector alert `open` names.
    fn clear_signal(&mut self, open: &OpenSignal, envelope: &Envelope, facts: Map<String, Value>) {
        let alert = self
            .lookups
            .alerts(&open.fact_key)
            .into_iter()
            .find(|alert| alert.tenant == open.tenant && alert.state == AlertState::Open);
        match alert {
            Some(alert) => {
                self.correct(
                    &alert,
                    About::Event(envelope),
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
            About::Source(SourceKind::Clob),
            Correction::of(alert, TransitionKind::Cleared, facts),
        );
    }
}
