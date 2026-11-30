//! System events: the built-in system rule, `system.*` alerts at `warn` and above routed to the
//! ops destination, and the flood guard's `system.flood` (A §6.5, §7.3).
//!
//! A system event reaches only its tenant's rules. It is stored as the tenant's event, so pull
//! and SSE see it, and the built-in system rule (`warn` and above) turns it into an alert whose
//! one route is the tenant's ops destination, as compiled at activation. A flood trip is such an
//! alert too, stored with origin `FloodTrip`, which `AlertStore::flood_trips_since` reads back
//! to rebuild the holds after a restart or an acknowledgement.

use std::collections::HashSet;

use polyzing_core::clock::UtcMillis;
use polyzing_core::event::envelope::{Envelope, Finality, SchemaVersion, SourceRef};
use polyzing_core::event::fact::{ContentHash, FactKey};
use polyzing_core::event::json::event_v1;
use polyzing_core::event::kinds::{EventKind, SystemEvent, SystemKind};
use polyzing_core::ids::{EventId, TenantId};
use polyzing_core::rules::catalog::facts;
use polyzing_core::rules::firing::FloodTripped;
use polyzing_core::severity::{Scope, Severity};
use polyzing_store::alerts::AlertOrigin;
use polyzing_store::batch::BatchItem;
use polyzing_store::events::{EventOrigin, NewEvent};
use serde_json::{Map, Value};
use tracing::warn;

use crate::batch::{Core, Item, NewFiring, Planner, Row};
use crate::engine::{BATCH_EVENTS, EngineError, EngineStore};

impl Planner<'_> {
    /// A tenant's own fact from the facts lane: a system event is stored as the tenant's event,
    /// then evaluated on the tenant's set only (A §6.3 step 4).
    pub(crate) fn tenant_fact(&mut self, tenant: TenantId, envelope: &Envelope, hash: ContentHash) {
        let row = match &envelope.kind {
            EventKind::System(event) => {
                let Some(id) = self.store_system_event(tenant, envelope, event.severity, hash)
                else {
                    return;
                };
                Row::Stored(Some(id))
            }
            _ => Row::Stored(None),
        };
        self.evaluate(tenant, envelope, hash, row, &HashSet::new());
    }

    /// Adds a system event to the batch; `None` when it cannot be written.
    fn store_system_event(
        &mut self,
        tenant: TenantId,
        envelope: &Envelope,
        severity: Severity,
        hash: ContentHash,
    ) -> Option<EventId> {
        let EventKind::System(event) = &envelope.kind else {
            return None;
        };
        let payload = match event_v1(envelope) {
            Ok(payload) => payload,
            Err(error) => {
                warn!(fact = %envelope.fact_key, %error, "a system event could not be written");
                return None;
            }
        };
        self.push(BatchItem::Event(NewEvent {
            id: envelope.id,
            origin: EventOrigin::System { tenant, severity },
            fact_key: envelope.fact_key.clone(),
            revision: envelope.revision,
            kind: event.kind.as_str().to_owned(),
            occurred_at: envelope.occurred_at,
            observed_at: envelope.observed_at,
            payload,
            content_hash: hash,
        }));
        Some(envelope.id)
    }

    /// Raises one `system.flood` alert for each flood-guard trip of the item just planned
    /// (A §6.5).
    pub(crate) fn raise_trips(&mut self) {
        while let Some((tenant, trip)) = self.trips.pop() {
            self.flood_alert(tenant, trip);
        }
    }

    fn flood_alert(&mut self, tenant: TenantId, trip: FloodTripped) {
        let tenants = self.tenants;
        let rule = tenants.get(&tenant).and_then(|installed| {
            installed
                .system_rule
                .and_then(|id| installed.rule(id))
                .map(|(_, rule)| rule)
        });
        let Some(rule) = rule else {
            warn!(%tenant, destination = %trip.destination, "a flood trip has no active system rule to record it");
            return;
        };
        let mut details = Map::new();
        details.insert(
            "destination_id".to_owned(),
            trip.destination.to_string().into(),
        );
        details.insert(
            "until_acknowledged".to_owned(),
            Value::Bool(trip.until_acknowledged),
        );
        let title = if trip.until_acknowledged {
            "Flood guard: a destination stays on digest until acknowledged"
        } else {
            "Flood guard: a destination is on digest for 10 minutes"
        };
        let event = SystemEvent {
            kind: SystemKind::Flood,
            severity: Severity::Warn,
            title: title.to_owned(),
            details,
        };
        let envelope = system_envelope(tenant, EventId::new(self.now), self.now, event);
        let (hash, facts) = match (crate::dedup::content_hash(&envelope), facts(&envelope)) {
            (Ok(hash), Ok(facts)) => (hash, facts),
            _ => {
                warn!(%tenant, "a flood trip could not be written");
                return;
            }
        };
        let Some(id) = self.store_system_event(tenant, &envelope, Severity::Warn, hash) else {
            return;
        };
        self.fire(NewFiring {
            tenant,
            rule,
            envelope: &envelope,
            fact_key: envelope.fact_key.clone(),
            facts,
            hash,
            event: Some(id),
            origin: AlertOrigin::FloodTrip {
                destination: trip.destination,
                until_acknowledged: trip.until_acknowledged,
            },
        });
    }
}

/// The envelope of a system event PolyZing raises about `tenant`.
pub(crate) fn system_envelope(
    tenant: TenantId,
    id: EventId,
    now: UtcMillis,
    event: SystemEvent,
) -> Envelope {
    Envelope {
        schema: SchemaVersion::V1,
        id,
        fact_key: FactKey::event(id),
        revision: 0,
        scope: Scope::Tenant(tenant),
        source: SourceRef::System,
        occurred_at: now,
        observed_at: now,
        finality: Finality::NotApplicable,
        delayed: false,
        kind: EventKind::System(event),
    }
}

impl<S: EngineStore> Core<S> {
    /// Clears every detector alert the previous run left open, with reason `restart`: their
    /// detectors start over, and a condition still true fires again at its next crossing
    /// (A §6.4).
    pub(crate) async fn clear_open_signals(&mut self) -> Result<(), EngineError> {
        let open = self
            .store
            .open_signal_alerts()
            .await
            .map_err(EngineError::Failed)?;
        let mut items = Vec::with_capacity(open.len());
        for alert in open {
            let detail = self
                .store
                .alert(alert.tenant, alert.id)
                .await
                .map_err(EngineError::Failed)?;
            let facts = detail
                .and_then(|detail| {
                    detail
                        .transitions
                        .last()
                        .map(|row| row.transition.facts.clone())
                })
                .unwrap_or_default();
            items.push(Item::RestartClear {
                alert: Box::new(alert),
                facts,
            });
        }
        while !items.is_empty() {
            let rest = items.split_off(items.len().min(BATCH_EVENTS));
            self.run_batch(items).await?;
            items = rest;
        }
        Ok(())
    }
}
