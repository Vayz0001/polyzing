//! System events: the built-in system rule, `system.*` alerts at `warn` and above routed to the
//! ops destination, the flood guard's `system.flood` (A §6.5, §7.3), and
//! `system.rule_route_dropped` for the routes activation leaves out.
//!
//! A system event reaches only its tenant's rules. It is stored as the tenant's event, so pull
//! and SSE see it, and the built-in system rule (`warn` and above) turns it into an alert whose
//! one route is the tenant's ops destination, as compiled at activation. A flood trip is such an
//! alert too, stored with origin `FloodTrip`, which `AlertStore::flood_trips_since` reads back
//! to rebuild the holds after a restart or an acknowledgement.
//!
//! A `system.rule_route_dropped` is raised once per rule version and destination: its event id,
//! and so its fact key and alert id, derive from that pair, and activation skips the ones already
//! stored. Two activations racing past that check meet the stored event as a commit conflict,
//! which leaves the second one out of its batch.
//!
//! Delivery's `system.destination_disabled` and `system.deliveries_expired` are durable
//! notices in the store (A §7.3). The engine raises the due ones of every installed tenant at
//! start, and looks again [`SYSTEM_NOTICE_POLL`] after each look while a tenant has had a
//! destination since the previous one (only delivery to a destination commits notices, before
//! its deletion, which makes its report due) or that look left notices it could not raise,
//! whether their destination is on, off or deleted. Each is raised under the event id, time and
//! content the notice keeps, and storing its event retires it in the batch's transaction, so a
//! notice is raised once: a retry or a restart finds it retired, and a repeated insert of its
//! event is a commit conflict.

use std::collections::HashSet;
use std::num::NonZeroU32;
use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_core::destination::DestinationKind;
use polyzing_core::event::envelope::{Envelope, Finality, SchemaVersion, SourceRef};
use polyzing_core::event::fact::{ContentHash, FactKey};
use polyzing_core::event::json::event_v1;
use polyzing_core::event::kinds::{EventKind, SystemEvent, SystemKind};
use polyzing_core::ids::{AlertId, DestinationId, EventId, RuleId, RuleVersion, TenantId, fact_id};
use polyzing_core::rules::catalog::facts;
use polyzing_core::rules::firing::FloodTripped;
use polyzing_core::severity::{Scope, Severity};
use polyzing_store::alerts::AlertOrigin;
use polyzing_store::batch::BatchItem;
use polyzing_store::events::{EventOrigin, NewEvent};
use polyzing_store::outbox::{DeliveryError, NoticeKind, SystemNotice};
use serde_json::{Map, Value};
use tracing::warn;

use crate::batch::{Core, Item, NewFiring, Planner, Row};
use crate::engine::{BATCH_EVENTS, EngineError, EngineStore};

/// How often the running engine looks for system notices that came due (A §7.3).
pub const SYSTEM_NOTICE_POLL: Duration = Duration::from_secs(10);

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

/// Why activation left a route of a rule's installed version out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum DropReason {
    /// The route's destination was deleted.
    DestinationDeleted,
    /// The destination exists but no longer accepts the route, such as a digest route to a
    /// destination switched to Machine.
    DestinationUnusable,
}

impl DropReason {
    /// The API name, the `reason` of the event's details.
    const fn as_str(self) -> &'static str {
        match self {
            Self::DestinationDeleted => "destination_deleted",
            Self::DestinationUnusable => "destination_unusable",
        }
    }

    /// The event's one-line title.
    const fn title(self) -> &'static str {
        match self {
            Self::DestinationDeleted => "A rule lost a route: its destination was deleted",
            Self::DestinationUnusable => {
                "A rule lost a route: its destination no longer accepts it"
            }
        }
    }
}

/// A route the installed version of a rule lost at activation, one per destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct DroppedRoute {
    pub(crate) rule: RuleId,
    pub(crate) version: RuleVersion,
    pub(crate) destination: DestinationId,
    pub(crate) reason: DropReason,
}

impl DroppedRoute {
    /// The id of its `system.rule_route_dropped`, the same for every activation of the rule
    /// version, so a repeat is a duplicate of the stored event.
    pub(crate) fn event_id(&self) -> EventId {
        // `EventId` is a UUIDv7 kind with no digest constructor and `FactIdKind` is sealed, so
        // the stable UUID is the `AlertId` digest of a key no alert is made from.
        let key = format!(
            "rule_route_dropped|{}|{}|{}",
            self.rule,
            self.version.get(),
            self.destination
        );
        EventId::from_uuid(fact_id::<AlertId>(&key).as_uuid())
    }

    /// Its `system.rule_route_dropped` warning about `tenant`, raised at `now`.
    pub(crate) fn envelope(&self, tenant: TenantId, now: UtcMillis) -> Envelope {
        let mut details = Map::new();
        details.insert("rule_id".to_owned(), self.rule.to_string().into());
        details.insert("rule_version".to_owned(), self.version.get().into());
        details.insert(
            "destination_id".to_owned(),
            self.destination.to_string().into(),
        );
        details.insert("reason".to_owned(), self.reason.as_str().into());
        let event = SystemEvent {
            kind: SystemKind::RuleRouteDropped,
            severity: Severity::Warn,
            title: self.reason.title().to_owned(),
            details,
        };
        system_envelope(tenant, self.event_id(), now, event)
    }
}

/// The envelope of `notice`'s system event at `warn`: the notice's event id, time and content,
/// the same on every read, so a retry raises the same event (A §7.3).
pub(crate) fn notice_envelope(notice: &SystemNotice) -> Envelope {
    let mut details = Map::new();
    details.insert(
        "destination_id".to_owned(),
        notice.destination.to_string().into(),
    );
    let label = label(notice.destination_kind);
    let (kind, title) = match notice.kind {
        NoticeKind::DeliveriesExpired {
            expired,
            max_delivery_delay,
        } => {
            details.insert("expired".to_owned(), expired.get().into());
            let delay = max_delivery_delay.as_secs();
            details.insert("max_delivery_delay_s".to_owned(), delay.into());
            let title = format!("{label}: {expired} deliveries expired unsent");
            (SystemKind::DeliveriesExpired, title)
        }
        NoticeKind::DestinationDisabled(cause) => {
            details.insert("error".to_owned(), cause.error.to_string().into());
            if let DeliveryError::Http(status) = cause.error {
                details.insert("status".to_owned(), status.into());
            }
            if let Some(failures) = cause.failures {
                details.insert("failures".to_owned(), failures.get().into());
            }
            let mut title = format!("{label} disabled after {cause}");
            if notice.destination_kind == DestinationKind::DiscordBotChannel
                && cause.error == DeliveryError::Http(401)
            {
                title.push_str(BOT_TOKEN_REJECTED);
            }
            (SystemKind::DestinationDisabled, title)
        }
    };
    let event = SystemEvent {
        kind,
        severity: Severity::Warn,
        title,
        details,
    };
    system_envelope(notice.tenant, notice.event, notice.at, event)
}

/// Appended to a bot channel's disable title after HTTP 401: Discord refused the bot's one token,
/// not the channel, so the operator is pointed at the token's file by its variable's name (the
/// engine does not depend on the app crate that defines it).
const BOT_TOKEN_REJECTED: &str = ": the bot token was rejected (check POLYZING_DISCORD_TOKEN_FILE)";

/// A destination kind as a system event's title names it.
const fn label(kind: DestinationKind) -> &'static str {
    match kind {
        DestinationKind::Webhook => "Webhook",
        DestinationKind::DiscordWebhook => "Discord webhook",
        DestinationKind::DiscordBotChannel => "Discord channel",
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
    /// Raises one `system.rule_route_dropped` for each route in `dropped`, as the tenant's facts:
    /// the built-in system rule routes them to the ops destination.
    ///
    /// # Errors
    ///
    /// [`EngineError`] when a batch meets a fatal commit error.
    pub(crate) async fn raise_dropped_routes(
        &mut self,
        tenant: TenantId,
        dropped: &[DroppedRoute],
    ) -> Result<(), EngineError> {
        let now = self.clock.now();
        let mut items: Vec<Item> = dropped
            .iter()
            .map(|route| Item::Fact(Box::new(route.envelope(tenant, now))))
            .collect();
        while !items.is_empty() {
            let rest = items.split_off(items.len().min(BATCH_EVENTS));
            self.run_batch(items).await?;
            items = rest;
        }
        Ok(())
    }

    /// When the engine next looks for system notices: [`SYSTEM_NOTICE_POLL`] after its last look,
    /// while a tenant has had a destination since then, whose delivery may have committed notices
    /// before it was deleted, or that look left notices to raise; `None` otherwise, so an engine
    /// without either sets no timer. Called before each wait of the engine loop, so a destination
    /// installed even for one turn of it is seen.
    pub(crate) fn notices_due(&mut self) -> Option<UtcMillis> {
        self.notices_watched |= self.has_destinations();
        self.notices_watched
            .then(|| self.notices_looked.saturating_add(SYSTEM_NOTICE_POLL))
    }

    /// Whether an installed tenant has a destination.
    fn has_destinations(&self) -> bool {
        self.tenants
            .values()
            .any(|installed| !installed.destinations.is_empty())
    }

    /// Raises the system notices due now of every installed tenant, a batch at a time. Each
    /// notice's event is stored as its tenant's, which retires the notice in that batch's
    /// transaction (A §7.3). A read that fails is logged and tried again at the next look.
    ///
    /// # Errors
    ///
    /// [`EngineError`] when a batch ends the engine, as [`Core::run_batch`] says.
    pub(crate) async fn raise_notices(&mut self) -> Result<(), EngineError> {
        let now = self.clock.now();
        self.notices_looked = now;
        let page = u32::try_from(BATCH_EVENTS)
            .ok()
            .and_then(NonZeroU32::new)
            .unwrap_or(NonZeroU32::MIN);
        let mut tenants: Vec<TenantId> = self.tenants.keys().copied().collect();
        tenants.sort_unstable();
        let mut left = false;
        for tenant in tenants {
            left |= self.raise_tenant_notices(tenant, now, page).await?;
        }
        self.notices_watched = left || self.has_destinations();
        Ok(())
    }

    /// Raises the tenant's notices due by `now`, `page` at a time, and says whether it left some
    /// it could not read or raise.
    async fn raise_tenant_notices(
        &mut self,
        tenant: TenantId,
        now: UtcMillis,
        page: NonZeroU32,
    ) -> Result<bool, EngineError> {
        // A notice comes back only if its batch left it out: it is not raised twice in one look,
        // and the next look tries it again.
        let mut taken = HashSet::new();
        loop {
            let due = match self.store.due_system_notices(tenant, now, page).await {
                Ok(due) => due,
                Err(error) => {
                    warn!(
                        %tenant,
                        %error,
                        "system notices could not be read; trying again at the next look"
                    );
                    return Ok(true);
                }
            };
            let full = u32::try_from(due.len()).is_ok_and(|read| read >= page.get());
            let items: Vec<Item> = due
                .iter()
                .filter(|notice| taken.insert(notice.event))
                .map(|notice| Item::Fact(Box::new(notice_envelope(notice))))
                .collect();
            if items.is_empty() {
                return Ok(!due.is_empty());
            }
            self.run_batch(items).await?;
            if !full {
                return Ok(false);
            }
        }
    }

    /// Clears every detector alert the previous run left open, with reason `restart`: their
    /// detectors start over, and a condition still true fires again at its next crossing
    /// (A §6.4).
    pub(crate) async fn clear_open_signals(&mut self) -> Result<(), EngineError> {
        let open = self
            .store
            .open_signal_alerts()
            .await
            .map_err(EngineError::Failed)?;
        let mut items: Vec<Item> = open
            .into_iter()
            .map(|alert| Item::RestartClear(Box::new(alert)))
            .collect();
        while !items.is_empty() {
            let rest = items.split_off(items.len().min(BATCH_EVENTS));
            self.run_batch(items).await?;
            items = rest;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use polyzing_core::event::json::event_v1;
    use polyzing_store::outbox::DisableCause;
    use serde_json::json;

    use super::*;

    /// `polyzing.event/v1` of a `system.rule_route_dropped`, byte for byte as pull and SSE
    /// return it.
    const GOLDEN: &str = r#"{
  "delayed": false,
  "fact_key": "evt:evt_5844cd2e801e894080a8a1f8439046fd",
  "finality": "not_applicable",
  "id": "evt_5844cd2e801e894080a8a1f8439046fd",
  "observed_at": "2025-11-30T12:00:00.000Z",
  "occurred_at": "2025-11-30T12:00:00.000Z",
  "payload": {
    "details": {
      "destination_id": "dst_0190f0e4000070008000000000000005",
      "reason": "destination_deleted",
      "rule_id": "rul_0190f0e4b9a87c3d8e2f1a2b3c4d5e6f",
      "rule_version": 3
    },
    "kind": "system.rule_route_dropped",
    "severity": "warn",
    "title": "A rule lost a route: its destination was deleted"
  },
  "revision": 0,
  "schema": "polyzing.event/v1",
  "source": {
    "kind": "system"
  },
  "type": "system"
}
"#;

    fn route(version: u32, destination: &str, reason: DropReason) -> DroppedRoute {
        DroppedRoute {
            rule: "rul_0190f0e4b9a87c3d8e2f1a2b3c4d5e6f".parse().unwrap(),
            version: RuleVersion::new(version).unwrap(),
            destination: destination.parse().unwrap(),
            reason,
        }
    }

    const DESTINATION: &str = "dst_0190f0e4000070008000000000000005";
    const OTHER_DESTINATION: &str = "dst_0190f0e4000070008000000000000006";

    #[test]
    fn a_rule_route_dropped_payload_matches_its_golden() {
        let tenant: TenantId = "ten_0190f0e4000070008000000000000001".parse().unwrap();
        let at = UtcMillis::from_millis(1_764_504_000_000);
        let envelope = route(3, DESTINATION, DropReason::DestinationDeleted).envelope(tenant, at);
        let rendered = serde_json::to_string_pretty(&event_v1(&envelope).unwrap()).unwrap() + "\n";
        assert_eq!(rendered, GOLDEN, "{rendered}");
    }

    #[test]
    fn the_event_id_is_stable_for_one_rule_version_and_destination_only() {
        let id = |version, destination, reason| route(version, destination, reason).event_id();
        let deleted = id(3, DESTINATION, DropReason::DestinationDeleted);
        assert_eq!(deleted, id(3, DESTINATION, DropReason::DestinationDeleted));
        // The reason is not part of the identity: one warning per rule version and destination.
        assert_eq!(deleted, id(3, DESTINATION, DropReason::DestinationUnusable));
        assert_ne!(deleted, id(4, DESTINATION, DropReason::DestinationDeleted));
        assert_ne!(
            deleted,
            id(3, OTHER_DESTINATION, DropReason::DestinationDeleted)
        );
        let mut other_rule = route(3, DESTINATION, DropReason::DestinationDeleted);
        other_rule.rule = "rul_0190f0e4b9a87c3d8e2f1a2b3c4d5e70".parse().unwrap();
        assert_ne!(deleted, other_rule.event_id());
        let envelope = route(3, DESTINATION, DropReason::DestinationDeleted)
            .envelope(TenantId::new(UtcMillis::UNIX_EPOCH), UtcMillis::UNIX_EPOCH);
        assert_eq!(envelope.id, deleted);
        assert_eq!(envelope.fact_key, FactKey::event(deleted));
    }

    const T0: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);

    fn notice(kind: NoticeKind, destination_kind: DestinationKind) -> SystemNotice {
        SystemNotice {
            tenant: TenantId::new(T0),
            event: EventId::new(T0),
            destination: DestinationId::new(T0),
            destination_kind,
            at: T0,
            kind,
        }
    }

    /// The system event's kind, severity, title and details.
    fn said(envelope: &Envelope) -> Option<(SystemKind, Severity, String, Value)> {
        match &envelope.kind {
            EventKind::System(event) => Some((
                event.kind,
                event.severity,
                event.title.clone(),
                Value::Object(event.details.clone()),
            )),
            _ => None,
        }
    }

    /// `polyzing.event/v1` of a `system.deliveries_expired` report, byte for byte as pull and
    /// SSE return it: the details the delivery actor raised before the report became durable
    /// (`destination_id`, `expired`, `max_delivery_delay_s`), and its title.
    const EXPIRED_GOLDEN: &str = r#"{
  "delayed": false,
  "fact_key": "evt:evt_0190f0e4b9a87c3d8e2f1a2b3c4d5e70",
  "finality": "not_applicable",
  "id": "evt_0190f0e4b9a87c3d8e2f1a2b3c4d5e70",
  "observed_at": "2025-11-30T12:00:00.000Z",
  "occurred_at": "2025-11-30T12:00:00.000Z",
  "payload": {
    "details": {
      "destination_id": "dst_0190f0e4000070008000000000000005",
      "expired": 3,
      "max_delivery_delay_s": 600
    },
    "kind": "system.deliveries_expired",
    "severity": "warn",
    "title": "Discord webhook: 3 deliveries expired unsent"
  },
  "revision": 0,
  "schema": "polyzing.event/v1",
  "source": {
    "kind": "system"
  },
  "type": "system"
}
"#;

    #[test]
    fn an_expiry_report_payload_matches_its_golden() {
        let notice = SystemNotice {
            tenant: "ten_0190f0e4000070008000000000000001".parse().unwrap(),
            event: "evt_0190f0e4b9a87c3d8e2f1a2b3c4d5e70".parse().unwrap(),
            destination: DESTINATION.parse().unwrap(),
            destination_kind: DestinationKind::DiscordWebhook,
            at: UtcMillis::from_millis(1_764_504_000_000),
            kind: NoticeKind::DeliveriesExpired {
                expired: NonZeroU64::new(3).unwrap(),
                max_delivery_delay: Duration::from_secs(600),
            },
        };
        let envelope = notice_envelope(&notice);
        let rendered = serde_json::to_string_pretty(&event_v1(&envelope).unwrap()).unwrap() + "\n";
        assert_eq!(rendered, EXPIRED_GOLDEN, "{rendered}");
    }

    #[test]
    fn a_notice_is_raised_as_its_tenants_own_event_under_its_id_and_time() {
        let expired = NonZeroU64::new(3).unwrap();
        let max_delivery_delay = Duration::from_secs(600);
        let notice = notice(
            NoticeKind::DeliveriesExpired {
                expired,
                max_delivery_delay,
            },
            DestinationKind::DiscordWebhook,
        );
        let envelope = notice_envelope(&notice);
        assert_eq!(envelope.id, notice.event);
        assert_eq!(envelope.fact_key, FactKey::event(notice.event));
        assert_eq!(envelope.scope, Scope::Tenant(notice.tenant));
        assert_eq!(envelope.source, SourceRef::System);
        assert_eq!((envelope.occurred_at, envelope.observed_at), (T0, T0));
        assert_eq!(notice_envelope(&notice), envelope, "the same on every read");
        assert_eq!(
            said(&envelope),
            Some((
                SystemKind::DeliveriesExpired,
                Severity::Warn,
                "Discord webhook: 3 deliveries expired unsent".to_owned(),
                json!({
                    "destination_id": notice.destination.to_string(),
                    "expired": 3,
                    "max_delivery_delay_s": 600,
                }),
            ))
        );
    }

    #[test]
    fn a_disable_notice_names_the_destination_kind_and_the_cause() {
        let refused = notice(
            NoticeKind::DestinationDisabled(DisableCause {
                error: DeliveryError::Http(404),
                failures: None,
            }),
            DestinationKind::Webhook,
        );
        assert_eq!(
            said(&notice_envelope(&refused)),
            Some((
                SystemKind::DestinationDisabled,
                Severity::Warn,
                "Webhook disabled after HTTP 404".to_owned(),
                json!({
                    "destination_id": refused.destination.to_string(),
                    "error": "http_404",
                    "status": 404,
                }),
            ))
        );
        let failing = notice(
            NoticeKind::DestinationDisabled(DisableCause {
                error: DeliveryError::Timeout,
                failures: NonZeroU32::new(20),
            }),
            DestinationKind::DiscordBotChannel,
        );
        assert_eq!(
            said(&notice_envelope(&failing)),
            Some((
                SystemKind::DestinationDisabled,
                Severity::Warn,
                "Discord channel disabled after 20 failures in a row, the last a timeout"
                    .to_owned(),
                json!({
                    "destination_id": failing.destination.to_string(),
                    "error": "timeout",
                    "failures": 20,
                }),
            ))
        );
    }
}
