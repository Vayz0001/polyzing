//! Batch dedup: one query for `seen_facts` and connector dedup keys, duplicates and conflicts
//! within the batch and against committed rows (A §3.7, §6.7 step 1), and the alerts query of
//! step 3.
//!
//! [`Lookups`] starts as what the store holds and then follows the batch: every item updates
//! it, so a later item of the same batch sees an earlier one's dedup key, sighting and alerts.
//! A batch that does not commit is planned again from fresh lookups.

use std::collections::{HashMap, HashSet};

use polyzing_core::clock::UtcMillis;
use polyzing_core::event::connector::DedupKey;
use polyzing_core::event::envelope::Envelope;
use polyzing_core::event::fact::{ContentHash, FactKey};
use polyzing_core::event::json::{JsonError, event_v1};
use polyzing_core::event::kinds::{EventKind, GroupKey};
use polyzing_core::ids::{AlertId, EventId, RuleId, SourceId, TenantId};
use polyzing_core::severity::Scope;
use polyzing_store::alerts::{AlertMatch, AlertState};
use polyzing_store::error::StoreResult;
use polyzing_store::events::DedupLookup;
use polyzing_store::seen::{SeenBlock, SeenState};
use serde_json::{Map, Value};

use crate::batch::{Item, OpenSignal};
use crate::engine::EngineStore;

/// A detector group: the rule and the group key its edges carry.
pub(crate) type SignalKey = (RuleId, GroupKey);

/// What the batch knows of a public fact's latest sighting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Seen {
    revision: u16,
    hash: ContentHash,
    retracted: bool,
}

/// How a public fact compares with its latest sighting within 2 h (A §6.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Sighting {
    /// Not seen: a first sighting.
    New,
    /// Seen with the same content: a replay.
    Same,
    /// Seen with other content: a new revision.
    Revised,
    /// Seen and retracted since: seen again.
    Reinstated,
    /// An older revision than the one seen.
    Stale,
}

/// The batch's view of seen facts, retained connector events and alerts.
#[derive(Debug, Default)]
pub(crate) struct Lookups {
    seen: HashMap<FactKey, Seen>,
    dedup: HashMap<DedupLookup, (EventId, ContentHash)>,
    alerts: HashMap<FactKey, Vec<AlertMatch>>,
    /// The facts of the latest transition of each alert a retraction in the batch may name:
    /// read for the alerts on retracted facts, and kept for every transition the batch adds.
    latest_facts: HashMap<AlertId, Map<String, Value>>,
}

impl Lookups {
    /// Reads what the batch's items need, on the engine's reader: seen facts and dedup keys,
    /// then the alerts of every public fact key, retraction target and open detector alert the
    /// batch's edges may clear.
    pub(crate) async fn load<S: EngineStore>(
        store: &S,
        items: &[(usize, Item)],
        signals: &HashMap<SignalKey, OpenSignal>,
        now: UtcMillis,
    ) -> StoreResult<Self> {
        let mut keys = Vec::new();
        let mut retractions = HashSet::new();
        let mut dedup = Vec::new();
        for (_, item) in items {
            match item {
                Item::Ingest { batch, .. } => {
                    dedup.extend(
                        batch
                            .events()
                            .iter()
                            .filter(|event| event.event.dedup_key().client().is_some())
                            .map(|event| DedupLookup {
                                tenant: batch.tenant(),
                                source: batch.source(),
                                key: event.event.dedup_key().clone(),
                            }),
                    );
                }
                Item::Fact(envelope) if envelope.scope == Scope::Public => match &envelope.kind {
                    EventKind::Retraction { of, .. } => {
                        keys.push(of.clone());
                        retractions.insert(of.clone());
                    }
                    EventKind::SignalEdge(edge) => {
                        keys.push(envelope.fact_key.clone());
                        let open = signals.get(&(edge.rule_id, edge.group.clone()));
                        keys.extend(open.map(|open| open.fact_key.clone()));
                    }
                    _ => keys.push(envelope.fact_key.clone()),
                },
                Item::Retire(key) => {
                    keys.extend(signals.get(key).map(|open| open.fact_key.clone()));
                }
                Item::Fact(_) | Item::TestRule { .. } | Item::RestartClear { .. } => {}
            }
        }
        keys.sort_unstable();
        keys.dedup();
        let mut lookups = Self::default();
        if !keys.is_empty() {
            let seen = store.lookup(&keys, now).await?;
            lookups.seen = seen
                .into_iter()
                .map(|fact| {
                    let seen = Seen {
                        revision: fact.state.revision,
                        hash: fact.state.content_hash,
                        retracted: fact.retracted,
                    };
                    (fact.fact_key, seen)
                })
                .collect();
        }
        if !dedup.is_empty() {
            lookups.dedup = store
                .lookup_dedup(&dedup)
                .await?
                .into_iter()
                .map(|hit| (hit.lookup, (hit.event, hit.content_hash)))
                .collect();
        }
        if !keys.is_empty() {
            for alert in store.alerts_for_facts(&keys).await? {
                lookups
                    .alerts
                    .entry(alert.fact_key.clone())
                    .or_default()
                    .push(alert);
            }
        }
        // A retraction keeps the facts of what it retracts (U07), which only the alert's own
        // transitions hold. `AlertMatch` carries none, so they are read through the alert's
        // detail, which is served by the web read pool; retractions are rare (reorgs, failover
        // recovery), so the common path never waits on it.
        let retracted = lookups
            .alerts
            .iter()
            .filter(|(key, _)| retractions.contains(*key))
            .flat_map(|(_, alerts)| alerts)
            .filter(|alert| alert.state != AlertState::Retracted)
            .map(|alert| (alert.tenant, alert.id))
            .collect::<Vec<_>>();
        for (tenant, id) in retracted {
            let facts = store.alert(tenant, id).await?.and_then(|detail| {
                detail
                    .transitions
                    .last()
                    .map(|row| row.transition.facts.clone())
            });
            if let Some(facts) = facts {
                lookups.latest_facts.insert(id, facts);
            }
        }
        Ok(lookups)
    }

    /// The retained event under `lookup`, from the store or an earlier item of the batch.
    pub(crate) fn dedup_hit(&self, lookup: &DedupLookup) -> Option<(EventId, ContentHash)> {
        self.dedup.get(lookup).copied()
    }

    /// Records that the batch stores an event under `lookup`.
    pub(crate) fn retain(&mut self, lookup: DedupLookup, event: EventId, hash: ContentHash) {
        self.dedup.insert(lookup, (event, hash));
    }

    /// How a public fact at `revision` with `hash` compares with its latest sighting.
    pub(crate) fn sighting(&self, key: &FactKey, revision: u16, hash: ContentHash) -> Sighting {
        match self.seen.get(key) {
            None => Sighting::New,
            Some(seen) if seen.retracted => Sighting::Reinstated,
            Some(seen) if revision < seen.revision => Sighting::Stale,
            Some(seen) if seen.hash == hash => Sighting::Same,
            Some(_) => Sighting::Revised,
        }
    }

    /// Records a sighting of a public fact in the batch.
    pub(crate) fn see(&mut self, key: &FactKey, revision: u16, hash: ContentHash) {
        self.seen.insert(
            key.clone(),
            Seen {
                revision,
                hash,
                retracted: false,
            },
        );
    }

    /// Records a retraction of a public fact in the batch.
    pub(crate) fn retract(&mut self, key: &FactKey) {
        if let Some(seen) = self.seen.get_mut(key) {
            seen.retracted = true;
        }
    }

    /// The alerts on `key`, as the batch has left them so far.
    pub(crate) fn alerts(&self, key: &FactKey) -> Vec<AlertMatch> {
        self.alerts.get(key).cloned().unwrap_or_default()
    }

    /// Records a new alert of the batch, or the state a correction left an alert in, with the
    /// facts of the transition it just got.
    pub(crate) fn record_alert(&mut self, alert: AlertMatch, facts: &Map<String, Value>) {
        self.latest_facts.insert(alert.id, facts.clone());
        let alerts = self.alerts.entry(alert.fact_key.clone()).or_default();
        match alerts.iter_mut().find(|known| known.id == alert.id) {
            Some(known) => *known = alert,
            None => alerts.push(alert),
        }
    }

    /// The facts of the latest transition of an alert a retraction in the batch names.
    pub(crate) fn latest_facts(&self, id: AlertId) -> Option<Map<String, Value>> {
        self.latest_facts.get(&id).cloned()
    }
}

/// The lookup of a connector event's dedup key; none for a server-assigned key, which never
/// matches another event (A §3.7).
pub(crate) fn dedup_lookup(
    tenant: TenantId,
    source: SourceId,
    key: &DedupKey,
) -> Option<DedupLookup> {
    key.client().map(|_| DedupLookup {
        tenant,
        source,
        key: key.clone(),
    })
}

/// The content hash of an event: what a connector client sent, or the payload of any other
/// event without its envelope, so finality, receive time and source never change it (A §3.7).
pub(crate) fn content_hash(envelope: &Envelope) -> Result<ContentHash, JsonError> {
    if let EventKind::Connector(event) = &envelope.kind {
        return Ok(event.content_hash());
    }
    let payload = event_v1(envelope)?;
    Ok(ContentHash::of_json(
        payload.get("payload").unwrap_or(&Value::Null),
    ))
}

/// What `seen_facts` keeps of a sighting: revision, hash and, for a chain fact, its block.
pub(crate) fn seen_state(envelope: &Envelope, hash: ContentHash) -> SeenState {
    let block = match &envelope.kind {
        EventKind::TradeLeg(leg) => Some(SeenBlock {
            number: leg.block,
            hash: leg.block_hash,
        }),
        EventKind::PositionChanged(change) => Some(SeenBlock {
            number: change.block,
            hash: None,
        }),
        _ => None,
    };
    SeenState {
        revision: envelope.revision,
        content_hash: hash,
        block,
    }
}

/// The block time of a chain fact: trade legs and position changes carry one (A §3.9).
pub(crate) const fn block_time(envelope: &Envelope) -> Option<UtcMillis> {
    match envelope.kind {
        EventKind::TradeLeg(_) | EventKind::PositionChanged(_) => Some(envelope.occurred_at),
        _ => None,
    }
}
