//! Batch dedup: one query for `seen_facts` and connector dedup keys, duplicates and conflicts
//! within the batch and against committed rows (A §3.7, §6.7 step 1), the alerts query of step 3,
//! and the public event rows a transition may name.
//!
//! [`Lookups`] starts as what the store holds and then follows the batch: every item updates
//! it, so a later item of the same batch sees an earlier one's dedup key, sighting and alerts.
//! A batch that does not commit is planned again from fresh lookups.

use std::collections::HashMap;

use polyzing_core::clock::UtcMillis;
use polyzing_core::event::connector::DedupKey;
use polyzing_core::event::envelope::Envelope;
use polyzing_core::event::fact::{ChainId, ContentHash, FactKey};
use polyzing_core::event::json::{JsonError, event_v1};
use polyzing_core::event::kinds::{EventKind, GroupKey, Role};
use polyzing_core::ids::{EventId, RuleId, SourceId, TenantId};
use polyzing_core::severity::Scope;
use polyzing_store::alerts::AlertMatch;
use polyzing_store::error::StoreResult;
use polyzing_store::events::{DedupLookup, StoredPublicEvent};
use polyzing_store::seen::{SeenBlock, SeenState};
use serde_json::Value;

use crate::batch::{Item, OpenSignal};
use crate::engine::EngineStore;

/// A detector group: the rule and the group key its edges carry.
pub(crate) type SignalKey = (RuleId, GroupKey);

/// What the batch knows of a public fact's latest sighting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Seen {
    revision: u16,
    hash: ContentHash,
    block_hash: BlockHashState,
    retracted: bool,
}

/// Whether a sighting carried a block hash: a trade leg read from the chain does, the Data
/// API's provisional sighting of it does not (A §3.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BlockHashState {
    Hashed,
    Unhashed,
}

impl BlockHashState {
    fn of(block: Option<SeenBlock>) -> Self {
        match block.and_then(|block| block.hash) {
            Some(_) => Self::Hashed,
            None => Self::Unhashed,
        }
    }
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

/// A public fact's content at one revision: what a `public_events` row is unique by.
type PublicContent = (FactKey, u16, ContentHash);

/// A public event row a transition can name.
#[derive(Debug)]
pub(crate) enum PublicRow {
    /// Stored before the batch and not yet named by it: the batch writes it again, which
    /// restores it if the pruner removed it after the batch read it.
    Stored(Box<StoredPublicEvent>),
    /// Written by the batch already.
    Written(EventId),
}

/// The batch's view of seen facts, retained connector events, alerts and public event rows.
#[derive(Debug, Default)]
pub(crate) struct Lookups {
    seen: HashMap<FactKey, Seen>,
    dedup: HashMap<DedupLookup, (EventId, ContentHash)>,
    alerts: HashMap<FactKey, Vec<AlertMatch>>,
    public: HashMap<PublicContent, PublicRow>,
}

impl Lookups {
    /// Reads what the batch's items need, on the engine's reader: seen facts, dedup keys and
    /// stored public event rows, then the alerts of every public fact key, retraction target and
    /// open detector alert the batch's edges may clear, and of the other-role key of every chain
    /// trade leg, whose provisional alerts it may replace ([`other_role_key`]).
    pub(crate) async fn load<S: EngineStore>(
        store: &S,
        items: &[(usize, Item)],
        signals: &HashMap<SignalKey, OpenSignal>,
        now: UtcMillis,
    ) -> StoreResult<Self> {
        let mut keys = Vec::new();
        let mut other_roles = Vec::new();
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
                    EventKind::Retraction { of, .. } => keys.push(of.clone()),
                    EventKind::SignalEdge(edge) => {
                        keys.push(envelope.fact_key.clone());
                        let open = signals.get(&(edge.rule_id, edge.group.clone()));
                        keys.extend(open.map(|open| open.fact_key.clone()));
                    }
                    _ => {
                        keys.push(envelope.fact_key.clone());
                        other_roles.extend(other_role_key(envelope));
                    }
                },
                Item::Retire(key) => {
                    keys.extend(signals.get(key).map(|open| open.fact_key.clone()));
                }
                Item::Fact(_) | Item::TestRule { .. } | Item::RestartClear(_) => {}
            }
        }
        keys.sort_unstable();
        keys.dedup();
        let mut alert_keys = keys.clone();
        alert_keys.extend(other_roles);
        alert_keys.sort_unstable();
        alert_keys.dedup();
        let mut lookups = Self::default();
        if !keys.is_empty() {
            let seen = store.lookup(&keys, now).await?;
            lookups.seen = seen
                .into_iter()
                .map(|fact| {
                    let seen = Seen {
                        revision: fact.state.revision,
                        hash: fact.state.content_hash,
                        block_hash: BlockHashState::of(fact.state.block),
                        retracted: fact.retracted,
                    };
                    (fact.fact_key, seen)
                })
                .collect();
            lookups.public = store
                .public_events_for_facts(&keys)
                .await?
                .into_iter()
                .map(|row| {
                    let content = (row.fact_key.clone(), row.revision, row.content_hash);
                    (content, PublicRow::Stored(Box::new(row)))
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
        if !alert_keys.is_empty() {
            for alert in store.alerts_for_facts(&alert_keys).await? {
                lookups
                    .alerts
                    .entry(alert.fact_key.clone())
                    .or_default()
                    .push(alert);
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

    /// How a public fact with content `hash` compares with its latest sighting. A trade leg
    /// without a block hash is stale against a sighting with one, retracted or not: the Data
    /// API's provisional leg never replaces what the chain reported (decision D6).
    pub(crate) fn sighting(&self, envelope: &Envelope, hash: ContentHash) -> Sighting {
        match self.seen.get(&envelope.fact_key) {
            None => Sighting::New,
            Some(seen)
                if seen.block_hash == BlockHashState::Hashed && is_hashless_leg(envelope) =>
            {
                Sighting::Stale
            }
            Some(seen) if seen.retracted => Sighting::Reinstated,
            Some(seen) if envelope.revision < seen.revision => Sighting::Stale,
            Some(seen) if seen.hash == hash => Sighting::Same,
            Some(_) => Sighting::Revised,
        }
    }

    /// Whether `envelope` is a trade leg with a block hash that confirms the latest sighting of
    /// its fact and revision: one without a block hash, the Data API's provisional leg, or this
    /// very content, already recorded by an earlier confirmation. Its alerts then only need to
    /// learn the chain's finality when their amounts are the same (decision D4).
    ///
    /// With no sighting within the seen horizon left, the alerts' own facts decide: a confirmed
    /// leg replayed after 2 h then stays silent too, since its alert keeps the provisional leg's
    /// content hash. The cost is that a same-amount reorg reinclusion more than 2 h late is
    /// silent as well, though it changes nothing but the block and its hash.
    pub(crate) fn confirms(&self, envelope: &Envelope, hash: ContentHash) -> bool {
        if !matches!(&envelope.kind, EventKind::TradeLeg(leg) if leg.block_hash.is_some()) {
            return false;
        }
        self.seen.get(&envelope.fact_key).is_none_or(|seen| {
            !seen.retracted
                && seen.revision == envelope.revision
                && (seen.block_hash == BlockHashState::Unhashed || seen.hash == hash)
        })
    }

    /// The public event row holding `envelope`'s revision with content `hash`, stored or
    /// written earlier in the batch, which counts as written by the batch from now on.
    pub(crate) fn name_public_event(
        &mut self,
        envelope: &Envelope,
        hash: ContentHash,
    ) -> Option<PublicRow> {
        let row = self
            .public
            .get_mut(&(envelope.fact_key.clone(), envelope.revision, hash))?;
        let id = match row {
            PublicRow::Stored(stored) => stored.id,
            PublicRow::Written(id) => *id,
        };
        Some(std::mem::replace(row, PublicRow::Written(id)))
    }

    /// Records that the batch writes `envelope`'s revision with content `hash` as its own row.
    pub(crate) fn publish(&mut self, envelope: &Envelope, hash: ContentHash) {
        self.public.insert(
            (envelope.fact_key.clone(), envelope.revision, hash),
            PublicRow::Written(envelope.id),
        );
    }

    /// Records a sighting of a public fact in the batch.
    pub(crate) fn see(&mut self, envelope: &Envelope, hash: ContentHash) {
        let block_hash = match &envelope.kind {
            EventKind::TradeLeg(leg) if leg.block_hash.is_some() => BlockHashState::Hashed,
            _ => BlockHashState::Unhashed,
        };
        self.seen.insert(
            envelope.fact_key.clone(),
            Seen {
                revision: envelope.revision,
                hash,
                block_hash,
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
        self.alerts_of(key).to_vec()
    }

    /// [`Self::alerts`], borrowed, for a caller that only reads them.
    pub(crate) fn alerts_of(&self, key: &FactKey) -> &[AlertMatch] {
        self.alerts.get(key).map_or(&[], Vec::as_slice)
    }

    /// Records a new alert of the batch, or the state a correction left an alert in; its
    /// `latest_facts` are those of the transition it just got, which a later retraction in the
    /// batch keeps.
    pub(crate) fn record_alert(&mut self, alert: AlertMatch) {
        let alerts = self.alerts.entry(alert.fact_key.clone()).or_default();
        match alerts.iter_mut().find(|known| known.id == alert.id) {
            Some(known) => *known = alert,
            None => alerts.push(alert),
        }
    }
}

/// The fact key of a chain trade leg's other role: the same trade with the wallet as maker
/// instead of taker, or the other way round. The Data API can infer the wrong role, so its
/// provisional alert sits there when the chain shows this leg (F1). None for any other fact,
/// and for a leg without a block hash, which is the Data API's own.
pub(crate) fn other_role_key(envelope: &Envelope) -> Option<FactKey> {
    let EventKind::TradeLeg(leg) = &envelope.kind else {
        return None;
    };
    leg.block_hash?;
    let role = match leg.role {
        Role::Taker => Role::Maker,
        Role::Maker => Role::Taker,
    };
    Some(FactKey::trade_leg(
        ChainId::POLYGON,
        leg.tx,
        leg.wallet,
        leg.token,
        leg.side,
        role,
    ))
}

/// Whether `envelope` is a trade leg without a block hash yet: the Data API's provisional leg.
fn is_hashless_leg(envelope: &Envelope) -> bool {
    matches!(&envelope.kind, EventKind::TradeLeg(leg) if leg.block_hash.is_none())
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
