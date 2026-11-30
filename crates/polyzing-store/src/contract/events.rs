//! The events contract suite: connector and system events, dedup, seen facts and usage written
//! through `commit_batch` (U08).

use polyzing_core::clock::UtcMillis;
use polyzing_core::event::connector::DedupKey;
use polyzing_core::event::fact::{ContentHash, FactKey};
use polyzing_core::ids::{BlockHash, BlockNumber, EventId, Seq, SourceId, TenantId};
use polyzing_core::severity::Severity;
use polyzing_core::usage::UsageMetric;
use serde_json::json;

use crate::batch::{BatchCommitter, BatchItem};
use crate::contract::alerts::{T0, at, commit, conflict, nth, seq, tenant};
use crate::contract::{Backend, ContractFailure, Suite, SuiteReport};
use crate::events::{
    DedupHit, DedupLookup, EventFilter, EventOrigin, EventStore, KindPattern, NewEvent,
    StoredEvent, StreamTopic,
};
use crate::seen::{SEEN_HORIZON, SeenBlock, SeenChange, SeenFactWrite, SeenFacts, SeenState};
use crate::tenancy::TenantStore;
use crate::usage::{UsageIncrement, UsageStore};

/// A client dedup key.
///
/// # Errors
///
/// A failure of the current case when `text` is not a valid key.
pub fn key(suite: &Suite, text: &str) -> Result<DedupKey, ContractFailure> {
    text.parse()
        .map_err(|error| suite.failure("a valid dedup key", format_args!("{error:?}")))
}

/// A connector event of `kind` from `source` with `dedup_key`, occurring at `at`.
#[must_use]
pub fn connector(
    tenant: TenantId,
    source: SourceId,
    dedup_key: DedupKey,
    kind: &str,
    at: UtcMillis,
) -> NewEvent {
    let id = EventId::new(at);
    let payload = json!({"kind": kind, "title": format!("{kind} at {}", at.as_millis())});
    NewEvent {
        id,
        origin: EventOrigin::Connector {
            tenant,
            source,
            dedup_key,
            severity: Severity::Warn,
        },
        fact_key: FactKey::event(id),
        revision: 0,
        kind: kind.to_owned(),
        occurred_at: at,
        observed_at: UtcMillis::from_millis(at.as_millis() + 5),
        content_hash: ContentHash::of_json(&payload),
        payload,
    }
}

/// What reading `event` back must give, at `seq`.
fn stored(event: &NewEvent, seq: Seq) -> Option<StoredEvent> {
    let (tenant, source, dedup_key, severity) = match &event.origin {
        EventOrigin::Connector {
            tenant,
            source,
            dedup_key,
            severity,
        } => (
            *tenant,
            Some(*source),
            dedup_key.client().map(|_| dedup_key.clone()),
            *severity,
        ),
        EventOrigin::System { tenant, severity } => (*tenant, None, None, *severity),
        EventOrigin::Public => return None,
    };
    Some(StoredEvent {
        tenant,
        id: event.id,
        seq,
        source,
        dedup_key,
        fact_key: event.fact_key.clone(),
        kind: event.kind.clone(),
        severity,
        occurred_at: event.occurred_at,
        observed_at: event.observed_at,
        payload: event.payload.clone(),
        content_hash: event.content_hash,
    })
}

fn ingested(suite: &Suite, tenant: TenantId) -> Result<BatchItem, ContractFailure> {
    UsageIncrement::new(tenant, UsageMetric::EventsIngested, T0, 1)
        .map(BatchItem::Usage)
        .map_err(|error| suite.failure("a flow metric", error))
}

async fn ids_after<S: EventStore>(
    suite: &Suite,
    store: &S,
    tenant: TenantId,
    after: Seq,
    filter: &EventFilter,
) -> Result<Vec<EventId>, ContractFailure> {
    Ok(suite
        .ok(
            "events_after",
            store.events_after(tenant, after, filter, nth(100)).await,
        )?
        .into_iter()
        .map(|event| event.id)
        .collect())
}

/// A sighting of revision `revision` in block `number`.
fn sighting(revision: u16, number: u64, hash: Option<u8>) -> SeenState {
    SeenState {
        revision,
        content_hash: ContentHash::of_json(&json!({"revision": revision})),
        block: Some(SeenBlock {
            number: BlockNumber::new(number),
            hash: hash.map(|byte| BlockHash::from_bytes([byte; 32])),
        }),
    }
}

fn seen(fact_key: &FactKey, at: UtcMillis, change: SeenChange) -> BatchItem {
    BatchItem::SeenFact(SeenFactWrite {
        fact_key: fact_key.clone(),
        at,
        change,
    })
}

/// Runs the events suite against `backend`: a dedup key committed in one batch is found while the
/// next is built, across commits and after a reopen, with the hash that tells duplicate from
/// conflict; a conflicting insert rolls the whole batch back and names its item; seen facts
/// round-trip and rows older than 2 h are not returned; a cursor never skips a row under
/// interleaved commits; duplicates leave events and usage unchanged; two-tenant isolation of every
/// read.
///
/// # Errors
///
/// The first case that failed.
pub async fn run_events<B>(backend: &B) -> Result<SuiteReport, ContractFailure>
where
    B: Backend,
    B::Store: BatchCommitter + EventStore + SeenFacts + TenantStore + UsageStore,
{
    let mut suite = Suite::new("events");
    let store = suite.ok("open", backend.open().await)?;
    let a = tenant(&suite, &store, "alpha").await?;
    let b = tenant(&suite, &store, "beta").await?;
    let source = SourceId::new(T0);
    let all = EventFilter::default();
    let lookup = |suite: &Suite, tenant, text: &str| -> Result<DedupLookup, ContractFailure> {
        Ok(DedupLookup {
            tenant,
            source,
            key: key(suite, text)?,
        })
    };

    suite.case("a committed dedup key is found while the next batch is built");
    let e1 = connector(a, source, key(&suite, "k1")?, "deploy.finished", at(1));
    let committed = commit(
        &suite,
        &store,
        vec![BatchItem::Event(e1.clone()), ingested(&suite, a)?],
    )
    .await?;
    suite.eq("last seq", &Some(seq(1)), &committed.last_seq)?;
    let hits = suite.ok(
        "lookup_dedup",
        store
            .lookup_dedup(&[lookup(&suite, a, "k1")?, lookup(&suite, a, "k2")?])
            .await,
    )?;
    let expected = vec![DedupHit {
        lookup: lookup(&suite, a, "k1")?,
        event: e1.id,
        content_hash: e1.content_hash,
    }];
    suite.eq("hits", &expected, &hits)?;

    suite.case("a key committed earlier conflicts and rolls the whole batch back");
    let e2 = connector(a, source, key(&suite, "k2")?, "deploy.started", at(2));
    let again = connector(a, source, key(&suite, "k1")?, "deploy.finished", at(2));
    conflict(
        &suite,
        &store,
        vec![
            BatchItem::Event(e2.clone()),
            ingested(&suite, a)?,
            BatchItem::Event(again.clone()),
        ],
        2,
    )
    .await?;
    let hits = suite.ok(
        "lookup_dedup",
        store.lookup_dedup(&[lookup(&suite, a, "k2")?]).await,
    )?;
    suite.eq("hits of the rolled-back key", &0, &hits.len())?;
    suite.eq(
        "events",
        &vec![e1.id],
        &ids_after(&suite, &store, a, Seq::ZERO, &all).await?,
    )?;

    suite.case("a key twice in one batch conflicts at the second");
    let e3 = connector(a, source, key(&suite, "k3")?, "deploy.started", at(3));
    let twin = connector(a, source, key(&suite, "k3")?, "deploy.started", at(3));
    conflict(
        &suite,
        &store,
        vec![BatchItem::Event(e3.clone()), BatchItem::Event(twin)],
        1,
    )
    .await?;
    let hits = suite.ok(
        "lookup_dedup",
        store.lookup_dedup(&[lookup(&suite, a, "k3")?]).await,
    )?;
    suite.eq("hits of the key", &0, &hits.len())?;

    suite.case("dedup keys and seq survive a reopen");
    let store = suite.ok("reopen", backend.reopen(store).await)?;
    let hits = suite.ok(
        "lookup_dedup",
        store.lookup_dedup(&[lookup(&suite, a, "k1")?]).await,
    )?;
    suite.eq(
        "hit after reopen",
        &Some(e1.id),
        &hits.first().map(|hit| hit.event),
    )?;
    conflict(&suite, &store, vec![BatchItem::Event(again)], 0).await?;
    let committed = commit(
        &suite,
        &store,
        vec![BatchItem::Event(e2.clone()), ingested(&suite, a)?],
    )
    .await?;
    suite.eq("next seq", &Some(seq(2)), &committed.last_seq)?;

    suite.case("events without a client key never match");
    let id = EventId::new(at(4));
    let mut assigned = connector(a, source, DedupKey::assigned(id), "deploy.started", at(4));
    assigned.id = id;
    assigned.fact_key = FactKey::event(id);
    let other = EventId::new(at(4));
    let mut assigned_too = connector(
        a,
        source,
        DedupKey::assigned(other),
        "deploy.started",
        at(4),
    );
    assigned_too.id = other;
    assigned_too.fact_key = FactKey::event(other);
    let system = NewEvent {
        origin: EventOrigin::System {
            tenant: a,
            severity: Severity::Error,
        },
        ..connector(a, source, DedupKey::assigned(other), "system.flood", at(5))
    };
    commit(
        &suite,
        &store,
        vec![
            BatchItem::Event(assigned.clone()),
            BatchItem::Event(assigned_too.clone()),
            BatchItem::Event(system.clone()),
        ],
    )
    .await?;
    let assigned_lookup = DedupLookup {
        tenant: a,
        source,
        key: DedupKey::assigned(id),
    };
    let hits = suite.ok("lookup_dedup", store.lookup_dedup(&[assigned_lookup]).await)?;
    suite.eq("hits of an assigned key", &0, &hits.len())?;
    conflict(&suite, &store, vec![BatchItem::Event(assigned.clone())], 0).await?;

    suite.case("events read back in seq order after a cursor");
    let read = suite.ok(
        "events_after",
        store.events_after(a, Seq::ZERO, &all, nth(100)).await,
    )?;
    let expected: Vec<Option<StoredEvent>> = [
        (&e1, 1),
        (&e2, 2),
        (&assigned, 3),
        (&assigned_too, 4),
        (&system, 5),
    ]
    .into_iter()
    .map(|(event, n)| stored(event, seq(n)))
    .collect();
    let read: Vec<Option<StoredEvent>> = read.into_iter().map(Some).collect();
    suite.eq("events", &expected, &read)?;
    let page = suite.ok(
        "events_after",
        store.events_after(a, seq(1), &all, nth(2)).await,
    )?;
    let ids: Vec<_> = page.iter().map(|event| event.id).collect();
    suite.eq("a page after seq 1", &vec![e2.id, assigned.id], &ids)?;
    let one = suite.ok("event", store.event(a, e2.id).await)?;
    suite.eq("one event", &stored(&e2, seq(2)), &one)?;

    suite.case("filters select by kind and source");
    let pattern = |text: &str| {
        text.parse::<KindPattern>()
            .map_err(|error| suite.failure("a kind pattern", error))
    };
    let exact = EventFilter {
        kinds: vec![pattern("deploy.finished")?],
        sources: Vec::new(),
    };
    suite.eq(
        "exact kind",
        &vec![e1.id],
        &ids_after(&suite, &store, a, Seq::ZERO, &exact).await?,
    )?;
    let prefix = EventFilter {
        kinds: vec![pattern("system.*")?, pattern("deploy.fin*")?],
        sources: Vec::new(),
    };
    suite.eq(
        "prefixes",
        &vec![e1.id, system.id],
        &ids_after(&suite, &store, a, Seq::ZERO, &prefix).await?,
    )?;
    let elsewhere = EventFilter {
        kinds: vec![pattern("*")?],
        sources: vec![SourceId::new(T0)],
    };
    suite.eq(
        "another source",
        &Vec::<EventId>::new(),
        &ids_after(&suite, &store, a, Seq::ZERO, &elsewhere).await?,
    )?;
    let mine = EventFilter {
        kinds: Vec::new(),
        sources: vec![source],
    };
    suite.eq(
        "this source leaves system events out",
        &vec![e1.id, e2.id, assigned.id, assigned_too.id],
        &ids_after(&suite, &store, a, Seq::ZERO, &mine).await?,
    )?;

    suite.case("events_between reads by occurrence time");
    let read = suite.ok(
        "events_between",
        store.events_between(a, at(2), at(5), nth(10)).await,
    )?;
    let ids: Vec<_> = read.iter().map(|event| event.id).collect();
    suite.eq(
        "events in [2 s, 5 s)",
        &vec![e2.id, assigned.id, assigned_too.id],
        &ids,
    )?;
    let read = suite.ok(
        "events_between",
        store.events_between(a, at(5), at(5), nth(10)).await,
    )?;
    suite.eq("an empty range", &0, &read.len())?;

    suite.case("each tenant reads only its own events");
    let theirs = connector(b, source, key(&suite, "k1")?, "deploy.finished", at(6));
    commit(&suite, &store, vec![BatchItem::Event(theirs.clone())]).await?;
    let mut hits: Vec<_> = suite
        .ok(
            "lookup_dedup",
            store
                .lookup_dedup(&[lookup(&suite, a, "k1")?, lookup(&suite, b, "k1")?])
                .await,
        )?
        .into_iter()
        .map(|hit| (hit.lookup.tenant, hit.event))
        .collect();
    hits.sort_unstable();
    let mut expected = vec![(a, e1.id), (b, theirs.id)];
    expected.sort_unstable();
    suite.eq("hits per tenant", &expected, &hits)?;
    suite.eq(
        "b's events",
        &vec![theirs.id],
        &ids_after(&suite, &store, b, Seq::ZERO, &all).await?,
    )?;
    let none = suite.ok("event", store.event(b, e1.id).await)?;
    suite.eq("another tenant's event", &None, &none)?;
    let read = suite.ok(
        "events_between",
        store.events_between(b, T0, at(10), nth(10)).await,
    )?;
    suite.eq("b's events by time", &1, &read.len())?;

    suite.case("usage counts only committed batches");
    let rows = suite.ok("usage", store.usage(a, T0, at(1)).await)?;
    let counts: Vec<_> = rows.iter().map(|row| (row.metric, row.value)).collect();
    suite.eq("usage", &vec![(UsageMetric::EventsIngested, 2)], &counts)?;
    let rows = suite.ok("usage", store.usage(b, T0, at(1)).await)?;
    suite.eq("b's usage", &0, &rows.len())?;

    suite.case("seen facts round-trip within 2 h");
    let f1 = FactKey::event(EventId::new(T0));
    let first = sighting(0, 100, Some(1));
    commit(
        &suite,
        &store,
        vec![seen(&f1, at(10), SeenChange::First(first.clone()))],
    )
    .await?;
    let horizon = at(10).saturating_add(SEEN_HORIZON);
    let found = suite.ok(
        "lookup",
        store
            .lookup(&[f1.clone(), FactKey::event(EventId::new(T0))], horizon)
            .await,
    )?;
    let states: Vec<_> = found
        .iter()
        .map(|fact| {
            (
                fact.fact_key.clone(),
                fact.state.clone(),
                fact.retracted,
                fact.seen_at,
            )
        })
        .collect();
    suite.eq(
        "the fact at its horizon",
        &vec![(f1.clone(), first.clone(), false, at(10))],
        &states,
    )?;
    let later = UtcMillis::from_millis(horizon.as_millis() + 1);
    let found = suite.ok(
        "lookup",
        store.lookup(std::slice::from_ref(&f1), later).await,
    )?;
    suite.eq("the fact past its horizon", &0, &found.len())?;

    suite.case("a live fact's first sighting conflicts; updates and retractions apply");
    conflict(
        &suite,
        &store,
        vec![seen(&f1, at(20), SeenChange::First(first.clone()))],
        0,
    )
    .await?;
    let revised = sighting(1, 101, None);
    commit(
        &suite,
        &store,
        vec![seen(&f1, at(20), SeenChange::Update(revised.clone()))],
    )
    .await?;
    let found = suite.ok(
        "lookup",
        store.lookup(std::slice::from_ref(&f1), at(20)).await,
    )?;
    let state = found
        .first()
        .map(|fact| (fact.state.clone(), fact.retracted));
    suite.eq("after an update", &Some((revised.clone(), false)), &state)?;
    commit(&suite, &store, vec![seen(&f1, at(30), SeenChange::Retract)]).await?;
    let found = suite.ok(
        "lookup",
        store.lookup(std::slice::from_ref(&f1), at(30)).await,
    )?;
    let state = found
        .first()
        .map(|fact| (fact.state.clone(), fact.retracted, fact.seen_at));
    suite.eq(
        "after a retraction",
        &Some((revised.clone(), true, at(30))),
        &state,
    )?;
    commit(
        &suite,
        &store,
        vec![seen(&f1, at(40), SeenChange::Update(revised.clone()))],
    )
    .await?;
    let found = suite.ok(
        "lookup",
        store.lookup(std::slice::from_ref(&f1), at(40)).await,
    )?;
    suite.eq(
        "reinstated",
        &Some(false),
        &found.first().map(|fact| fact.retracted),
    )?;
    let unseen = FactKey::event(EventId::new(T0));
    commit(
        &suite,
        &store,
        vec![seen(&unseen, at(40), SeenChange::Retract)],
    )
    .await?;
    let found = suite.ok("lookup", store.lookup(&[unseen], at(40)).await)?;
    suite.eq("a retraction of an unseen fact", &0, &found.len())?;

    suite.case("an expired fact is seen again as new");
    let expired = at(40).saturating_add(SEEN_HORIZON);
    conflict(
        &suite,
        &store,
        vec![seen(&f1, expired, SeenChange::First(first.clone()))],
        0,
    )
    .await?;
    let again = UtcMillis::from_millis(expired.as_millis() + 1);
    let fresh = sighting(0, 200, Some(2));
    commit(
        &suite,
        &store,
        vec![seen(&f1, again, SeenChange::First(fresh.clone()))],
    )
    .await?;
    let found = suite.ok(
        "lookup",
        store.lookup(std::slice::from_ref(&f1), again).await,
    )?;
    let state = found
        .first()
        .map(|fact| (fact.state.clone(), fact.retracted, fact.seen_at));
    suite.eq("the new sighting", &Some((fresh, false, again)), &state)?;

    suite.case("seen chain facts are read by block range");
    let f2 = FactKey::event(EventId::new(T0));
    let f3 = FactKey::event(EventId::new(T0));
    commit(
        &suite,
        &store,
        vec![
            seen(&f2, again, SeenChange::First(sighting(0, 199, None))),
            seen(
                &f3,
                again,
                SeenChange::First(SeenState {
                    block: None,
                    ..sighting(0, 0, None)
                }),
            ),
        ],
    )
    .await?;
    let found = suite.ok(
        "in_blocks",
        store
            .in_blocks(BlockNumber::new(150), BlockNumber::new(200))
            .await,
    )?;
    let keys: Vec<_> = found.iter().map(|fact| fact.fact_key.clone()).collect();
    suite.eq(
        "facts in blocks 150 to 200",
        &vec![f2.clone(), f1.clone()],
        &keys,
    )?;
    let found = suite.ok(
        "in_blocks",
        store
            .in_blocks(BlockNumber::new(201), BlockNumber::new(u64::MAX))
            .await,
    )?;
    suite.eq("facts above block 200", &0, &found.len())?;

    suite.case("no prune yet means no retention mark");
    for topic in [StreamTopic::Alerts, StreamTopic::Events] {
        let mark = suite.ok("pruned_through", store.pruned_through(a, topic).await)?;
        suite.eq("retention mark", &None, &mark)?;
    }

    Ok(suite.passed())
}
