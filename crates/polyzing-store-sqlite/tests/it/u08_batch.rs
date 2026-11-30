//! U08: `commit_batch` on SQLite: an injected conflict rolls the whole batch back and names the
//! item, the seqs it took are handed out again, both lanes commit, and a cursor never skips a row
//! while control and facts batches commit concurrently.

use std::num::NonZeroU32;
use std::path::Path;

use polyzing_core::event::alert::TransitionKind;
use polyzing_core::event::connector::Problem;
use polyzing_core::ids::{DestinationId, RuleId, Seq, SourceId, TenantId};
use polyzing_core::severity::Severity;
use polyzing_core::usage::UsageMetric;
use polyzing_store::alerts::{AlertFilter, AlertOrigin, AlertStore};
use polyzing_store::batch::{Batch, BatchCommitter, BatchItem, BatchLane, CommitError};
use polyzing_store::contract::alerts::{
    PUSH, T0, at, deliveries, fact, new_alert, nth, seq, transition,
};
use polyzing_store::contract::events::connector;
use polyzing_store::error::StoreResult;
use polyzing_store::events::{EventFilter, EventStore, NewEvent};
use polyzing_store::tenancy::TenantStore;
use polyzing_store::usage::UsageIncrement;
use polyzing_store_sqlite::events::insert_event;
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_store_sqlite::writer::WriteLane;
use rusqlite::Connection;

use crate::u06a_writer::JobResult;
use crate::u06b_tenancy::SqliteBackend;
use polyzing_store::contract::Backend;

const TABLES: [&str; 7] = [
    "events",
    "public_events",
    "alerts",
    "alert_transitions",
    "deliveries",
    "digests",
    "usage_daily",
];

/// The row count of every U08 table, read on a connection of its own.
fn counts(path: &Path) -> rusqlite::Result<Vec<i64>> {
    let conn = Connection::open(path)?;
    TABLES
        .iter()
        .map(|table| {
            conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get(0)
            })
        })
        .collect()
}

fn event(tenant: TenantId, source: SourceId, key: &str, seconds: i64) -> Result<NewEvent, Problem> {
    let key = key.parse()?;
    Ok(connector(
        tenant,
        source,
        key,
        "deploy.finished",
        at(seconds),
    ))
}

fn batch(lane: BatchLane, items: Vec<BatchItem>) -> Batch {
    Batch { items, lane }
}

async fn open() -> StoreResult<(SqliteBackend, SqliteStore, TenantId)> {
    let backend = SqliteBackend::default();
    let store = backend.open().await?;
    let tenant = store.ensure_default_tenant(T0).await?;
    Ok((backend, store, tenant))
}

#[tokio::test]
async fn an_injected_conflicting_insert_rolls_back_the_whole_batch_and_names_the_item() {
    let (_backend, store, tenant) = open().await.unwrap();
    let source = SourceId::new(T0);
    // A row committed behind the engine's back, so its dedup query missed it.
    let hidden = event(tenant, source, "hidden", 1).unwrap();
    store
        .writer()
        .run(WriteLane::Control, move |tx, seqs| -> JobResult<()> {
            insert_event(tx, seqs, &hidden).map_err(|error| match error {
                polyzing_store_sqlite::batch::TxError::Sqlite(error) => error.into(),
                polyzing_store_sqlite::batch::TxError::Conflict => {
                    crate::u06a_writer::JobError::Refused("conflict")
                }
            })
        })
        .await
        .unwrap();
    let before = counts(store.path()).unwrap();

    let rule = RuleId::new(T0);
    let f = fact(T0);
    let fired = transition(
        tenant,
        rule,
        &f,
        nth(1),
        TransitionKind::Fired,
        at(2),
        Severity::Info,
    );
    let rows = deliveries(&fired, &[(DestinationId::new(T0), PUSH)], at(2));
    let alert = new_alert(tenant, &f, fired, AlertOrigin::Rule, rows);
    let usage = UsageIncrement::new(tenant, UsageMetric::EventsIngested, T0, 3).unwrap();
    let fresh = event(tenant, source, "fresh", 2).unwrap();
    let items = vec![
        BatchItem::Event(fresh.clone()),
        BatchItem::Alert(alert),
        BatchItem::Usage(usage),
        BatchItem::Event(event(tenant, source, "hidden", 3).unwrap()),
    ];
    let outcome = store.commit_batch(batch(BatchLane::Control, items)).await;
    assert!(
        matches!(outcome, Err(CommitError::Conflict(3))),
        "{outcome:?}"
    );
    assert_eq!(counts(store.path()).unwrap(), before);

    // The seqs the rolled-back batch took are handed out again.
    let committed = store
        .commit_batch(batch(BatchLane::Facts, vec![BatchItem::Event(fresh)]))
        .await
        .unwrap();
    assert_eq!(committed.last_seq, Some(seq(2)));
}

#[tokio::test]
async fn both_lanes_commit_and_the_high_water_mark_reaches_the_last_seq() {
    let (_backend, store, tenant) = open().await.unwrap();
    let source = SourceId::new(T0);
    let high_water = store.writer().high_water();
    for (n, lane) in [(1, BatchLane::Control), (2, BatchLane::Facts)] {
        let item = BatchItem::Event(event(tenant, source, &format!("k{n}"), n).unwrap());
        let committed = store.commit_batch(batch(lane, vec![item])).await.unwrap();
        assert_eq!(committed.last_seq, Some(seq(n)));
        assert!(*high_water.borrow() >= seq(n));
    }
    let empty = store.commit_batch(Batch::default()).await.unwrap();
    assert_eq!(empty.last_seq, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cursor_never_skips_a_row_under_interleaved_control_and_facts_commits() {
    const PER_LANE: i64 = 60;
    let (_backend, store, tenant) = open().await.unwrap();
    let source = SourceId::new(T0);
    let rule = RuleId::new(T0);
    let control = {
        let store = store.clone();
        tokio::spawn(async move {
            for n in 0..PER_LANE {
                let item = BatchItem::Event(event(tenant, source, &format!("c{n}"), n).unwrap());
                store
                    .commit_batch(batch(BatchLane::Control, vec![item]))
                    .await
                    .unwrap();
            }
        })
    };
    let facts = {
        let store = store.clone();
        tokio::spawn(async move {
            for n in 0..PER_LANE {
                let f = fact(at(n));
                let fired = transition(
                    tenant,
                    rule,
                    &f,
                    nth(1),
                    TransitionKind::Fired,
                    at(n),
                    Severity::Info,
                );
                let item =
                    BatchItem::Alert(new_alert(tenant, &f, fired, AlertOrigin::Rule, Vec::new()));
                store
                    .commit_batch(batch(BatchLane::Facts, vec![item]))
                    .await
                    .unwrap();
            }
        })
    };
    let (mut events, mut transitions) = (Vec::new(), Vec::new());
    let (mut event_cursor, mut transition_cursor) = (Seq::ZERO, Seq::ZERO);
    loop {
        let writers_done = control.is_finished() && facts.is_finished();
        let page = store
            .events_after(tenant, event_cursor, &EventFilter::default(), nth(7))
            .await
            .unwrap();
        let more = store
            .transitions_after(tenant, transition_cursor, &AlertFilter::default(), nth(7))
            .await
            .unwrap();
        let drained = page.is_empty() && more.is_empty();
        if let Some(last) = page.last() {
            event_cursor = last.seq;
        }
        if let Some(last) = more.last() {
            transition_cursor = last.seq;
        }
        events.extend(page.into_iter().map(|event| event.seq));
        transitions.extend(more.into_iter().map(|row| row.seq));
        if writers_done && drained {
            break;
        }
        tokio::task::yield_now().await;
    }
    control.await.unwrap();
    facts.await.unwrap();

    let all_events: Vec<Seq> = store
        .events_after(tenant, Seq::ZERO, &EventFilter::default(), nth(1_000))
        .await
        .unwrap()
        .into_iter()
        .map(|event| event.seq)
        .collect();
    let all_transitions: Vec<Seq> = store
        .transitions_after(tenant, Seq::ZERO, &AlertFilter::default(), nth(1_000))
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.seq)
        .collect();
    assert_eq!(events, all_events);
    assert_eq!(transitions, all_transitions);
    let mut every: Vec<i64> = events
        .iter()
        .chain(&transitions)
        .map(|seq| seq.get())
        .collect();
    every.sort_unstable();
    assert_eq!(every, (1..=2 * PER_LANE).collect::<Vec<_>>());
}

/// One page of the merged alerts and events stream, read as U18 must (the rule on
/// `EventStore::events_after`): the high-water mark first, then each topic after the cursor with
/// `between` run between the two reads, rows above the mark dropped, and the cursor advanced to
/// the lowest of the mark and the last `seq` of each topic that returned a full page. Returns the
/// rows emitted, in `seq` order, and the next cursor.
async fn merged_page<F: std::future::Future<Output = ()>>(
    store: &SqliteStore,
    tenant: TenantId,
    cursor: Seq,
    limit: NonZeroU32,
    between: F,
) -> StoreResult<(Vec<Seq>, Seq)> {
    let high = *store.writer().high_water().borrow();
    let events = store
        .events_after(tenant, cursor, &EventFilter::default(), limit)
        .await?;
    between.await;
    let transitions = store
        .transitions_after(tenant, cursor, &AlertFilter::default(), limit)
        .await?;
    let full = |len: usize| usize::try_from(limit.get()).ok() == Some(len);
    let mut next = high;
    if let Some(last) = events.last().filter(|_| full(events.len())) {
        next = next.min(last.seq);
    }
    if let Some(last) = transitions.last().filter(|_| full(transitions.len())) {
        next = next.min(last.seq);
    }
    let mut emitted: Vec<Seq> = events
        .iter()
        .map(|event| event.seq)
        .chain(transitions.iter().map(|row| row.seq))
        .filter(|seq| *seq > cursor && *seq <= next)
        .collect();
    emitted.sort_unstable();
    Ok((emitted, next))
}

#[tokio::test]
async fn one_cursor_over_both_topics_skips_nothing_when_a_commit_lands_between_the_reads() {
    let (_backend, store, tenant) = open().await.unwrap();
    let source = SourceId::new(T0);
    let rule = RuleId::new(T0);
    let alert = |seconds: i64| {
        let f = fact(at(seconds));
        let fired = transition(
            tenant,
            rule,
            &f,
            nth(1),
            TransitionKind::Fired,
            at(seconds),
            Severity::Info,
        );
        BatchItem::Alert(new_alert(tenant, &f, fired, AlertOrigin::Rule, Vec::new()))
    };
    // Events at seq 1, 2, 3 and 5; a transition at 4.
    for item in [
        BatchItem::Event(event(tenant, source, "e1", 1).unwrap()),
        BatchItem::Event(event(tenant, source, "e2", 2).unwrap()),
        BatchItem::Event(event(tenant, source, "e3", 3).unwrap()),
        alert(4),
        BatchItem::Event(event(tenant, source, "e5", 5).unwrap()),
    ] {
        store
            .commit_batch(batch(BatchLane::Control, vec![item]))
            .await
            .unwrap();
    }

    // Event 6 and transition 7 commit after the events page was read and before the transitions
    // page: the events page is full, and the transitions page sees 7 above the high-water mark.
    let late = batch(
        BatchLane::Facts,
        vec![
            BatchItem::Event(event(tenant, source, "e6", 6).unwrap()),
            alert(7),
        ],
    );
    let commit_late = async {
        let committed = store.commit_batch(late).await.unwrap();
        assert_eq!(committed.last_seq, Some(seq(7)));
    };
    let (first, cursor) = merged_page(&store, tenant, Seq::ZERO, nth(2), commit_late)
        .await
        .unwrap();
    assert_eq!((first, cursor), (vec![seq(1), seq(2)], seq(2)));
    let (second, cursor) = merged_page(&store, tenant, cursor, nth(2), async {})
        .await
        .unwrap();
    assert_eq!((second, cursor), (vec![seq(3), seq(4), seq(5)], seq(5)));
    let (third, cursor) = merged_page(&store, tenant, cursor, nth(2), async {})
        .await
        .unwrap();
    assert_eq!((third, cursor), (vec![seq(6), seq(7)], seq(7)));
    let (fourth, cursor) = merged_page(&store, tenant, cursor, nth(2), async {})
        .await
        .unwrap();
    assert_eq!((fourth, cursor), (Vec::new(), seq(7)));
}
