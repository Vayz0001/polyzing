//! U39: a store stress case: commit latency of 256 store items under synchronous=FULL with
//! stand-in delivery loops running. #[ignore] benchmarks.
//!
//! This is not the budget's measurement, which `polyzing-delivery`'s `u39_bench_commit_actors`
//! takes with 256 engine inputs and the production actors. Here a batch is 256 store items, and
//! the delivery loops are stand-ins: each claims 32 rows and marks and completes them one by one,
//! without the actors' due times, in-flight limits or concurrent sends. The with-deliveries tail
//! depends on how long the run is and how large the backlog of rows grows, since the claim query
//! costs more as a destination's rows grow; each report has a line per [`WINDOW`] rounds.
//!
//! Each round does what the engine does for one batch (A §6.7): the seen-facts lookup and the
//! alert lookup for the batch's fact keys on the engine's reader, then `commit_batch` of 256
//! items: 128 public facts, each recorded in `seen_facts` and firing an alert with one delivery
//! row to each of two webhook destinations. Meanwhile one actor-like loop per destination claims,
//! marks sent and completes those rows on the control lane, so the writer groups their jobs with
//! the batches (group commit). The writer's commit hook counts COMMITs, which gives the jobs per
//! COMMIT.
//!
//! Times come from `SystemClock` in whole milliseconds, as `Instant::now` is banned outside
//! `clock.rs`. Run with `cargo test --release -p polyzing-store-sqlite --test it u39_bench --
//! --ignored --nocapture`; docs/perf.md records the numbers.

#![cfg(test)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use polyzing_core::clock::{Clock, SystemClock};
use polyzing_core::destination::DestinationKind;
use polyzing_core::entitlements::Limits;
use polyzing_core::event::alert::TransitionKind;
use polyzing_core::event::fact::{ContentHash, FactKey};
use polyzing_core::ids::{DestinationId, RuleId, TenantId};
use polyzing_core::rules::policy::RouteDecision;
use polyzing_core::severity::Severity;
use polyzing_store::alerts::{AlertOrigin, AlertStore as _};
use polyzing_store::auth::AuditActor;
use polyzing_store::batch::{Batch, BatchCommitter as _, BatchItem, BatchLane};
use polyzing_store::contract::alerts::{
    GENERATION, PUSH, deliveries, fact, new_alert, nth, transition,
};
use polyzing_store::error::StoreResult;
use polyzing_store::outbox::{ClaimToken, DeliveryQueue as _, LeaseOutcome};
use polyzing_store::rules::{
    AllowedMentions, DestinationPatch, DestinationStore as _, NewDestination, SealedConfig,
};
use polyzing_store::seen::{SeenChange, SeenFactWrite, SeenFacts as _, SeenState};
use polyzing_store::tenancy::TenantStore as _;
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_testkit::tempdir::TempDir;
use serde_json::json;

/// Items per batch: the engine's flush size (A §6.7).
const ITEMS: usize = 256;
/// Batches timed.
const ROUNDS: usize = 400;
/// Batches before timing starts.
const WARMUP: usize = 20;
/// Rounds per line of the latency and backlog over time.
const WINDOW: usize = 50;
/// Rows an actor claims at once.
const CLAIM: u32 = 32;
/// The lease an actor's claim takes.
const LEASE: Duration = Duration::from_secs(60);
/// How long an idle actor waits for a commit before it claims again.
const IDLE: Duration = Duration::from_millis(20);
/// The budget (A §19): a 256-item commit, with its two read queries, under 10 ms at p99.
const BUDGET_P99: Duration = Duration::from_millis(10);

/// The value at `per_mille` thousandths of `sorted`, at the index `per_mille` × (len − 1) / 1000
/// rounded to the nearest whole index (not nearest rank), or zero when it is empty.
pub(crate) fn percentile(sorted: &[Duration], per_mille: usize) -> Duration {
    let Some(last) = sorted.len().checked_sub(1) else {
        return Duration::ZERO;
    };
    sorted[((last * per_mille + 500) / 1_000).min(last)]
}

/// A webhook destination of `tenant` at config generation [`GENERATION`], the one the contract
/// fixtures' delivery rows carry, so `mark_sent` authorizes them.
async fn destination(store: &SqliteStore, tenant: TenantId, name: &str) -> DestinationId {
    let config = |n: u64| SealedConfig {
        sealed: format!("sealed:{name}:{n}").into_bytes(),
        target: format!("https://hooks.test/{name}/{n}"),
    };
    let now = SystemClock.now();
    let new = NewDestination {
        id: DestinationId::new(now),
        kind: DestinationKind::Webhook,
        class: DestinationKind::Webhook.default_class(),
        name: name.parse().unwrap(),
        auto_route: false,
        config: config(1),
        mentions: AllowedMentions::default(),
        digest_every: None,
        digest_max_items: None,
        default_format: None,
        quiet_schedule: None,
    };
    let (id, _) = store
        .create_destination(tenant, &new, &Limits::default(), AuditActor::System, now)
        .await
        .unwrap();
    for n in 2..=GENERATION {
        let patch = DestinationPatch {
            config: Some(config(n)),
            ..DestinationPatch::default()
        };
        store
            .update_destination(tenant, id, &patch, AuditActor::System, now)
            .await
            .unwrap();
    }
    id
}

/// What a batch holds: `facts` public facts, each recorded in `seen_facts`, of which every
/// `fire_every`-th fires an alert with a delivery row per destination. Each is [`ITEMS`] items.
#[derive(Clone, Copy, Debug)]
struct Mix {
    facts: usize,
    fire_every: usize,
}

/// Every fact fires: 128 seen facts and 128 alerts.
const ALERT_HEAVY: Mix = Mix {
    facts: 128,
    fire_every: 1,
};

/// Public market flow, where few facts fire: 248 seen facts and 8 alerts.
const MOSTLY_SEEN: Mix = Mix {
    facts: 248,
    fire_every: 31,
};

/// One batch of `mix`, and its fact keys.
fn batch(
    mix: Mix,
    tenant: TenantId,
    rule: RuleId,
    to: &[(DestinationId, RouteDecision)],
) -> (Batch, Vec<FactKey>) {
    let now = SystemClock.now();
    let mut items = Vec::with_capacity(ITEMS);
    let mut keys = Vec::with_capacity(mix.facts);
    for n in 0..mix.facts {
        let key = fact(now);
        items.push(BatchItem::SeenFact(SeenFactWrite {
            fact_key: key.clone(),
            at: now,
            change: SeenChange::First(SeenState {
                revision: 0,
                content_hash: ContentHash::of_json(&json!({"fact": key.as_str()})),
                block: None,
            }),
        }));
        if n % mix.fire_every == 0 {
            let fired = transition(
                tenant,
                rule,
                &key,
                nth(1),
                TransitionKind::Fired,
                now,
                Severity::Info,
            );
            let rows = deliveries(&fired, to, now);
            items.push(BatchItem::Alert(new_alert(
                tenant,
                &key,
                fired,
                AlertOrigin::Rule,
                rows,
            )));
        }
        keys.push(key);
    }
    assert_eq!(items.len(), ITEMS, "{mix:?}");
    (
        Batch {
            items,
            lane: BatchLane::Facts,
        },
        keys,
    )
}

/// Claims, marks sent and completes `destination`'s rows until `stop`, as an actor whose
/// receiver answers at once; counts the writer jobs it sent and the rows it completed.
async fn actor(
    store: SqliteStore,
    tenant: TenantId,
    destination: DestinationId,
    stop: Arc<AtomicBool>,
    jobs: Arc<AtomicU64>,
    sent: Arc<AtomicU64>,
) -> StoreResult<()> {
    let token = ClaimToken::new(SystemClock.now());
    let mut changes = store.queue_changes().subscribe();
    while !stop.load(Ordering::Relaxed) {
        let rows = store
            .claim(
                tenant,
                destination,
                &token,
                SystemClock.now(),
                LEASE,
                nth(CLAIM),
            )
            .await?;
        jobs.fetch_add(1, Ordering::Relaxed);
        if rows.is_empty() {
            // Woken by the next commit, or by the timeout; either way it claims again.
            let _ = tokio::time::timeout(IDLE, changes.changed()).await;
            continue;
        }
        for row in rows {
            let marked = store
                .mark_sent(tenant, row.id, &token, SystemClock.now())
                .await?;
            assert_eq!(marked, LeaseOutcome::Applied);
            store
                .complete(tenant, row.id, &token, None, SystemClock.now())
                .await?;
            jobs.fetch_add(2, Ordering::Relaxed);
            sent.fetch_add(1, Ordering::Relaxed);
        }
    }
    Ok(())
}

/// What [`measure`] found.
struct Measured {
    /// Each timed round, queries and commit together, sorted.
    rounds: Vec<Duration>,
    /// The two queries of each round, sorted.
    queries: Vec<Duration>,
    /// Per [`WINDOW`] rounds: the slowest round and the rows committed but not yet completed at
    /// its end.
    windows: Vec<(Duration, u64)>,
    /// COMMITs on the write connection while the rounds ran.
    commits: u64,
    /// Writer jobs sent meanwhile: one per batch, and the actors'.
    jobs: u64,
    /// Rows the actors completed meanwhile.
    sent: u64,
    /// How long the timed rounds took together.
    elapsed: Duration,
}

/// Runs [`WARMUP`] then [`ROUNDS`] batches of `mix` on a fresh store, with an actor per destination
/// when `deliveries` is true.
async fn measure(mix: Mix, deliveries: bool) -> Measured {
    let dir = TempDir::new().unwrap();
    let store = SqliteStore::open(&dir.path().join("polyzing.db"), Arc::new(SystemClock))
        .await
        .unwrap();
    let tenant = store
        .ensure_default_tenant(SystemClock.now())
        .await
        .unwrap();
    let rule = RuleId::new(SystemClock.now());
    let hooks = [
        destination(&store, tenant, "First").await,
        destination(&store, tenant, "Second").await,
    ];
    let to: Vec<_> = hooks.iter().map(|hook| (*hook, PUSH)).collect();

    let stop = Arc::new(AtomicBool::new(false));
    let jobs = Arc::new(AtomicU64::new(0));
    let sent = Arc::new(AtomicU64::new(0));
    let actors: Vec<_> = hooks
        .iter()
        .filter(|_| deliveries)
        .map(|hook| {
            tokio::spawn(actor(
                store.clone(),
                tenant,
                *hook,
                Arc::clone(&stop),
                Arc::clone(&jobs),
                Arc::clone(&sent),
            ))
        })
        .collect();

    let mut rounds = Vec::with_capacity(ROUNDS);
    let mut queries = Vec::with_capacity(ROUNDS);
    let mut started = None;
    let rows_per_batch = u64::try_from(mix.facts.div_ceil(mix.fire_every) * to.len()).unwrap();
    let mut windows = Vec::new();
    let (mut committed, mut slowest) = (0, Duration::ZERO);
    for round in 0..WARMUP + ROUNDS {
        if round == WARMUP {
            started = Some((
                SystemClock.now(),
                store.writer().stats().commits,
                jobs.load(Ordering::Relaxed),
                sent.load(Ordering::Relaxed),
            ));
        }
        let (batch, keys) = batch(mix, tenant, rule, &to);
        let begun = SystemClock.now();
        let seen = store.lookup(&keys, begun).await.unwrap();
        let alerts = store.alerts_for_facts(&keys).await.unwrap();
        assert!(seen.is_empty() && alerts.is_empty());
        let queried = SystemClock.now();
        store.commit_batch(batch).await.unwrap();
        let took = SystemClock.now().saturating_duration_since(begun);
        committed += rows_per_batch;
        if round >= WARMUP {
            rounds.push(took);
            queries.push(queried.saturating_duration_since(begun));
            slowest = slowest.max(took);
            if (round - WARMUP + 1).is_multiple_of(WINDOW) {
                let backlog = committed.saturating_sub(sent.load(Ordering::Relaxed));
                windows.push((slowest, backlog));
                slowest = Duration::ZERO;
            }
        }
    }
    let (from, commits_before, jobs_before, sent_before) = started.unwrap();
    let elapsed = SystemClock.now().saturating_duration_since(from);
    let commits = store.writer().stats().commits - commits_before;
    let jobs = jobs.load(Ordering::Relaxed) - jobs_before + u64::try_from(ROUNDS).unwrap();
    let sent = sent.load(Ordering::Relaxed) - sent_before;
    stop.store(true, Ordering::Relaxed);
    for actor in actors {
        actor.await.unwrap().unwrap();
    }
    store.close().await.unwrap();
    rounds.sort_unstable();
    queries.sort_unstable();
    Measured {
        rounds,
        queries,
        windows,
        commits,
        jobs,
        sent,
        elapsed,
    }
}

fn report(name: &str, measured: &Measured) {
    let Measured {
        rounds,
        queries,
        windows,
        commits,
        jobs,
        sent,
        elapsed,
    } = measured;
    println!(
        "{name}: rounds {ROUNDS}, p50 {:?}, p95 {:?}, p99 {:?}, max {:?} (budget p99 {BUDGET_P99:?}); the two queries p50 {:?}, p99 {:?}",
        percentile(rounds, 500),
        percentile(rounds, 950),
        percentile(rounds, 990),
        rounds.last().copied().unwrap_or_default(),
        percentile(queries, 500),
        percentile(queries, 990),
    );
    println!(
        "{name}: {commits} COMMITs for {jobs} writer jobs ({:.2} jobs per COMMIT) in {elapsed:?}; {sent} deliveries completed meanwhile",
        *jobs as f64 / (*commits).max(1) as f64,
    );
    let lines: Vec<_> = windows
        .iter()
        .map(|(slowest, backlog)| format!("{} ms/{backlog}", slowest.as_millis()))
        .collect();
    println!(
        "{name}: per {WINDOW} rounds, slowest round ms / rows not yet completed: {}",
        lines.join(", ")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "benchmark: run in release with --ignored --nocapture"]
async fn a_256_item_commit_with_its_queries_and_deliveries_running() {
    for (name, mix) in [("alert_heavy", ALERT_HEAVY), ("mostly_seen", MOSTLY_SEEN)] {
        let alone = measure(mix, false).await;
        report(&format!("commit_256 {name} alone"), &alone);
        let busy = measure(mix, true).await;
        report(&format!("commit_256 {name} with deliveries"), &busy);
        assert!(
            busy.sent > 0,
            "no delivery completed while the batches committed"
        );
    }
}
