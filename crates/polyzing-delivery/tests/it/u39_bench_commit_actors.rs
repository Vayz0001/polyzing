//! U39: commit latency of one engine batch of 256 inputs under synchronous=FULL, with the
//! production delivery actors running. #[ignore] benchmarks.
//!
//! A §19's "256-item commit" is read as the engine's batch: up to 256 lane items, flushed at 256
//! (A §6.7). Each round is one such batch of 256 public trade legs: the two read queries of A §6.7
//! for their fact keys (`SeenFacts::lookup`, `AlertStore::alerts_for_facts`), then
//! `commit_batch` with a `seen_facts` row per leg and, for each leg that fires, its public event
//! row and an alert with a delivery row to each of two webhook destinations. Rule counters and
//! usage increments are left out. A [`Mix`] says how many legs fire.
//!
//! Meanwhile `run_actors`, the actors the app runs, deliver every row: claims, `mark_sent` and
//! the recorded outcome go to the same writer, which groups them with the batches. The sender is a
//! stand-in that answers `Sent` at once, so delivery runs as fast as the actors and the writer
//! allow and no request leaves the process. The run without actors gives the batch alone.
//!
//! Reported: each round's latency, queries and commit together; the COMMITs, batches and rows
//! sent; an estimate of the writer jobs per COMMIT (a batch, plus two per sent row, taken to be
//! `mark_sent` and the outcome, which this test does not count one by one; claims are not counted); and per [`WINDOW`] rounds the slowest round and the
//! backlog of committed rows not yet sent, since the actors' claim query costs more as a
//! destination's rows grow. Times come from `SystemClock` in whole milliseconds. Run with
//! `cargo test --release -p polyzing-delivery --test it u39_bench -- --ignored --nocapture`.

#![cfg(test)]

use std::num::NonZeroU32;
use std::str::FromStr as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use futures_util::future::BoxFuture;
use polyzing_core::clock::{Clock, SystemClock, UtcMillis};
use polyzing_core::destination::DestinationKind;
use polyzing_core::entitlements::Limits;
use polyzing_core::event::alert::{
    AlertTransition, TransitionKind, alert_id, delivery_id, transition_id,
};
use polyzing_core::event::envelope::Finality;
use polyzing_core::event::fact::{ContentHash, FactKey};
use polyzing_core::ids::{DestinationId, EventId, RuleId, RuleVersion, TenantId};
use polyzing_core::rules::policy::{Notify, RouteDecision, RouteOutcome};
use polyzing_core::seams::stop_signal;
use polyzing_core::severity::Severity;
use polyzing_delivery::actor::{ActorDeps, Wakes, run_actors};
use polyzing_delivery::kinds::KindRegistry;
use polyzing_delivery::registry::{SendOutcome, SendRequest, Sender};
use polyzing_store::alerts::{AlertOrigin, AlertStore as _, NewAlert};
use polyzing_store::auth::AuditActor;
use polyzing_store::batch::{Batch, BatchCommitter as _, BatchItem, BatchLane};
use polyzing_store::events::{EventOrigin, NewEvent};
use polyzing_store::outbox::NewDelivery;
use polyzing_store::rules::{AllowedMentions, DestinationStore as _, NewDestination, SealedConfig};
use polyzing_store::seen::{SeenChange, SeenFactWrite, SeenFacts as _, SeenState};
use polyzing_store::tenancy::TenantStore as _;
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_testkit::tempdir::TempDir;
use serde_json::{Map, Value, json};

use crate::u15b_actor::FakeEngine;

/// Engine inputs per batch: the engine's flush size (A §6.7).
const INPUTS: usize = 256;
/// Batches timed.
const ROUNDS: usize = 400;
/// Batches before timing starts.
const WARMUP: usize = 20;
/// Rounds per line of the latency and backlog over time.
const WINDOW: usize = 50;
/// The budget (A §19): a 256-item commit, with its two read queries, under 10 ms at p99.
const BUDGET_P99: Duration = Duration::from_millis(10);
/// A token id of the recorded catalogue's shape: 77 decimal digits.
const TOKEN: &str = "71321045679252212594626385532706912750332728571942532289631379312455583992563";

/// Sent now, with a push notification.
const PUSH: RouteDecision = RouteDecision {
    outcome: RouteOutcome::Pending(Notify::Push),
    digest: None,
};

/// How many of a batch's legs fire: every `fire_every`-th.
#[derive(Clone, Copy, Debug)]
struct Mix {
    name: &'static str,
    fire_every: usize,
}

/// Public market flow, where few legs fire: 8 alerts in a batch.
const MARKET_FLOW: Mix = Mix {
    name: "market_flow",
    fire_every: 32,
};

/// Half the legs fire: 128 alerts, 256 delivery rows.
const HALF_FIRE: Mix = Mix {
    name: "half_fire",
    fire_every: 2,
};

/// The value at `per_mille` thousandths of `sorted`, at the index `per_mille` × (len − 1) / 1000
/// rounded to the nearest whole index (not nearest rank), or zero when it is empty.
fn percentile(sorted: &[Duration], per_mille: usize) -> Duration {
    let Some(last) = sorted.len().checked_sub(1) else {
        return Duration::ZERO;
    };
    sorted[((last * per_mille + 500) / 1_000).min(last)]
}

/// A receiver that accepts every request at once, counting them.
#[derive(Default)]
struct Accepting {
    sent: AtomicU64,
}

impl Sender for Accepting {
    fn send<'a>(&'a self, _request: SendRequest<'a>) -> BoxFuture<'a, SendOutcome> {
        self.sent.fetch_add(1, Ordering::Relaxed);
        Box::pin(std::future::ready(SendOutcome::Sent(None)))
    }
}

/// A webhook destination of `tenant`, and the config generation its rows carry.
async fn destination(store: &SqliteStore, tenant: TenantId, name: &str) -> (DestinationId, u64) {
    let now = SystemClock.now();
    let new = NewDestination {
        id: DestinationId::new(now),
        kind: DestinationKind::Webhook,
        class: DestinationKind::Webhook.default_class(),
        name: name.parse().unwrap(),
        auto_route: false,
        config: SealedConfig {
            sealed: format!("sealed:{name}").into_bytes(),
            target: format!("https://hooks.test/{name}"),
        },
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
    let stored = store.destination(tenant, id).await.unwrap().unwrap();
    (id, stored.config_generation)
}

/// Trade leg `n`'s fact key and payload.
fn leg(n: u64) -> (FactKey, Value) {
    let tx = format!("0x{n:064x}");
    let wallet = format!("0x{:040x}", n % 997);
    let key = FactKey::from_str(&format!("leg:137:{tx}:{wallet}:{TOKEN}:buy:taker")).unwrap();
    let payload = json!({
        "schema": "polyzing.event/v1",
        "type": "trade_leg",
        "fact_key": key.as_str(),
        "wallet": wallet,
        "role": "taker",
        "side": "buy",
        "token": TOKEN,
        "price": "0.53",
        "size": "120.000000",
        "notional_usd": "63.600000",
        "fills": 1,
        "tx": tx,
        "block": 70_000_000 + n / 22,
        "market": "0xa203cc908da0d417590e01f89fb651a335650d6b797da76ac28726d5f8c7610b",
    });
    (key, payload)
}

/// One batch of `mix` from leg `first` on, its fact keys and its delivery rows.
fn batch(
    mix: Mix,
    first: u64,
    tenant: TenantId,
    rule: RuleId,
    to: &[(DestinationId, u64)],
) -> (Batch, Vec<FactKey>, u64) {
    let now = SystemClock.now();
    let mut items = Vec::new();
    let mut keys = Vec::with_capacity(INPUTS);
    let mut rows = 0;
    for (n, offset) in (first..).zip(0..INPUTS) {
        let (key, payload) = leg(n);
        let hash = ContentHash::of_json(&payload);
        items.push(BatchItem::SeenFact(SeenFactWrite {
            fact_key: key.clone(),
            at: now,
            change: SeenChange::First(SeenState {
                revision: 0,
                content_hash: hash,
                block: None,
            }),
        }));
        if offset.is_multiple_of(mix.fire_every) {
            let event = EventId::new(now);
            let facts: Map<String, Value> = payload.as_object().cloned().unwrap_or_default();
            items.push(BatchItem::Event(NewEvent {
                id: event,
                origin: EventOrigin::Public,
                fact_key: key.clone(),
                revision: 0,
                kind: "trade_leg".to_owned(),
                occurred_at: now,
                observed_at: now,
                payload,
                content_hash: hash,
            }));
            let alert = alert_id(tenant, rule, &key);
            let fired = AlertTransition {
                alert_id: alert,
                id: transition_id(alert, NonZeroU32::MIN),
                n: NonZeroU32::MIN,
                kind: TransitionKind::Fired,
                at: now,
                rule_id: rule,
                rule_version: RuleVersion::FIRST,
                severity: Severity::Info,
                facts,
                corrects: None,
            };
            let deliveries: Vec<_> = to
                .iter()
                .map(|(destination, generation)| NewDelivery {
                    id: delivery_id(fired.id, *destination),
                    transition: fired.id,
                    destination: *destination,
                    destination_kind: DestinationKind::Webhook,
                    destination_generation: *generation,
                    decision: PUSH,
                    render_spec: json!({"class": "machine", "include_event": false}),
                    due_at: now,
                })
                .collect();
            rows += u64::try_from(deliveries.len()).unwrap();
            items.push(BatchItem::Alert(NewAlert {
                tenant,
                fact_key: key.clone(),
                fact_revision: 0,
                content_hash: hash,
                finality: Finality::NotApplicable,
                origin: AlertOrigin::Rule,
                fired,
                event: Some(event),
                deliveries,
            }));
        }
        keys.push(key);
    }
    let batch = Batch {
        items,
        lane: BatchLane::Facts,
    };
    (batch, keys, rows)
}

/// One window of [`WINDOW`] rounds: its slowest round and the rows committed but not yet sent
/// at its end.
struct Window {
    slowest: Duration,
    backlog: u64,
}

/// What [`measure`] found.
struct Measured {
    /// Each timed round, queries and commit together, sorted.
    rounds: Vec<Duration>,
    /// The two queries of each round, sorted.
    queries: Vec<Duration>,
    windows: Vec<Window>,
    /// COMMITs on the write connection while the rounds ran.
    commits: u64,
    /// Rows the actors sent meanwhile.
    sent: u64,
    /// Delivery rows the timed rounds committed.
    rows: u64,
    /// How long the timed rounds took together.
    elapsed: Duration,
}

/// Runs [`WARMUP`] then [`ROUNDS`] batches of `mix` on a fresh store, with the delivery actors
/// when `actors` is true.
async fn measure(mix: Mix, actors: bool) -> Measured {
    let dir = TempDir::new().unwrap();
    let store = SqliteStore::open(&dir.path().join("polyzing.db"), Arc::new(SystemClock))
        .await
        .unwrap();
    let tenant = store
        .ensure_default_tenant(SystemClock.now())
        .await
        .unwrap();
    let rule = RuleId::new(SystemClock.now());
    let to = [
        destination(&store, tenant, "First").await,
        destination(&store, tenant, "Second").await,
    ];

    let accepting = Arc::new(Accepting::default());
    let (trigger, signal) = stop_signal();
    let running = actors.then(|| {
        let sender: Arc<dyn Sender> = accepting.clone();
        let deps = ActorDeps {
            store: store.clone(),
            clock: Arc::new(SystemClock),
            senders: KindRegistry::from_contributions([(DestinationKind::Webhook, sender)])
                .unwrap(),
            engine: Arc::new(FakeEngine::default()),
            wakes: Wakes {
                commits: store.writer().high_water(),
                queue: store.queue_changes().subscribe(),
            },
        };
        tokio::spawn(run_actors(deps, signal))
    });

    let mut rounds = Vec::with_capacity(ROUNDS);
    let mut queries = Vec::with_capacity(ROUNDS);
    let mut windows = Vec::new();
    let (mut committed, mut timed_rows, mut slowest) = (0, 0, Duration::ZERO);
    let mut started: Option<(UtcMillis, u64, u64)> = None;
    for round in 0..WARMUP + ROUNDS {
        if round == WARMUP {
            started = Some((
                SystemClock.now(),
                store.writer().stats().commits,
                accepting.sent.load(Ordering::Relaxed),
            ));
        }
        let first = u64::try_from(round * INPUTS).unwrap();
        let (batch, keys, rows) = batch(mix, first, tenant, rule, &to);
        let begun = SystemClock.now();
        let seen = store.lookup(&keys, begun).await.unwrap();
        let alerts = store.alerts_for_facts(&keys).await.unwrap();
        assert!(seen.is_empty() && alerts.is_empty());
        let queried = SystemClock.now();
        store.commit_batch(batch).await.unwrap();
        let took = SystemClock.now().saturating_duration_since(begun);
        committed += rows;
        if round >= WARMUP {
            rounds.push(took);
            queries.push(queried.saturating_duration_since(begun));
            timed_rows += rows;
            slowest = slowest.max(took);
            if (round - WARMUP + 1).is_multiple_of(WINDOW) {
                let sent = accepting.sent.load(Ordering::Relaxed);
                windows.push(Window {
                    slowest,
                    backlog: committed.saturating_sub(sent),
                });
                slowest = Duration::ZERO;
            }
        }
    }
    let (from, commits_before, sent_before) = started.unwrap();
    let elapsed = SystemClock.now().saturating_duration_since(from);
    let commits = store.writer().stats().commits - commits_before;
    let sent = accepting.sent.load(Ordering::Relaxed) - sent_before;
    trigger.stop();
    if let Some(running) = running {
        running.await.unwrap().unwrap();
    }
    rounds.sort_unstable();
    queries.sort_unstable();
    Measured {
        rounds,
        queries,
        windows,
        commits,
        sent,
        rows: timed_rows,
        elapsed,
    }
}

fn report(name: &str, measured: &Measured) {
    let Measured {
        rounds,
        queries,
        windows,
        commits,
        sent,
        rows,
        elapsed,
    } = measured;
    println!(
        "commit_engine {name}: {ROUNDS} batches of {INPUTS} inputs, p50 {:?}, p95 {:?}, p99 {:?}, max {:?} (budget p99 {BUDGET_P99:?}); the two queries p50 {:?}, p99 {:?}",
        percentile(rounds, 500),
        percentile(rounds, 950),
        percentile(rounds, 990),
        rounds.last().copied().unwrap_or_default(),
        percentile(queries, 500),
        percentile(queries, 990),
    );
    let jobs = u64::try_from(rounds.len()).unwrap() + 2 * sent;
    println!(
        "commit_engine {name}: {commits} COMMITs for {ROUNDS} batches in {elapsed:?}; {rows} delivery rows committed, {sent} sent meanwhile; about {:.2} writer jobs per COMMIT (estimate: batches plus twice the rows sent, claims left out)",
        jobs as f64 / (*commits).max(1) as f64,
    );
    let lines: Vec<_> = windows
        .iter()
        .map(|window| format!("{} ms/{}", window.slowest.as_millis(), window.backlog))
        .collect();
    println!(
        "commit_engine {name}: per {WINDOW} batches, slowest batch ms / rows not yet sent: {}",
        lines.join(", ")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "benchmark: run in release with --ignored --nocapture"]
async fn a_256_input_batch_commit_with_the_delivery_actors_running() {
    for mix in [MARKET_FLOW, HALF_FIRE] {
        let alone = measure(mix, false).await;
        report(&format!("{} alone", mix.name), &alone);
        let busy = measure(mix, true).await;
        report(&format!("{} with actors", mix.name), &busy);
        assert!(
            busy.sent > 0,
            "no delivery was sent while the batches committed"
        );
    }
}
