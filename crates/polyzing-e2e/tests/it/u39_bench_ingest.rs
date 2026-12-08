//! U39: ingest throughput, 500 events/s and bursts of 2,000. #[ignore] benchmarks.
//!
//! An app runs in-process on the host clock with the M1 scenario: every event matches the tiered
//! rule and fires an alert with one delivery row to a signed webhook and one to a Discord webhook
//! (fakes on loopback). The per-key API rate is raised to [`UNLIMITED_RATE`] so the token bucket
//! (50/s, burst 100 by default, A §8.4) does not decide the number: what is measured is what the
//! web, the engine and the writer sustain.
//!
//! - Sustained: [`SUSTAINED`] single-event posts from [`CLIENTS`] concurrent clients.
//! - Burst: [`BURST`] single-event posts started at once. A full lane would answer 503 with
//!   `Retry-After`; every answer is counted by status and none is retried.
//! - Batched: requests of `IngestBatch::MAX_EVENTS` events.
//!
//! Each rate counts the events the API answered `created` for (a 201, or a `created` result in a
//! batch's 200), not the events posted.
//!
//! DB growth: the database file after a clean stop and a checkpoint, before and after the runs,
//! divided by the alerts the runs committed, gives the bytes per 10,000 alerts (A §19: under 50 MB
//! a day at 10,000 alerts a day). The alerts and their delivery rows are counted through the API.
//! Retention, which prunes later, is not counted. Times come from `SystemClock`, in whole
//! milliseconds. Run with `cargo test --release -p polyzing-e2e --test it u39_bench -- --ignored
//! --nocapture --test-threads=1`.

#![cfg(test)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use polyzing_app::config::limits::{API_BURST, API_RATE};
use polyzing_core::clock::{Clock, SystemClock};
use polyzing_core::seams::IngestBatch;
use futures_util::{StreamExt as _, stream};
use polyzing_e2e::app::{Auth, Client, Reply};
use polyzing_e2e::scenario::{deliveries, ingest, payment, transitions};
use serde_json::{Value, json};

use crate::u39_bench_delivery::World;

/// The API rate and burst the runs use, so the per-key bucket never refuses.
const UNLIMITED_RATE: &str = "1000000";
const SUSTAINED: usize = 10_000;
const CLIENTS: usize = 32;
const BURST: usize = 2_000;
/// Batched requests, each of `IngestBatch::MAX_EVENTS` events.
const BATCHES: usize = 100;
/// The budgets (A §19).
const BUDGET_PER_SECOND: u64 = 500;
const BUDGET_GROWTH_MB_PER_10K: u64 = 50;

fn per_second(count: usize, took: Duration) -> u64 {
    u64::try_from(count).unwrap() * 1_000 / u64::try_from(took.as_millis().max(1)).unwrap()
}

/// The status [`post_all`] counts a request under when it got no HTTP answer at all.
const NO_ANSWER: u16 = 0;

/// What [`post_all`] got back.
#[derive(Debug, Default)]
struct Answers {
    /// Requests by status, those the client gave up on under [`NO_ANSWER`].
    statuses: BTreeMap<u16, usize>,
    /// Events the API answered `created` for: a 201, or a `created` result in a batch's 200.
    /// A duplicate or a conflict is not counted.
    created: usize,
}

impl Answers {
    fn add(&mut self, other: Self) {
        for (status, count) in other.statuses {
            *self.statuses.entry(status).or_default() += count;
        }
        self.created += other.created;
    }
}

/// The events `reply` says were created.
fn created_in(reply: &Reply) -> usize {
    match reply.status {
        201 => 1,
        200 => reply.json()["results"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|result| result["status"] == "created")
            .count(),
        _ => 0,
    }
}

/// Posts every body `bodies` yields from `clients` concurrent clients, and counts the answers
/// by status and the events created.
async fn post_all(
    client: &Client,
    key: &str,
    bodies: Arc<Vec<Value>>,
    clients: usize,
) -> Answers {
    let next = Arc::new(AtomicUsize::new(0));
    let workers: Vec<_> = (0..clients)
        .map(|_| {
            let (client, key, bodies, next) = (
                client.clone(),
                key.to_owned(),
                Arc::clone(&bodies),
                Arc::clone(&next),
            );
            tokio::spawn(async move {
                let mut answers = Answers::default();
                loop {
                    let n = next.fetch_add(1, Ordering::Relaxed);
                    let Some(body) = bodies.get(n) else {
                        return answers;
                    };
                    let (status, created) = match ingest(&client, &key, body).await {
                        Ok(reply) => (reply.status, created_in(&reply)),
                        Err(_) => (NO_ANSWER, 0),
                    };
                    *answers.statuses.entry(status).or_default() += 1;
                    answers.created += created;
                }
            })
        })
        .collect();
    let mut answers = Answers::default();
    for worker in workers {
        answers.add(worker.await.unwrap());
    }
    answers
}

/// The alerts committed so far and their delivery rows, read through the API with `auth`.
async fn alerts_and_rows(client: &Client, auth: Auth<'_>) -> (usize, usize) {
    let alerts: BTreeSet<String> = transitions(client, auth)
        .await
        .unwrap()
        .iter()
        .map(|transition| transition["alert_id"].as_str().unwrap().to_owned())
        .collect();
    let rows: usize = stream::iter(&alerts)
        .map(|alert| async move { deliveries(client, auth, alert).await.unwrap().len() })
        .buffer_unordered(CLIENTS)
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .sum();
    (alerts.len(), rows)
}

fn events(prefix: &str, count: usize) -> Vec<Value> {
    (0..count)
        .map(|n| payment(&format!("{prefix}-{n}"), "250"))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "benchmark: run in release with --ignored --nocapture --test-threads=1"]
async fn ingest_sustained_bursts_batches_and_db_growth() {
    let world = World::new().await;
    let limits = [(API_RATE, UNLIMITED_RATE), (API_BURST, UNLIMITED_RATE)];
    let app = world.start(&limits).await;
    let (client, _, setup) = world.set_up(&app).await;
    let (alerts_before, rows_before) = alerts_and_rows(&client, setup.reading()).await;
    app.stop().await.unwrap().unwrap();
    let before = world.checkpointed_database_bytes().await;

    let app = world.start(&limits).await;
    let client = Client::new(app.addr()).unwrap();

    let begun = SystemClock.now();
    let answers = post_all(
        &client,
        &setup.key,
        Arc::new(events("sustained", SUSTAINED)),
        CLIENTS,
    )
    .await;
    let took = SystemClock.now().saturating_duration_since(begun);
    println!(
        "ingest sustained: {SUSTAINED} single-event posts from {CLIENTS} clients in {took:?}: {} created, {} created events/s (budget {BUDGET_PER_SECOND}/s); answers {:?}",
        answers.created,
        per_second(answers.created, took),
        answers.statuses
    );

    let begun = SystemClock.now();
    let answers = post_all(&client, &setup.key, Arc::new(events("burst", BURST)), BURST).await;
    let took = SystemClock.now().saturating_duration_since(begun);
    println!(
        "ingest burst: {BURST} single-event posts at once, all answered in {took:?}: {} created, {} created events/s; answers {:?}",
        answers.created,
        per_second(answers.created, took),
        answers.statuses
    );

    let batches: Vec<_> = (0..BATCHES)
        .map(|n| json!({"events": events(&format!("batch-{n}"), IngestBatch::MAX_EVENTS)}))
        .collect();
    let begun = SystemClock.now();
    let answers = post_all(&client, &setup.key, Arc::new(batches), CLIENTS.min(BATCHES)).await;
    let took = SystemClock.now().saturating_duration_since(begun);
    println!(
        "ingest batched: {BATCHES} posts of {} events in {took:?}: {} created, {} created events/s; answers {:?}",
        IngestBatch::MAX_EVENTS,
        answers.created,
        per_second(answers.created, took),
        answers.statuses
    );

    let (alerts, rows) = alerts_and_rows(&client, setup.reading()).await;
    let alerts = alerts - alerts_before;
    let rows = rows - rows_before;
    app.stop().await.unwrap().unwrap();
    let wal = world.wal_bytes();
    let after = world.checkpointed_database_bytes().await;
    let per_10k = (after - before) * 10_000 / u64::try_from(alerts.max(1)).unwrap();
    println!("db_growth: the WAL left after the app stopped: {wal} bytes");
    println!(
        "db_growth: {before} -> {after} bytes for {alerts} alerts and {rows} delivery rows committed by the runs: {} MB per 10,000 alerts (budget {BUDGET_GROWTH_MB_PER_10K} MB a day at 10,000 alerts a day)",
        per_10k / 1_000_000
    );
    assert!(alerts > 0);
}
