//! U39: ingest throughput, 500 events/s and bursts of 2,000. #[ignore] benchmarks.
//!
//! An app runs in-process on the host clock with the M1 scenario: every event matches the tiered
//! rule and fires an alert with one delivery row to a signed webhook and one to a Discord webhook
//! (fakes on loopback). The per-key API rate is raised to [`UNLIMITED_RATE`] so the token bucket
//! (50/s, burst 100 by default, A §8.4) does not decide the number: what is measured is what the
//! web, the engine and the writer sustain.
//!
//! - Sustained: [`SUSTAINED`] single-event posts from [`CLIENTS`] concurrent clients.
//! - Burst: [`BURST`] single-event posts started at once; every answer is counted by status, as a
//!   full lane answers 503 with `Retry-After` and the client retries.
//! - Batched: requests of `IngestBatch::MAX_EVENTS` events.
//!
//! DB growth: the database file after a clean stop and a checkpoint, before and after the runs,
//! divided by the alerts they fired, gives the bytes per 10,000 alerts (A §19: under 50 MB a day at 10,000 alerts
//! a day). Retention, which prunes later, is not counted. Times come from `SystemClock`, in whole
//! milliseconds. Run with `cargo test --release -p polyzing-e2e --test it u39_bench -- --ignored
//! --nocapture --test-threads=1`.

#![cfg(test)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use polyzing_app::config::limits::{API_BURST, API_RATE};
use polyzing_core::clock::{Clock, SystemClock};
use polyzing_core::seams::IngestBatch;
use polyzing_e2e::app::Client;
use polyzing_e2e::scenario::{ingest, payment};
use serde_json::json;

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

/// Posts every body `bodies` yields from `clients` concurrent clients, and counts the answers
/// by status, requests the client gave up on under [`NO_ANSWER`].
async fn post_all(
    client: &Client,
    key: &str,
    bodies: Arc<Vec<serde_json::Value>>,
    clients: usize,
) -> BTreeMap<u16, usize> {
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
                let mut statuses = BTreeMap::<u16, usize>::new();
                loop {
                    let n = next.fetch_add(1, Ordering::Relaxed);
                    let Some(body) = bodies.get(n) else {
                        return statuses;
                    };
                    let status = match ingest(&client, &key, body).await {
                        Ok(reply) => reply.status,
                        Err(_) => NO_ANSWER,
                    };
                    *statuses.entry(status).or_default() += 1;
                }
            })
        })
        .collect();
    let mut statuses = BTreeMap::new();
    for worker in workers {
        for (status, count) in worker.await.unwrap() {
            *statuses.entry(status).or_default() += count;
        }
    }
    statuses
}

fn events(prefix: &str, count: usize) -> Vec<serde_json::Value> {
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
    let (_, _, setup) = world.set_up(&app).await;
    app.stop().await.unwrap().unwrap();
    let before = world.checkpointed_database_bytes().await;

    let app = world.start(&limits).await;
    let client = Client::new(app.addr()).unwrap();

    let begun = SystemClock.now();
    let statuses = post_all(
        &client,
        &setup.key,
        Arc::new(events("sustained", SUSTAINED)),
        CLIENTS,
    )
    .await;
    let took = SystemClock.now().saturating_duration_since(begun);
    println!(
        "ingest sustained: {SUSTAINED} single-event posts from {CLIENTS} clients in {took:?}: {} events/s (budget {BUDGET_PER_SECOND}/s); answers {statuses:?}",
        per_second(SUSTAINED, took)
    );
    let created = statuses.get(&201).copied().unwrap_or(0);

    let begun = SystemClock.now();
    let statuses = post_all(&client, &setup.key, Arc::new(events("burst", BURST)), BURST).await;
    let took = SystemClock.now().saturating_duration_since(begun);
    println!(
        "ingest burst: {BURST} single-event posts at once, all answered in {took:?} ({} events/s); answers {statuses:?}",
        per_second(BURST, took)
    );
    let created = created + statuses.get(&201).copied().unwrap_or(0);

    let batches: Vec<_> = (0..BATCHES)
        .map(|n| json!({"events": events(&format!("batch-{n}"), IngestBatch::MAX_EVENTS)}))
        .collect();
    let begun = SystemClock.now();
    let statuses = post_all(&client, &setup.key, Arc::new(batches), CLIENTS.min(BATCHES)).await;
    let took = SystemClock.now().saturating_duration_since(begun);
    let batched = BATCHES * IngestBatch::MAX_EVENTS;
    println!(
        "ingest batched: {BATCHES} posts of {} events in {took:?}: {} events/s; answers {statuses:?}",
        IngestBatch::MAX_EVENTS,
        per_second(batched, took)
    );
    let created = created + statuses.get(&200).copied().unwrap_or(0) * IngestBatch::MAX_EVENTS;

    app.stop().await.unwrap().unwrap();
    let wal = world.wal_bytes();
    let after = world.checkpointed_database_bytes().await;
    let per_10k = (after - before) * 10_000 / u64::try_from(created.max(1)).unwrap();
    println!("db_growth: the WAL left after the app stopped: {wal} bytes");
    println!(
        "db_growth: {before} -> {after} bytes for about {created} alerts with 2 delivery rows each: {} MB per 10,000 alerts (budget {BUDGET_GROWTH_MB_PER_10K} MB a day at 10,000 alerts a day)",
        per_10k / 1_000_000
    );
    assert!(created > 0);
}
