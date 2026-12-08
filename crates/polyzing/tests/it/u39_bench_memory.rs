//! U39: RSS at 600 book tokens, 10,000 rules and 1,000 wallets. #[ignore] benchmark.
//!
//! The app runs in-process through `run_with` on the host clock with the fakes of
//! `u39_bench_latency`. Through the API it gets 600 `book.price_move` rules, one per token of the
//! recorded first CLOB frame, which the fake CLOB then sends, so 600 books are built; a wallet list
//! of 1,000 wallets with one `position.changed` rule on it, so S2 and S3 subscribe them and
//! seeding starts (at the Data API budget's pace, so not every wallet is seeded when measured); and
//! 9,399 connector rules: 10,000 rules in all.
//!
//! The process's RSS (`VmRSS` in `/proc/self/status`) is read before the app starts, with only
//! the test harness and the fakes, once it started empty, once the rules and wallets are made, and
//! after the books came and the app ran [`SETTLE`] with that load; the difference from the first
//! is the app's share. `VmHWM` is the peak. The allocator's arenas count too: run once more with
//! `MALLOC_ARENA_MAX=2` to see how much of the RSS is glibc keeping freed memory. Run with `cargo test --release -p polyzing --test it
//! u39_bench_memory -- --ignored --nocapture`.

#![cfg(test)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use polyzing_core::clock::{Clock, SystemClock};
use polyzing_e2e::scenario::tiered_rule;
use polyzing_testkit::tempdir::TempDir;
use serde_json::{Value, json};

use crate::u39_bench_latency::{Fakes, answer, empty_page, post};

const BOOK_TOKENS: usize = 600;
const WALLETS: usize = 1_000;
const RULES: usize = 10_000;
/// Rules created at once.
const CLIENTS: usize = 8;
/// How long the app runs with its load before RSS is read.
const SETTLE: Duration = Duration::from_secs(60);
/// The budget (A §19).
const BUDGET_MB: u64 = 300;
/// The members one list request takes at most (`MAX_LIST_VALUES`).
const MEMBERS_PER_REQUEST: usize = 500;

const FIRST_FRAME: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../polyzing-testkit/fixtures/clob/market_first_frame.json"
));
const POSITIONS_PAGE: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../polyzing-testkit/fixtures/data_api/v2_positions_open_p1.json"
));

/// A field of `/proc/self/status` in kB.
fn status_kb(field: &str) -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|line| line.starts_with(field)).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

fn wallet(n: usize) -> String {
    format!("0x{:040x}", 0xa000_0000_usize + n)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "benchmark: several minutes of real time; run in release with --ignored --nocapture"]
async fn rss_at_600_book_tokens_10k_rules_and_1000_wallets() {
    let fakes = Fakes::spawn().await;
    let positions = empty_page(POSITIONS_PAGE);
    fakes
        .data
        .on("/v2/positions", move |_| answer(200, positions.clone()));
    fakes.data.on("/v2/resolutions", |_| {
        answer(200, br#"{"data":[]}"#.to_vec())
    });
    let frame: Vec<Value> = serde_json::from_str(FIRST_FRAME).unwrap();
    let tokens: Vec<String> = frame
        .iter()
        .take(BOOK_TOKENS)
        .map(|book| book["asset_id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(tokens.len(), BOOK_TOKENS);
    let before_kb = status_kb("VmRSS:");

    let dir = TempDir::new().unwrap();
    let (app, client, session) = fakes.start(dir.path()).await;
    let started_kb = status_kb("VmRSS:");
    let begun = SystemClock.now();

    let list = post(
        &client,
        &session,
        "/v1/lists",
        &json!({"name": "Followed", "kind": "wallets"}),
    )
    .await;
    let list = list["id"].as_str().unwrap().to_owned();
    let wallets: Vec<String> = (0..WALLETS).map(wallet).collect();
    for chunk in wallets.chunks(MEMBERS_PER_REQUEST) {
        let members: Vec<Value> = chunk
            .iter()
            .map(|wallet| json!({"item": {"wallet": wallet}}))
            .collect();
        let path = format!("/v1/lists/{list}/members");
        let reply = client
            .send(
                polyzing_e2e::app::Method::POST,
                &path,
                polyzing_e2e::app::Auth::Session(&session),
                Some(&json!({"members": members})),
            )
            .await
            .unwrap();
        assert_eq!(reply.status, 200, "{}", reply.text());
    }
    let source = post(&client, &session, "/v1/sources", &json!({"name": "bench"})).await;
    let source = source["id"].as_str().unwrap().to_owned();

    let mut bodies: Vec<Value> = tokens
        .iter()
        .map(|token| {
            json!({
                "schema": "polyzing.rule/v1",
                "name": "Bid falling",
                "trigger": {
                    "kind": "book.price_move",
                    "tokens": {"ids": [token]},
                    "price": "best_bid",
                    "direction": "down",
                    "delta": "0.05",
                    "window": "1m",
                },
                "routes": [],
            })
        })
        .collect();
    bodies.push(json!({
        "schema": "polyzing.rule/v1",
        "name": "Followed opens",
        "trigger": {"kind": "position.changed", "wallets": {"list": list}, "actions": ["open"]},
        "routes": [],
    }));
    while bodies.len() < RULES {
        bodies.push(tiered_rule(
            &format!("Connector {}", bodies.len()),
            &source,
            &json!([]),
        ));
    }
    let bodies = Arc::new(bodies);
    let next = Arc::new(AtomicUsize::new(0));
    let workers: Vec<_> = (0..CLIENTS)
        .map(|_| {
            let (client, session, bodies, next) = (
                client.clone(),
                session.clone(),
                Arc::clone(&bodies),
                Arc::clone(&next),
            );
            tokio::spawn(async move {
                while let Some(body) = bodies.get(next.fetch_add(1, Ordering::Relaxed)) {
                    post(&client, &session, "/v1/rules", body).await;
                }
            })
        })
        .collect();
    for worker in workers {
        worker.await.unwrap();
    }
    let loaded = SystemClock.now().saturating_duration_since(begun);
    let rules_kb = status_kb("VmRSS:");

    // The shards subscribe their tokens; then the recorded first frame builds the books.
    let deadline = SystemClock.now().saturating_add(Duration::from_secs(120));
    loop {
        let subscribed: usize = fakes
            .clob
            .messages()
            .iter()
            .filter_map(|message| message.message["assets_ids"].as_array().map(Vec::len))
            .sum();
        if subscribed >= BOOK_TOKENS {
            break;
        }
        assert!(
            SystemClock.now() < deadline,
            "{subscribed} tokens subscribed"
        );
        SystemClock.sleep(Duration::from_millis(100)).await;
    }
    let sockets = fakes
        .clob
        .send(|messages| !messages.is_empty(), FIRST_FRAME);
    SystemClock.sleep(SETTLE).await;

    let after_kb = status_kb("VmRSS:");
    let peak_kb = status_kb("VmHWM:");
    let positions_asked = fakes
        .data
        .requests()
        .iter()
        .filter(|request| request.path.starts_with("/v2/positions"))
        .count();
    println!(
        "rss: {RULES} rules, {BOOK_TOKENS} book tokens on {sockets} sockets, {WALLETS} wallets created in {loaded:?}; /v2/positions asked {positions_asked} times by the time RSS was read"
    );
    println!(
        "rss: process {} MB before the app, {} MB once it started empty, {} MB with the rules and wallets made, {} MB after the books and {SETTLE:?}: the app's share {} MB (budget {BUDGET_MB} MB); peak {} MB",
        before_kb / 1_024,
        started_kb / 1_024,
        rules_kb / 1_024,
        after_kb / 1_024,
        after_kb.saturating_sub(before_kb) / 1_024,
        peak_kb / 1_024,
    );
    app.stop().await.unwrap().unwrap();
}
