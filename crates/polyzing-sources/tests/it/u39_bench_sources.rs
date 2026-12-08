//! U39: chain logs per second through the chain task, CLOB frames parsed per second, and the RPC
//! volume with S1 on. #[ignore] benchmarks.
//!
//! The chain benches run on `u31_pipeline`'s rig: fake providers on loopback and a fake engine
//! that commits each fact's `seen_facts` row to SQLite, under a `ManualClock`. A block's logs go
//! out as live notifications and the rig waits two virtual seconds for the task to settle, so the
//! logs per second of real time are a lower bound on the chain task's: they include the fakes,
//! the rig's waits and one SQLite commit per fact. On disk that per-fact fsync decides the number,
//! so it is a diagnostic of the rig; on tmpfs it measures the S1 source path into a fake engine.
//! The real path, the chain task with the real engine and its batched durable commits, is not
//! measured here.
//!
//! The RPC volume is an estimate of modelled JSON traffic, not measured wire bytes: the calls the
//! chain task makes per mined block with S1 on are counted on the fakes, each provider from its
//! own history after the start, and priced at the JSON sizes of the recorded `eth_getLogs` answer
//! (`chain/logs_v2_block_taker_legs.json`, 26 S1 logs of one block). Framing, TLS and compression
//! are not counted. No recorded `newHeads` notification exists, so a head is priced at
//! [`HEAD_BYTES`], an assumption.
//!
//! Times come from `SystemClock`, in whole milliseconds. Run with `cargo test --release -p
//! polyzing-sources --test it u39_bench -- --ignored --nocapture`.

#![cfg(test)]

use std::collections::BTreeMap;
use std::time::Duration;

use polyzing_core::clock::{Clock, SystemClock};
use polyzing_sources::clob::ws::{Parsed, parse_frame};
use polyzing_sources::data_api::types::ParseNotes;
use serde_json::{Value, json};

use crate::u31_pipeline::{Rig, Spec, trades, wallet};

/// Logs per block in the throughput run, and blocks.
const LOGS_PER_BLOCK: u64 = 400;
const BLOCKS: u64 = 5;
/// The budget (A §19).
const BUDGET_LOGS_PER_SECOND: u64 = 500;

/// S1's rate (A §19: about 11 logs/s) at Polygon's 2 s blocks, and the blocks the estimate mines.
const S1_LOGS_PER_BLOCK: u64 = 22;
const ESTIMATE_BLOCKS: u64 = 30;
/// Seconds per Polygon block, and per day.
const BLOCK_SECONDS: u64 = 2;
const DAY_SECONDS: u64 = 86_400;
/// The size assumed for one `newHeads` notification: a Polygon header with its 256-byte logs
/// bloom in hex and Bor's extra data. Not recorded; an assumption.
const HEAD_BYTES: u64 = 1_600;
/// The size assumed for a call without logs in its answer (a header by number, a subscribe), both
/// ways.
const SMALL_CALL_BYTES: u64 = 2_000;

/// The recorded `eth_getLogs` answer for one block's S1 logs.
const S1_LOGS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../polyzing-testkit/fixtures/chain/logs_v2_block_taker_legs.json"
));
const FRAMES: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../polyzing-testkit/fixtures/clob/market_frames.jsonl"
));
const FIRST_FRAME: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../polyzing-testkit/fixtures/clob/market_first_frame.json"
));

/// `count` taker fills of fresh transactions from `next_tx` on, spread over 200 makers and 50
/// tokens.
fn fills(next_tx: &mut u64, count: u64) -> Vec<Spec> {
    (0..count)
        .map(|n| {
            *next_tx += 1;
            let maker = wallet(u8::try_from(1 + n % 200).unwrap());
            Spec::fill(*next_tx, maker, None, 7 + n % 50, 2_000_000)
        })
        .collect()
}

fn per_second(count: u64, took: Duration) -> u64 {
    count * 1_000 / u64::try_from(took.as_millis().max(1)).unwrap()
}

#[tokio::test]
#[ignore = "benchmark: run in release with --ignored --nocapture"]
async fn s1_logs_per_second_through_the_chain_task() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    let mut next_tx = 1_000;
    let mut rates = Vec::new();
    for _ in 0..BLOCKS {
        let logs = fills(&mut next_tx, LOGS_PER_BLOCK);
        let before = rig.book().facts;
        let begun = SystemClock.now();
        rig.block(logs).await;
        let took = SystemClock.now().saturating_duration_since(begun);
        let facts = rig.book().facts - before;
        assert!(
            facts >= LOGS_PER_BLOCK,
            "{facts} facts from {LOGS_PER_BLOCK} logs"
        );
        rates.push(per_second(LOGS_PER_BLOCK, took));
    }
    rates.sort_unstable();
    println!(
        "chain_logs: blocks of {LOGS_PER_BLOCK} S1 logs, logs/s per block {rates:?} (median {}; budget {BUDGET_LOGS_PER_SECOND}/s)",
        rates[rates.len() / 2]
    );
}

/// The blocks an `eth_getLogs` call asks for: its range, or one for a block hash.
fn blocks_asked(params: &Value) -> u64 {
    let filter = &params[0];
    if filter.get("blockHash").is_some() {
        return 1;
    }
    let number = |field: &str| {
        filter[field]
            .as_str()
            .and_then(|text| u64::from_str_radix(text.trim_start_matches("0x"), 16).ok())
    };
    match (number("fromBlock"), number("toBlock")) {
        (Some(from), Some(to)) if to >= from => to - from + 1,
        _ => 1,
    }
}

#[tokio::test]
#[ignore = "benchmark: run with --ignored --nocapture"]
async fn rpc_volume_with_s1_on() {
    let recorded: Value = serde_json::from_str(S1_LOGS).unwrap();
    let logs = recorded["result"].as_array().unwrap();
    let log_bytes: u64 = logs
        .iter()
        .map(|log| u64::try_from(log.to_string().len()).unwrap())
        .sum::<u64>()
        / u64::try_from(logs.len()).unwrap();
    let note = json!({"jsonrpc": "2.0", "method": "eth_subscription",
        "params": {"subscription": "0x9cef478923ff08bf67fde6c64013158d", "result": logs[0]}});
    let note_bytes = u64::try_from(note.to_string().len()).unwrap();

    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    let (hot_before, standby_before) = (rig.hot.calls().len(), rig.standby.calls().len());
    let mut next_tx = 1_000;
    for _ in 0..ESTIMATE_BLOCKS {
        rig.block(fills(&mut next_tx, S1_LOGS_PER_BLOCK)).await;
    }
    let calls: Vec<_> = rig
        .hot
        .calls()
        .into_iter()
        .skip(hot_before)
        .chain(rig.standby.calls().into_iter().skip(standby_before))
        .collect();
    let mut by_method = BTreeMap::<String, u64>::new();
    let mut logs_blocks = 0;
    for call in &calls {
        *by_method.entry(call.method.clone()).or_default() += 1;
        if call.method == "eth_getLogs" {
            logs_blocks += blocks_asked(&call.params);
        }
    }
    let small_calls =
        u64::try_from(calls.len()).unwrap() - by_method.get("eth_getLogs").copied().unwrap_or(0);

    let blocks_per_day = DAY_SECONDS / BLOCK_SECONDS;
    let live = blocks_per_day * S1_LOGS_PER_BLOCK * note_bytes;
    let refetched = logs_blocks * blocks_per_day / ESTIMATE_BLOCKS * S1_LOGS_PER_BLOCK * log_bytes;
    let heads = blocks_per_day * HEAD_BYTES;
    let small = small_calls * blocks_per_day / ESTIMATE_BLOCKS * SMALL_CALL_BYTES;
    let total = live + refetched + heads + small;
    let mb = |bytes: u64| bytes / 1_000_000;
    println!(
        "rpc_volume: over {ESTIMATE_BLOCKS} blocks of {S1_LOGS_PER_BLOCK} S1 logs: calls {by_method:?}; the eth_getLogs ranges summed to {logs_blocks} block coverages, each priced at {S1_LOGS_PER_BLOCK} logs; a log is {log_bytes} bytes in eth_getLogs, {note_bytes} as a notification"
    );
    println!(
        "rpc_volume: modelled JSON traffic per day with S1 on: {} MB = live logs {} MB + logs fetched again by sweeps and backfills {} MB + heads {} MB (assumed {HEAD_BYTES} B each) + other calls {} MB (assumed {SMALL_CALL_BYTES} B each); budget about 1,000 MB",
        mb(total),
        mb(live),
        mb(refetched),
        mb(heads),
        mb(small)
    );
}

#[test]
#[ignore = "benchmark: run in release with --ignored --nocapture"]
fn clob_frames_parsed_per_second_on_one_core() {
    const ROUNDS: usize = 5_000;
    let frames: Vec<&str> = FRAMES
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    let mut notes = ParseNotes::default();
    let mut events = 0_usize;
    let begun = SystemClock.now();
    for _ in 0..ROUNDS {
        for frame in &frames {
            match parse_frame(frame, &mut notes).unwrap() {
                Parsed::Events {
                    events: parsed,
                    rejected,
                } => {
                    assert!(rejected.is_empty());
                    events += parsed.len();
                }
                Parsed::Pong => {}
            }
        }
    }
    let took = SystemClock.now().saturating_duration_since(begun);
    let count = u64::try_from(ROUNDS * frames.len()).unwrap();
    println!(
        "clob_parse: {count} recorded frames ({events} events) in {took:?}: {} frames/s on one core, {} ns per frame",
        per_second(count, took),
        took.as_nanos() / u128::from(count),
    );

    let begun = SystemClock.now();
    let first = parse_frame(FIRST_FRAME, &mut notes).unwrap();
    let took = SystemClock.now().saturating_duration_since(begun);
    let books = match first {
        Parsed::Events { events, .. } => events.len(),
        Parsed::Pong => 0,
    };
    println!(
        "clob_parse: the recorded first frame ({} bytes, {books} books) in {took:?}",
        FIRST_FRAME.len()
    );
}
