//! U38: milestone 2 acceptance on recorded data. The U2F-b recording replays through the app
//! (`polyzing_e2e::replay`), and scenarios edit it: a late fill, a reorg with re-inclusion, a
//! large V2 trade from the U2F fixtures and an outage of both providers.
//!
//! Each replay test runs again in its own child process (`polyzing_e2e::replay::isolated`): the
//! recording tap a replay installs is process-wide, and other tests of this binary install one too.

#![cfg(test)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use polyzing_app::config::core::{BIND, DATA_DIR};
use polyzing_core::clock::{Clock, SystemClock};
use polyzing_core::seams::SourcePart;
use polyzing_e2e::app::{Auth, Client, InProcess, operations};
use polyzing_e2e::replay::{
    Options, Outcome, Replay, ReplayError, Replayed, WALLETS_BOOK, isolated, load, recorded,
};
use polyzing_net::tap::{Recording, WsEntry, WsKind, WsSource};
use polyzing_testkit::fake_data_api::{Reply, Request};
use polyzing_testkit::tempdir::TempDir;
use serde_json::{Value, json};

/// `OrderFilled`'s topic0, on every exchange.
const ORDER_FILLED: &str = "0xd543adfd945773f1a62f74f0ee55a5e3b9b1a28262980ba90b1a89f2ea84d8ee";

/// A followed wallet's recorded fill, 19.4 s in: the late fill's first part.
const LATE_TX: &str = "0x381706d58915ccf4862cb991bed1b320a686188669e242a8b9a4533200836951";

/// A followed wallet's recorded fill, 21.2 s in (log 0x1d1 of block 98,639,867): the reorg's.
const REORG_TX: &str = "0x4e45f7663ab3851c55b8899a580bbcb1b0d92bf7bb7abf6c42bd61c798cbf46b";

/// The followed wallets' recorded fills while both providers are frozen (284 s to 372 s in).
const OUTAGE_TXS: [&str; 4] = [
    "0x3f24fff60d828ef109a11706186a687065ec2cc610f9b12bc1950d6298606ce7",
    "0xe8b051a10debcf40288d64e616d417ff1f93bad2efa26f6975ad2e30f7ff06e1",
    "0x85c704bc3c6e10c26db84db69c1876d55e00098aa25242770e5aaa18f286f385",
    "0x8df5d213f1f504296f3ccd3980031ea633c711e77ad6d340ca4d6d35c14b5440",
];

/// The U2F V2 fill: its taker leg is log 42 of `logs_v2_block_taker_legs.json`.
const V2_TX: &str = "0x33df0aa03dc8fcf369eeafbb41999a5027a74653f9fbc9d961b59b029bf6dc2b";

/// An alert's transaction, wallet and token.
type Leg = (Option<String>, Option<String>, Option<String>);

/// The recording, read once per test.
async fn recording() -> Arc<Recording> {
    Arc::new(load(recorded(WALLETS_BOOK)).await.unwrap())
}

/// Replays all of `recording` with `options`.
async fn replay_all(recording: &Arc<Recording>, options: &Options) -> Outcome {
    let mut replay = Replay::start(Arc::clone(recording), options).await.unwrap();
    replay.play_all(Duration::from_secs(30)).await.unwrap();
    replay.finish().await.unwrap()
}

/// A rule on every trade of the recording's followed wallets.
fn wallet_trades(recording: &Recording) -> Options {
    Options {
        extra_rules: vec![json!({
            "schema": "polyzing.rule/v1",
            "name": "Recorded trades",
            "trigger": {"kind": "trade", "wallets": {"ids": recording.manifest.inputs.wallets}},
        })],
        ..Options::default()
    }
}

/// The alerts of the rule `name`.
fn of_rule<'a>(outcome: &'a Outcome, name: &str) -> Vec<&'a Replayed> {
    outcome
        .alerts
        .iter()
        .filter(|alert| alert.line.rule == name)
        .collect()
}

/// The one alert of `alerts` for transaction `tx`.
fn the_alert<'a>(alerts: &[&'a Replayed], tx: &str) -> &'a Replayed {
    let found: Vec<&Replayed> = alerts
        .iter()
        .copied()
        .filter(|alert| alert.line.tx.as_deref() == Some(tx))
        .collect();
    assert_eq!(found.len(), 1, "{tx}: {alerts:#?}");
    found[0]
}

/// The recorded live log of `tx`, with when it arrived.
fn live_log(replay: &Replay, tx: &str) -> (Duration, Value) {
    replay
        .live_logs()
        .into_iter()
        .find(|(_, log)| log["transactionHash"] == tx)
        .unwrap()
}

/// A hex quantity's value.
fn quantity(value: &Value) -> u64 {
    u64::from_str_radix(value.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

/// Word `index` of a log's data, as 64 hex digits.
fn word(log: &Value, index: usize) -> String {
    let data = log["data"].as_str().unwrap().trim_start_matches("0x");
    data[index * 64..(index + 1) * 64].to_owned()
}

/// A word's value; every amount here fits 128 bits.
fn amount(word: &str) -> u128 {
    u128::from_str_radix(&word[32..], 16).unwrap()
}

/// `log` with data word `index` set to `value`.
fn with_word(log: &Value, index: usize, value: u128) -> Value {
    let data = log["data"].as_str().unwrap().trim_start_matches("0x");
    let start = index * 64;
    let mut log = log.clone();
    log["data"] = json!(format!(
        "0x{}{value:064x}{}",
        &data[..start],
        &data[start + 64..]
    ));
    log
}

/// `log` moved into the block of the recorded head `head`.
fn rebased(log: &Value, head: &Value) -> Value {
    let mut log = log.clone();
    log["blockNumber"] = head["number"].clone();
    log["blockHash"] = head["hash"].clone();
    log["blockTimestamp"] = head["timestamp"].clone();
    log
}

/// A JSON fixture of the testkit's `fixtures/chain`.
fn chain_fixture(name: &str) -> Value {
    let path = format!(
        "{}/../polyzing-testkit/fixtures/chain/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// Micro-units as the Data API's decimal number.
fn decimal(micros: u128) -> Value {
    serde_json::from_str(&format!("{}.{:06}", micros / 1_000_000, micros % 1_000_000)).unwrap()
}

/// The `/v2/trades` row of a followed wallet's recorded V2 maker fill: a BUY of word 3's
/// shares for word 2's collateral. The condition is the token's top 31 bytes.
fn trade_row(log: &Value) -> Value {
    let token = word(log, 1);
    let paid = amount(&word(log, 2));
    let shares = amount(&word(log, 3));
    let topic = log["topics"][2].as_str().unwrap();
    json!({
        "proxy_wallet": format!("0x{}", &topic[26..]),
        "side": if amount(&word(log, 0)) == 0 { "BUY" } else { "SELL" },
        "token_id": polyzing_core::ids::TokenId::from_be_bytes(hex32(&token)).to_string(),
        "condition_id": format!("0x{}00", &token[..62]),
        "size": decimal(shares),
        "price": decimal(paid * 1_000_000 / shares),
        "timestamp": quantity(&log["blockTimestamp"]),
        "title": "", "slug": "", "icon": "", "event_slug": "", "outcome": "",
        "outcome_index": 999, "name": "", "pseudonym": "", "bio": "", "profile_image": "",
        "profile_image_optimized": "",
        "transaction_hash": log["transactionHash"],
    })
}

/// 64 hex digits as bytes.
fn hex32(hex: &str) -> [u8; 32] {
    let mut bytes = [0; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).unwrap();
    }
    bytes
}

/// A followed wallet's row of the `/v2/trades` feeds.
struct FeedRow {
    /// Whether the taker feed lists it too: the wallet took, its fill's taker being the exchange.
    taker: bool,
    /// The row.
    row: Value,
}

impl FeedRow {
    /// The row of a followed wallet's recorded fill `log`.
    fn of(log: &Value) -> Self {
        let taker = log["topics"][3].as_str().unwrap_or_default();
        let exchange = log["address"].as_str().unwrap_or_default();
        Self {
            taker: taker.ends_with(exchange.trim_start_matches("0x")),
            row: trade_row(log),
        }
    }
}

/// A `/v2/trades` page of `rows` timed at or before `now_s`, newest first: every row in the
/// full feed, the taker rows in the taker feed too.
fn trades_page(rows: &[FeedRow], request: &Request, now_s: u64) -> Reply {
    let param = |name: &str| {
        request
            .query
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
    };
    let limit: usize = param("limit")
        .and_then(|limit| limit.parse().ok())
        .unwrap_or(100);
    let user = param("user");
    let takers_only = param("taker_only").as_deref() == Some("true");
    let data: Vec<&Value> = rows
        .iter()
        .rev()
        .filter(|feed| feed.taker || !takers_only)
        .map(|feed| &feed.row)
        .filter(|row| row["timestamp"].as_u64().unwrap() <= now_s)
        .filter(|row| {
            user.as_deref()
                .is_none_or(|user| row["proxy_wallet"] == user)
        })
        .take(limit)
        .collect();
    Reply::Body {
        status: 200,
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        body: json!({
            "data": data,
            "pagination": {"limit": limit, "offset": 0, "has_more": false, "next_cursor": null},
        })
        .to_string()
        .into_bytes(),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_log_scheduled_after_an_earlier_one_went_out_keeps_every_pending_one() {
    if !isolated("u38_m2::a_log_scheduled_after_an_earlier_one_went_out_keeps_every_pending_one")
        .await
        .unwrap()
    {
        return;
    }
    let recording = recording().await;
    let mut replay = Replay::start(Arc::clone(&recording), &Options::default())
        .await
        .unwrap();
    // Logs no subscription takes, so each one that goes out is reported unrouted at its time.
    let log = |n: u8| json!({"address": format!("0x{}", "0d".repeat(20)), "topics": [format!("0x{n:064x}")]});
    replay.schedule_log(Duration::from_secs(2), log(1));
    replay.schedule_log(Duration::from_secs(4), log(2));
    replay.play_until(Duration::from_secs(3)).await.unwrap();
    replay.schedule_log(Duration::from_secs(4), log(3));
    replay.play_until(Duration::from_secs(5)).await.unwrap();
    let outcome = replay.finish().await.unwrap();
    // A recorded frame still held at the end (the app not subscribed yet, on a busy host) is
    // reported too; only the scheduled logs matter here.
    let scheduled: Vec<&String> = outcome
        .unrouted
        .iter()
        .filter(|line| line.starts_with("scheduled log"))
        .collect();
    assert_eq!(
        scheduled,
        [
            "scheduled log at 2000 ms: no subscription takes it",
            "scheduled log at 4000 ms: no subscription takes it",
            "scheduled log at 4000 ms: no subscription takes it",
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_recorded_notification_no_subscription_takes_holds_the_clock_back_and_fails() {
    if !isolated(
        "u38_m2::a_recorded_notification_no_subscription_takes_holds_the_clock_back_and_fails",
    )
    .await
    .unwrap()
    {
        return;
    }
    let mut recording = (*recording().await).clone();
    // A log of a subscription the app never makes, 2 s in.
    let log = json!({
        "address": format!("0x{}", "0d".repeat(20)),
        "topics": [format!("0x{:064x}", 1)],
        "transactionHash": format!("0x{}", "0e".repeat(32)),
        "logIndex": "0x0",
    });
    let frame = json!({
        "jsonrpc": "2.0",
        "method": "eth_subscription",
        "params": {"subscription": "0xdead", "result": log},
    });
    let at = recording.ws.partition_point(|entry| entry.t < 2_000);
    recording.ws.insert(
        at,
        WsEntry {
            seq: 999_999,
            t: 2_000,
            source: WsSource::Rpc,
            kind: WsKind::Text,
            data: Some(frame.to_string()),
            code: None,
        },
    );
    let mut replay = Replay::start(Arc::new(recording), &Options::default())
        .await
        .unwrap();
    let started = replay.clock().now();
    let error = replay
        .play_until(Duration::from_secs(5))
        .await
        .unwrap_err();
    assert!(
        matches!(&error, ReplayError::Stuck(why) if why.contains("held recorded notifications [999999]")),
        "{error}"
    );
    let moved = replay.clock().now().saturating_duration_since(started);
    assert!(
        moved <= Duration::from_secs(3),
        "the clock moved at most a second past the hold: {moved:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn two_replays_give_the_same_alerts_as_the_recording() {
    if !isolated("u38_m2::two_replays_give_the_same_alerts_as_the_recording")
        .await
        .unwrap()
    {
        return;
    }
    let recording = recording().await;
    let first = replay_all(&recording, &Options::default()).await;
    let second = replay_all(&recording, &Options::default()).await;
    for outcome in [&first, &second] {
        assert!(outcome.misses.is_empty(), "{:#?}", outcome.misses);
        assert!(outcome.unrouted.is_empty(), "{:#?}", outcome.unrouted);
    }
    assert_eq!(first.lines(), second.lines());
    assert_eq!(first.lines(), recording.alerts);

    // A followed wallet's open reached the fake Discord.
    let wallets = &recording.manifest.inputs.wallets;
    let opens: Vec<String> = first
        .discord
        .iter()
        .map(|sent| sent.json().to_string().to_lowercase())
        .filter(|message| message.contains("open: 0 to"))
        .collect();
    assert!(
        opens.iter().any(|message| wallets
            .iter()
            .any(|wallet| message.contains(&wallet.to_lowercase()))),
        "{:#?}",
        first.discord
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_late_fill_pushed_live_updates_its_trade_alert_once() {
    if !isolated("u38_m2::a_late_fill_pushed_live_updates_its_trade_alert_once")
        .await
        .unwrap()
    {
        return;
    }
    late_fill(Late::Live).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_late_fill_found_by_get_logs_updates_its_trade_alert_once() {
    if !isolated("u38_m2::a_late_fill_found_by_get_logs_updates_its_trade_alert_once")
        .await
        .unwrap()
    {
        return;
    }
    late_fill(Late::GetLogsOnly).await;
}

/// How the late fill reaches the app.
#[derive(Clone, Copy, Debug)]
enum Late {
    /// Pushed on the log subscriptions, and on the chain.
    Live,
    /// Only on the chain, for `eth_getLogs` to find.
    GetLogsOnly,
}

/// A second fill of the same leg as `LATE_TX`'s `OrderFilled`, in the same block, 3 s after
/// the first (two heads later, before finality passes the block): its alert fires once and is
/// updated once, to two fills.
async fn late_fill(late_by: Late) {
    let recording = recording().await;
    let options = Options {
        webhook: true,
        ..wallet_trades(&recording)
    };
    let mut replay = Replay::start(Arc::clone(&recording), &options)
        .await
        .unwrap();
    let (at, first) = replay
        .live_logs()
        .into_iter()
        .find(|(_, log)| log["transactionHash"] == LATE_TX && log["topics"][0] == ORDER_FILLED)
        .unwrap();
    let mut late = first.clone();
    late["logIndex"] = json!("0xfff0");
    late["topics"][1] = json!(format!("0x{}", "1f".repeat(32)));
    // The log exists on the chain from when it is due: added any earlier, `eth_getLogs` would
    // find it before its time.
    match late_by {
        Late::Live => {
            replay
                .play_until(at + Duration::from_millis(2_900))
                .await
                .unwrap();
            replay
                .webhook_until(|payloads| of_tx(payloads, LATE_TX, "alert.fired").is_some())
                .await
                .unwrap();
            // Only the log subscriptions carry it until the update is committed, so the update
            // comes from the push: `eth_getLogs` cannot find it yet.
            replay.schedule_log(at + Duration::from_secs(3), late.clone());
            let mut until = at + Duration::from_secs(3);
            replay.play_until(until).await.unwrap();
            while of_tx(
                &replay.webhook_payloads().unwrap(),
                LATE_TX,
                "alert.updated",
            )
            .is_none()
            {
                assert!(
                    until < at + Duration::from_secs(30),
                    "no update from the pushed fill"
                );
                until += Duration::from_millis(500);
                replay.play_until(until).await.unwrap();
            }
            // Then the chain holds it too, for `eth_getLogs` to find: no further transition.
            replay.edit_chain(|edit| edit.add.push(late));
        }
        Late::GetLogsOnly => {
            replay
                .play_until(at + Duration::from_secs(3))
                .await
                .unwrap();
            replay.edit_chain(|edit| edit.add.push(late));
        }
    }
    replay
        .play_until(at + Duration::from_secs(40))
        .await
        .unwrap();
    let outcome = replay.finish().await.unwrap();

    assert!(outcome.unrouted.is_empty(), "{:#?}", outcome.unrouted);
    let trades = of_rule(&outcome, "Recorded trades");
    let alert = the_alert(&trades, LATE_TX);
    assert_eq!(
        alert.transitions,
        ["alert.fired", "alert.updated"],
        "{alert:#?}"
    );
    assert_eq!(alert.facts.get("fills"), Some(&json!(1)), "{alert:#?}");
    assert_eq!(
        alert.latest_facts.get("fills"),
        Some(&json!(2)),
        "{alert:#?}"
    );
    let updated: usize = trades
        .iter()
        .map(|alert| {
            alert
                .transitions
                .iter()
                .filter(|kind| *kind == "alert.updated")
                .count()
        })
        .sum();
    assert_eq!(updated, 1, "{trades:#?}");
    assert!(outcome.misses.is_empty(), "{:#?}", outcome.misses);
}

#[tokio::test(flavor = "multi_thread")]
async fn no_operation_of_milestones_1_and_2_answers_501() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let app = InProcess::start(
        [(DATA_DIR, data.to_str().unwrap()), (BIND, "127.0.0.1:0")],
        clock,
    )
    .await
    .unwrap();
    let client = Client::new(app.addr()).unwrap();
    let documented = operations().unwrap();
    let mut unbuilt = Vec::new();
    for operation in documented
        .iter()
        .filter(|operation| operation.milestone <= 2)
    {
        let path = operation
            .path
            .split('/')
            .map(|segment| {
                if segment.starts_with('{') {
                    "x1"
                } else {
                    segment
                }
            })
            .collect::<Vec<_>>()
            .join("/");
        let reply = client
            .send(operation.method.clone(), &path, Auth::Anonymous, None)
            .await
            .unwrap();
        if reply.status == 501 {
            unbuilt.push(format!(
                "{} {} ({})",
                operation.method, operation.path, operation.unit
            ));
        }
    }
    assert!(documented.iter().any(|operation| operation.milestone == 2));
    app.stop().await.unwrap().unwrap();
    assert!(unbuilt.is_empty(), "{unbuilt:#?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reorged_fill_included_again_ends_confirmed() {
    if !isolated("u38_m2::a_reorged_fill_included_again_ends_confirmed")
        .await
        .unwrap()
    {
        return;
    }
    let recording = recording().await;
    let mut replay = Replay::start(Arc::clone(&recording), &wallet_trades(&recording))
        .await
        .unwrap();
    // The fill's transaction comes first in a block that is reorged out, then again in the
    // canonical one. Until the reorg, the transaction's logs (pushed live and in `eth_getLogs`
    // answers) and its receipt show the orphaned block, and so does its header by number where
    // the chain answers a call the recording never saw. Recorded header answers and the pushed
    // heads stay the canonical ones.
    let tx_live: Vec<(Duration, Value)> = replay
        .live_logs()
        .into_iter()
        .filter(|(_, log)| log["transactionHash"] == REORG_TX)
        .collect();
    let (at, fill) = tx_live.last().cloned().unwrap();
    let uncle_hash = json!(format!("0x{}", "ab".repeat(32)));
    let orphaned = |log: &Value| {
        let mut log = log.clone();
        log["blockHash"] = uncle_hash.clone();
        log
    };
    let mut tx_logs: Vec<Value> = Vec::new();
    for (_, log) in &tx_live {
        if !tx_logs.contains(log) {
            tx_logs.push(log.clone());
        }
    }
    let (_, mut uncle_header) = replay
        .live_heads()
        .into_iter()
        .find(|(_, head)| head["number"] == fill["blockNumber"])
        .unwrap();
    uncle_header["hash"] = uncle_hash.clone();
    let receipt = |hash: &Value, logs: Vec<Value>| {
        json!({
            "transactionHash": REORG_TX,
            "blockNumber": fill["blockNumber"],
            "blockHash": hash,
            "status": "0x1",
            "logs": logs,
        })
    };
    let orphan_receipt = receipt(&uncle_hash, tx_logs.iter().map(orphaned).collect());
    let canonical_receipt = receipt(&fill["blockHash"], tx_logs.clone());
    replay.edit_chain(|edit| {
        edit.headers.push(uncle_header.clone());
        edit.canonical.push(uncle_header);
        for log in &tx_logs {
            let key = (
                REORG_TX.to_owned(),
                log["logIndex"].as_str().unwrap().to_owned(),
            );
            edit.replace.insert(key, vec![orphaned(log)]);
        }
        edit.receipts.insert(REORG_TX.to_owned(), orphan_receipt);
    });
    for (when, log) in &tx_live {
        replay.skip_live_log(REORG_TX, log["logIndex"].as_str().unwrap());
        replay.schedule_log(*when, orphaned(log));
    }
    for log in &tx_logs {
        let mut removed = orphaned(log);
        removed["removed"] = json!(true);
        replay.schedule_log(at + Duration::from_secs(2), removed);
        replay.schedule_log(at + Duration::from_millis(2_500), log.clone());
    }
    replay
        .play_until(at + Duration::from_millis(1_999))
        .await
        .unwrap();
    // The reorg: the chain is back on the canonical block, where the fill is again.
    replay.edit_chain(|edit| {
        edit.canonical.clear();
        edit.replace.clear();
        edit.receipts.insert(REORG_TX.to_owned(), canonical_receipt);
    });
    replay
        .play_until(at + Duration::from_secs(60))
        .await
        .unwrap();
    let outcome = replay.finish().await.unwrap();

    assert!(outcome.unrouted.is_empty(), "{:#?}", outcome.unrouted);
    let trades = of_rule(&outcome, "Recorded trades");
    let alert = the_alert(&trades, REORG_TX);
    // It fired from the orphaned block, was retracted with it, and came back with the canonical
    // one.
    assert_eq!(
        alert.transitions.first().map(String::as_str),
        Some("alert.fired"),
        "{alert:#?}"
    );
    let retracted = alert
        .transitions
        .iter()
        .position(|kind| kind == "alert.retracted");
    assert!(retracted.is_some(), "never retracted: {alert:#?}");
    let retracted = retracted.unwrap();
    assert!(
        alert.transitions[retracted..]
            .iter()
            .any(|kind| kind == "alert.fired" || kind == "alert.updated"),
        "{alert:#?}"
    );
    assert_ne!(
        alert.transitions.last().map(String::as_str),
        Some("alert.retracted"),
        "{alert:#?}"
    );
    assert_eq!(alert.finality, "final", "{alert:#?}");
    assert!(outcome.misses.is_empty(), "{:#?}", outcome.misses);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_large_v2_trade_alerts() {
    if !isolated("u38_m2::a_large_v2_trade_alerts").await.unwrap() {
        return;
    }
    let recording = recording().await;
    let options = Options {
        extra_rules: vec![json!({
            "schema": "polyzing.rule/v1",
            "name": "Large trades",
            "trigger": {"kind": "trade", "markets": "any", "role": "taker"},
            "where": {"field": "trade.notional_usd", "op": "gt", "value": "50000"},
        })],
        ..Options::default()
    };
    let mut replay = Replay::start(Arc::clone(&recording), &options)
        .await
        .unwrap();
    // The U2F V2 fill's taker leg, made 10^7 times larger (59,000 USDC), lands in a recorded
    // block half a second after its head.
    let (at, head) = replay
        .live_heads()
        .into_iter()
        .find(|(at, _)| *at >= Duration::from_secs(30))
        .unwrap();
    let legs = chain_fixture("logs_v2_block_taker_legs.json");
    let leg = legs["result"]
        .as_array()
        .unwrap()
        .iter()
        .find(|log| log["transactionHash"] == V2_TX && log["logIndex"] == "0x2a")
        .unwrap();
    let scale = |log: &Value| {
        let log = with_word(log, 2, amount(&word(log, 2)) * 10_000_000);
        with_word(&log, 3, amount(&word(&log, 3)) * 10_000_000)
    };
    let large = rebased(&scale(leg), &head);
    let mut receipt = chain_fixture("receipt_v2_fill.json")["result"].clone();
    receipt["blockNumber"] = head["number"].clone();
    receipt["blockHash"] = head["hash"].clone();
    let logs: Vec<Value> = receipt["logs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|log| {
            if log["logIndex"] == "0x2a" {
                large.clone()
            } else {
                rebased(log, &head)
            }
        })
        .collect();
    receipt["logs"] = json!(logs);
    replay.edit_chain(|edit| {
        edit.add.push(large.clone());
        edit.receipts.insert(V2_TX.to_owned(), receipt);
    });
    replay.schedule_log(at + Duration::from_millis(500), large);
    replay
        .play_until(at + Duration::from_secs(30))
        .await
        .unwrap();
    let outcome = replay.finish().await.unwrap();

    let large = of_rule(&outcome, "Large trades");
    let alert = the_alert(&large, V2_TX);
    assert_eq!(alert.transitions, ["alert.fired"], "{alert:#?}");
    assert_eq!(
        alert.facts.get("notional_usd"),
        Some(&json!("59000.000000")),
        "{alert:#?}"
    );
    assert_eq!(large.len(), 1, "{large:#?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_outage_of_both_providers_alerts_from_the_data_api_once() {
    if !isolated("u38_m2::an_outage_of_both_providers_alerts_from_the_data_api_once")
        .await
        .unwrap()
    {
        return;
    }
    let recording = recording().await;
    let options = Options {
        extra_parts: vec![SourcePart::Failover],
        webhook: true,
        ..wallet_trades(&recording)
    };
    let mut replay = Replay::start(Arc::clone(&recording), &options)
        .await
        .unwrap();
    // The Data API's trade feed holds the followed wallets' recorded fills as they happen.
    let wallets: Vec<String> = recording
        .manifest
        .inputs
        .wallets
        .iter()
        .map(|wallet| wallet.to_lowercase())
        .collect();
    let fills: Vec<(Duration, Value)> = replay
        .live_logs()
        .into_iter()
        .filter(|(_, log)| log["topics"][0] == ORDER_FILLED)
        .filter(|(_, log)| wallets.contains(&maker(log)))
        .collect();
    let rows: Vec<FeedRow> = fills.iter().map(|(_, log)| FeedRow::of(log)).collect();
    let blocks: Vec<u64> = OUTAGE_TXS
        .iter()
        .map(|tx| quantity(&live_log(&replay, tx).1["blockNumber"]))
        .collect();
    let clock: Arc<dyn Clock> = Arc::new(replay.clock().clone());
    replay.data_api().on("/v2/trades", move |request| {
        let now_s = u64::try_from(clock.now().as_millis() / 1_000).unwrap();
        trades_page(&rows, request, now_s)
    });
    // Both providers go quiet from 284 s to 372 s; the poller starts 10 s after the last head.
    let (freeze, thaw) = (Duration::from_secs(284), Duration::from_secs(372));
    // Every followed wallet's fill meanwhile, by transaction and wallet, with its block.
    let quiet: BTreeMap<(String, String), u64> = fills
        .iter()
        .filter(|(at, _)| (freeze..thaw).contains(at))
        .map(|(_, log)| {
            let tx = log["transactionHash"].as_str().unwrap().to_lowercase();
            ((tx, maker(log)), quantity(&log["blockNumber"]))
        })
        .collect();
    // The recording has 15: the window covers them all.
    assert_eq!(quiet.len(), 15, "{quiet:#?}");

    replay.play_until(freeze).await.unwrap();
    replay.freeze_rpc().await.unwrap();
    replay.play_until(thaw).await.unwrap();
    // Still frozen: each of those fills fired from the Data API, provisional, at the episode's
    // reference block, before any of their own blocks.
    let fired = replay
        .webhook_until(|payloads| {
            quiet
                .keys()
                .all(|leg| of_leg(payloads, leg, "alert.fired").is_some())
        })
        .await
        .unwrap();
    // The episode's reference block, read apart from the alerts: the chain cursor as the app
    // last committed it, which no head moves while every provider is frozen.
    let cursor = replay.chain_cursor().await.unwrap().unwrap();
    let mut episode_blocks = BTreeSet::new();
    for (leg, block) in &quiet {
        let firing = of_leg(&fired, leg, "alert.fired").unwrap();
        assert_eq!(firing["event"]["source"]["kind"], "data_api", "{firing:#}");
        assert_eq!(firing["event"]["finality"], "provisional", "{firing:#}");
        let fired_at = firing["facts"]["block"].as_u64().unwrap();
        assert!(fired_at < *block, "{firing:#}");
        assert_eq!(fired_at, cursor, "{firing:#}");
        episode_blocks.insert(fired_at);
    }
    assert_eq!(episode_blocks.len(), 1, "{episode_blocks:?}");
    replay.thaw_rpc();
    replay.play_until(Duration::from_secs(420)).await.unwrap();
    let recovered = replay
        .webhook_until(|payloads| {
            quiet
                .keys()
                .all(|leg| of_leg(payloads, leg, "alert.updated").is_some())
        })
        .await
        .unwrap();
    let outcome = replay.finish().await.unwrap();

    // Each fill of the outage alerted once, from the Data API's provisional leg at the episode's
    // reference block (alerts carry no source; the block before the fill's own shows it), and the
    // chain's leg of the same key updated that alert on recovery instead of firing another.
    let trades = of_rule(&outcome, "Recorded trades");
    for (tx, block) in OUTAGE_TXS.into_iter().zip(blocks) {
        let alert = the_alert(&trades, tx);
        let fired_at = alert.facts["block"].as_u64().unwrap();
        assert!(fired_at < block, "{alert:#?}");
        assert_eq!(
            alert.transitions,
            ["alert.fired", "alert.updated"],
            "{alert:#?}"
        );
        assert_eq!(alert.finality, "final", "{alert:#?}");
    }
    // Every fill of the outage: its one alert, updated from the chain at its own block, final.
    for ((tx, wallet), block) in &quiet {
        let alerts: Vec<&&Replayed> = trades
            .iter()
            .filter(|alert| {
                alert.line.tx.as_deref() == Some(tx.as_str())
                    && alert.line.wallet.as_deref() == Some(wallet.as_str())
            })
            .collect();
        assert_eq!(alerts.len(), 1, "{tx} {wallet}: {alerts:#?}");
        let alert = alerts[0];
        assert_eq!(
            alert.transitions,
            ["alert.fired", "alert.updated"],
            "{alert:#?}"
        );
        assert_eq!(alert.finality, "final", "{alert:#?}");
        let firing = of_leg(&fired, &(tx.clone(), wallet.clone()), "alert.fired").unwrap();
        let update = of_leg(&recovered, &(tx.clone(), wallet.clone()), "alert.updated").unwrap();
        assert_eq!(update["alert_id"], firing["alert_id"], "{update:#}");
        assert_eq!(update["event"]["source"]["kind"], "chain", "{update:#}");
        assert_eq!(
            update["facts"]["block"].as_u64(),
            Some(*block),
            "{update:#}"
        );
    }
    let mut standing: BTreeMap<Leg, usize> = BTreeMap::new();
    for alert in &trades {
        if alert.transitions.last().map(String::as_str) != Some("alert.retracted") {
            let key = (
                alert.line.tx.clone(),
                alert.line.wallet.clone(),
                alert.line.token.clone(),
            );
            *standing.entry(key).or_default() += 1;
        }
    }
    assert!(standing.values().all(|count| *count == 1), "{standing:#?}");
}

/// The maker of the `OrderFilled` log `log`, lowercase.
fn maker(log: &Value) -> String {
    let topic = log["topics"][2].as_str().unwrap().to_lowercase();
    format!("0x{}", &topic[topic.len() - 40..])
}

/// The webhook payload of type `kind` for the transaction `tx`.
fn of_tx<'a>(payloads: &'a [Value], tx: &str, kind: &str) -> Option<&'a Value> {
    payloads.iter().find(|payload| {
        payload["type"] == kind
            && payload["facts"]["tx"]
                .as_str()
                .is_some_and(|ours| ours.eq_ignore_ascii_case(tx))
    })
}

/// The webhook payload of type `kind` for the leg of transaction and wallet `leg`.
fn of_leg<'a>(payloads: &'a [Value], leg: &(String, String), kind: &str) -> Option<&'a Value> {
    payloads.iter().find(|payload| {
        payload["type"] == kind
            && payload["facts"]["tx"]
                .as_str()
                .map(str::to_lowercase)
                .as_ref()
                == Some(&leg.0)
            && payload["facts"]["wallet"]
                .as_str()
                .map(str::to_lowercase)
                .as_ref()
                == Some(&leg.1)
    })
}
