//! U27 (milestone 2): providers: takeover within 10 s, fail-back without lost or duplicated legs,
//! no takeover under facts-lane backpressure, lossy marks, the CU governor, chunked `eth_getLogs`,
//! resubscription on reconnect.
//!
//! Two fake providers on loopback, a hot one and a standby, under a `ManualClock`: the chain makes
//! a block every two virtual seconds, announced to every fake that has a `newHeads` subscription
//! and served to head probes; each test steps the clock one second at a time and waits for the
//! feed's decision at that second before going on.
#![cfg(test)]

use std::collections::{BTreeSet, HashMap, HashSet};
use std::num::{NonZeroU32, NonZeroUsize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::ids::{BlockHash, BlockNumber, TokenId, TxHash, Wallet};
use polyzing_net::ws::WsConnector;
use polyzing_sources::chain::failover::{Feed, FeedError, FeedEvent, FeedStatus};
use polyzing_sources::chain::governor::{CuPlan, DRPC_FREE};
use polyzing_sources::chain::provider::{
    DRPC_FREE_LOG_RANGE, PUBLICNODE_LOG_RANGE, Provider, ProviderConfig, ProviderRole,
    SubscriptionId,
};
use polyzing_sources::chain::rpc::{BlockTag, LIMIT_EXCEEDED, LogFilter, RpcError, TopicMatch};
use polyzing_sources::chain::{ProviderName, ProviderState};
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::fake_rpc::{FakeRpc, RpcReply, Transport};
use serde_json::{Value, json};
use tokio::sync::watch;
use url::Url;

const START: UtcMillis = UtcMillis::from_millis(1_764_504_000_000);
const FIRST_BLOCK: u64 = 98_000_000;
const PATIENCE: Duration = Duration::from_secs(20);
const SECOND: Duration = Duration::from_secs(1);

const EXCHANGE: &str = "0xe3333700ca9d93003f00f0f71f8515005f6c00aa";
const CTF: &str = "0x4d97dcd97ec945f40cf65f87097ace5ea0476045";
const WALLET: &str = "0x891270ab71cfa3b7820641dd3cae08ab2a45e003";
const ORDER_FILLED: &str = "0xd543adfd945773f1a62f74f0ee55a5e3b9b1a28262980ba90b1a89f2ea84d8ee";

const S1: SubscriptionId = SubscriptionId::Trades;
const S4: SubscriptionId = SubscriptionId::Logs(4);
const WALLETS: SubscriptionId = SubscriptionId::Logs(7);

const HOT: usize = 0;
const STANDBY: usize = 1;

fn wallet(text: &str) -> Wallet {
    text.parse().unwrap()
}

fn topic(text: &str) -> [u8; 32] {
    let digits = text.strip_prefix("0x").unwrap();
    let mut word = [0u8; 32];
    for (index, byte) in word.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&digits[2 * index..2 * index + 2], 16).unwrap();
    }
    word
}

fn padded(address: &str) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[12..].copy_from_slice(wallet(address).as_bytes());
    word
}

fn s1_filter() -> LogFilter {
    LogFilter::new(
        vec![wallet(EXCHANGE)],
        vec![
            TopicMatch::OneOf(vec![topic(ORDER_FILLED)]),
            TopicMatch::Any,
            TopicMatch::Any,
            TopicMatch::OneOf(vec![padded(EXCHANGE)]),
        ],
    )
    .unwrap()
}

fn filter_on(address: &str) -> LogFilter {
    LogFilter::new(
        vec![wallet(address)],
        vec![TopicMatch::OneOf(vec![[0x44; 32]])],
    )
    .unwrap()
}

/// Matches `eth_subscribe` params of a log subscription on `address`.
fn logs_on(address: &'static str) -> impl Fn(&Value) -> bool {
    move |params| params[0] == "logs" && params[1]["address"][0] == address
}

fn is_heads(params: &Value) -> bool {
    params[0] == "newHeads"
}

fn hash(n: u64) -> String {
    format!("0x{n:064x}")
}

fn head_json(n: u64) -> Value {
    json!({
        "number": format!("{n:#x}"),
        "hash": hash(n),
        "parentHash": hash(n - 1),
        "timestamp": format!("{:#x}", 1_764_504_000 + 2 * (n - FIRST_BLOCK)),
    })
}

fn log_json(address: &str, n: u64, index: u64, removed: bool) -> Value {
    json!({
        "address": address,
        "topics": [ORDER_FILLED, format!("0x{:064x}", n * 1000 + index), format!("0x{}", "00".repeat(32)), format!("0x{}", hex::encode_padded(EXCHANGE))],
        "data": "0x",
        "blockNumber": format!("{n:#x}"),
        "blockHash": hash(n),
        "transactionHash": format!("0x{n:032x}{index:032x}"),
        "transactionIndex": "0x0",
        "logIndex": format!("{index:#x}"),
        "removed": removed,
    })
}

mod hex {
    /// The 64 hex digits of `address` left-padded to a word.
    pub fn encode_padded(address: &str) -> String {
        format!("{:0>64}", address.trim_start_matches("0x"))
    }
}

/// A sequencer's key of a log.
type LogKey = (BlockHash, TxHash, u32);

fn key_of(n: u64, index: u64) -> LogKey {
    (
        hash(n).parse().unwrap(),
        format!("0x{n:032x}{index:032x}").parse().unwrap(),
        u32::try_from(index).unwrap(),
    )
}

fn number(value: &Value) -> u64 {
    u64::from_str_radix(value.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

fn config(name: &str, role: ProviderRole, fake: &FakeRpc) -> ProviderConfig {
    ProviderConfig::new(
        ProviderName::new(name).unwrap(),
        role,
        Url::parse(&fake.ws_url()).unwrap(),
        Url::parse(&fake.http_url()).unwrap(),
    )
    .unwrap()
}

/// Waits until the feed's status satisfies `what`, and returns it.
async fn until(
    status: &mut watch::Receiver<FeedStatus>,
    what: impl Fn(&FeedStatus) -> bool,
) -> FeedStatus {
    tokio::time::timeout(PATIENCE, status.wait_for(|status| what(status)))
        .await
        .expect("the feed's status never got there")
        .expect("the feed stopped")
        .clone()
}

/// Waits, in real time, until `check` holds: for what the fakes do after a socket closes.
async fn eventually(what: &str, check: impl Fn() -> bool) {
    let waited = tokio::time::timeout(PATIENCE, async {
        while !check() {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(waited.is_ok(), "never: {what}");
}

struct Rig {
    clock: ManualClock,
    hot: FakeRpc,
    standby: FakeRpc,
    providers: [Arc<Provider>; 2],
    feed: Feed,
    status: watch::Receiver<FeedStatus>,
    /// The chain's newest block, which both fakes serve to head probes.
    head: Arc<AtomicU64>,
    /// Every event taken from the feed, in order.
    events: Vec<FeedEvent>,
    /// Every log announced: its key, and whether some fake sent it to a subscription.
    announced: Vec<(LogKey, bool)>,
}

impl Rig {
    async fn start(standby_plan: Option<CuPlan>, capacity: usize) -> Self {
        let clock = ManualClock::new(START);
        let shared: Arc<dyn Clock> = Arc::new(clock.clone());
        let hot = FakeRpc::spawn(Arc::clone(&shared)).await.unwrap();
        let standby = FakeRpc::spawn(Arc::clone(&shared)).await.unwrap();
        let head = Arc::new(AtomicU64::new(FIRST_BLOCK));
        for fake in [&hot, &standby] {
            let head = Arc::clone(&head);
            fake.on("eth_getBlockByNumber", move |_| {
                RpcReply::Result(head_json(head.load(Ordering::SeqCst)))
            });
        }
        let sockets = Arc::new(WsConnector::new(Arc::clone(&shared)).unwrap());
        let mut standby_config =
            config("standby", ProviderRole::Standby, &standby).with_log_range(DRPC_FREE_LOG_RANGE);
        if let Some(plan) = standby_plan {
            standby_config = standby_config.with_compute_units(plan);
        }
        let providers = [config("hot", ProviderRole::Hot, &hot), standby_config].map(|config| {
            Arc::new(Provider::new(config, Arc::clone(&shared), Arc::clone(&sockets)).unwrap())
        });
        let feed = Feed::spawn(
            shared,
            providers.to_vec(),
            NonZeroUsize::new(capacity).unwrap(),
        )
        .unwrap();
        let status = feed.status();
        Self {
            clock,
            hot,
            standby,
            providers,
            feed,
            status,
            head,
            events: Vec::new(),
            announced: Vec::new(),
        }
    }

    fn now(&self) -> UtcMillis {
        self.clock.now()
    }

    fn fakes(&self) -> [&FakeRpc; 2] {
        [&self.hot, &self.standby]
    }

    /// One virtual second, and the feed's decision at it.
    async fn second(&mut self) -> FeedStatus {
        self.clock.advance(SECOND);
        let now = self.now();
        until(&mut self.status, |status| status.checked_at >= now).await
    }

    /// A new block: its head to every fake's `newHeads` subscribers, then `logs` S1 logs in it
    /// to every S1 subscriber; waits until every provider that was sent the head has it, and the
    /// feed has each of its logs once.
    async fn block(&mut self, logs: u64) -> u64 {
        let n = self.head.fetch_add(1, Ordering::SeqCst) + 1;
        let heard = self
            .fakes()
            .map(|fake| fake.notify(is_heads, head_json(n)) > 0);
        self.until_heard(heard).await;
        for index in 0..logs {
            let sent: usize = self
                .fakes()
                .iter()
                .map(|fake| fake.notify(logs_on(EXCHANGE), log_json(EXCHANGE, n, index, false)))
                .sum();
            self.announced.push((key_of(n, index), sent > 0));
            if sent > 0 {
                self.take_log(key_of(n, index)).await;
            }
        }
        n
    }

    /// Waits until each provider whose fake sent the head of this second has it, or has closed
    /// the socket it was sent on, so the virtual clock never runs ahead of a socket.
    async fn until_heard(&mut self, heard: [bool; 2]) {
        let now = self.now();
        let waited = tokio::time::timeout(PATIENCE, async {
            loop {
                let status = self.status.borrow().clone();
                let behind = [HOT, STANDBY].into_iter().any(|index| {
                    heard[index]
                        && status.providers[index].health.last_head_at < Some(now)
                        && self.fakes()[index].subscriptions().iter().any(is_heads)
                });
                if !behind {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(waited.is_ok(), "a provider never got the head of {now:?}");
    }

    /// Steps `seconds` seconds with a block every other second.
    async fn run(&mut self, seconds: u64, logs: u64) {
        for _ in 0..seconds {
            if self.second().await.checked_at.as_millis() / 1000 % 2 == 0 {
                self.block(logs).await;
            }
        }
    }

    /// Steps seconds, with blocks, until the status satisfies `what`; returns that status.
    async fn run_until(
        &mut self,
        at_most: u64,
        logs: u64,
        what: impl Fn(&FeedStatus) -> bool,
    ) -> FeedStatus {
        for _ in 0..at_most {
            let status = self.status.borrow().clone();
            if what(&status) {
                return status;
            }
            self.run(1, logs).await;
        }
        let status = self.status.borrow().clone();
        assert!(what(&status), "not within {at_most} s: {status:#?}");
        status
    }

    /// Takes events until the log `key` is among them.
    async fn take_log(&mut self, key: LogKey) {
        while !self.events.iter().any(|event| log_key(event) == Some(key)) {
            let event = tokio::time::timeout(PATIENCE, self.feed.next())
                .await
                .expect("the log never came");
            self.events.push(event);
        }
    }

    /// Takes every event already queued.
    fn take_queued(&mut self) {
        while let Some(event) = self.feed.try_next() {
            self.events.push(event);
        }
    }

    /// Takes events until `what` is among the events taken since the first `from`.
    async fn take_until(&mut self, from: usize, what: impl Fn(&FeedEvent) -> bool) {
        while !self.events.iter().skip(from).any(&what) {
            let event = tokio::time::timeout(PATIENCE, self.feed.next())
                .await
                .expect("the event never came");
            self.events.push(event);
        }
    }

    async fn subscribe_all(&mut self) {
        self.feed.subscribe(S1, s1_filter());
        self.feed.subscribe(S4, filter_on(CTF));
        let both: BTreeSet<SubscriptionId> = [S1, S4].into();
        until(&mut self.status, |status| {
            status.providers[HOT].live == both
        })
        .await;
    }

    fn gaps(&self) -> Vec<(SubscriptionId, Option<BlockNumber>)> {
        self.events
            .iter()
            .filter_map(|event| match event {
                FeedEvent::Gap { subscription, from } => Some((*subscription, *from)),
                _ => None,
            })
            .collect()
    }
}

fn log_key(event: &FeedEvent) -> Option<LogKey> {
    match event {
        FeedEvent::Log { log, .. } => Some((log.block_hash, log.tx, log.log_index)),
        _ => None,
    }
}

fn position(events: &[FeedEvent], what: impl Fn(&FeedEvent) -> bool) -> Option<usize> {
    events.iter().position(what)
}

fn live_on(provider: &str, id: SubscriptionId) -> impl Fn(&FeedEvent) -> bool {
    move |event| matches!(event, FeedEvent::Live { provider: on, subscription } if on.as_str() == provider && *subscription == id)
}

fn gap_of(id: SubscriptionId) -> impl Fn(&FeedEvent) -> bool {
    move |event| matches!(event, FeedEvent::Gap { subscription, .. } if *subscription == id)
}

#[tokio::test]
async fn the_standby_is_not_subscribed_while_the_hot_one_is_healthy() {
    let mut rig = Rig::start(None, 4_096).await;
    rig.subscribe_all().await;
    rig.run(40, 1).await;

    let status = rig.status.borrow().clone();
    let hot = &status.providers[HOT].health;
    let standby = &status.providers[STANDBY].health;
    assert!(hot.carrying && hot.state == ProviderState::Fresh, "{hot:?}");
    assert!(!standby.carrying, "{standby:?}");
    assert_eq!(standby.state, ProviderState::Fresh);
    assert!(status.providers[STANDBY].live.is_empty());
    assert!(rig.standby.subscriptions().is_empty());
    let calls = rig.standby.calls();
    assert!(
        calls
            .iter()
            .all(|call| call.transport == Transport::Http && call.method == "eth_getBlockByNumber"),
        "{calls:?}"
    );
    // Probed every 5 s over 40 s, never more often.
    assert!((6..=9).contains(&calls.len()), "{}", calls.len());
    for pair in calls.windows(2) {
        assert!(
            pair[1].at.saturating_duration_since(pair[0].at) >= Duration::from_secs(5),
            "{calls:?}"
        );
    }
    let hot_subscriptions = rig.hot.subscriptions();
    assert_eq!(hot_subscriptions.len(), 3, "{hot_subscriptions:?}");
    assert!(rig.gaps().is_empty());
}

#[tokio::test]
async fn a_frozen_hot_provider_is_replaced_within_ten_seconds() {
    let mut rig = Rig::start(None, 4_096).await;
    rig.subscribe_all().await;
    rig.run(10, 1).await;
    let last = rig.block(1).await;
    let frozen_at = rig.now();
    rig.hot.freeze();

    let taken = rig
        .run_until(15, 1, |status| status.providers[STANDBY].health.carrying)
        .await;
    let waited = taken.checked_at.saturating_duration_since(frozen_at);
    assert!(
        waited <= Duration::from_secs(10),
        "the takeover took {waited:?}"
    );
    assert!(!taken.providers[HOT].health.carrying);
    assert_eq!(taken.providers[HOT].health.state, ProviderState::Stale);

    let both: BTreeSet<SubscriptionId> = [S1, S4].into();
    rig.run_until(5, 1, |status| status.providers[STANDBY].live == both)
        .await;
    let moved = rig.standby.subscriptions();
    assert_eq!(moved.len(), 3, "{moved:?}");
    assert!(moved.iter().any(|params| logs_on(EXCHANGE)(params)));
    assert!(moved.iter().any(|params| logs_on(CTF)(params)));

    // Each subscription has a gap from just before the hot provider's last head, ended by the
    // standby's live mark.
    rig.take_queued();
    for id in [S1, S4] {
        let gap = position(&rig.events, gap_of(id)).unwrap();
        let live = position(&rig.events, live_on("standby", id)).unwrap();
        assert!(gap < live);
        assert_eq!(
            rig.events[gap],
            FeedEvent::Gap {
                subscription: id,
                from: Some(BlockNumber::new(last - 2))
            }
        );
    }
    // Logs announced while nobody carried S1 are at or after the gap's start.
    for (key, sent) in &rig.announced {
        if !sent {
            assert!(u64::from_str_radix(&key.0.to_string()[2..], 16).unwrap() >= last - 2);
        }
    }
}

#[tokio::test]
async fn fail_back_after_recovery_loses_and_duplicates_no_leg() {
    let mut rig = Rig::start(None, 4_096).await;
    rig.subscribe_all().await;
    rig.run(10, 1).await;
    rig.hot.freeze();
    let both: BTreeSet<SubscriptionId> = [S1, S4].into();
    rig.run_until(20, 1, |status| status.providers[STANDBY].live == both)
        .await;
    let carried_from = rig.announced.len();
    rig.run(20, 1).await;
    rig.hot.thaw();

    // Recovery: the hot provider's probe reconnects, its heads stay fresh for 60 s, it subscribes
    // everything again, and the standby lets go once its head has passed the hot one's.
    let mut overlap = false;
    let mut released = false;
    for _ in 0..150 {
        rig.run(1, 1).await;
        let status = rig.status.borrow().clone();
        let hot_has = status.providers[HOT].live == both;
        let standby_has = status.providers[STANDBY].live == both;
        overlap |= hot_has && standby_has;
        assert!(
            hot_has || standby_has || !status.providers[STANDBY].health.carrying,
            "{status:#?}"
        );
        if hot_has && !status.providers[STANDBY].health.carrying {
            released = true;
            break;
        }
    }
    assert!(released, "{:#?}", rig.status.borrow());
    assert!(
        overlap,
        "the hot provider subscribed before the standby let go"
    );
    rig.run(10, 1).await;
    eventually("the standby's subscriptions end", || {
        rig.standby.subscriptions().is_empty()
    })
    .await;
    assert_eq!(rig.hot.subscriptions().len(), 3);

    // From the takeover on, every log came live, from one provider or both.
    rig.take_queued();
    let mut copies: HashMap<LogKey, usize> = HashMap::new();
    for key in rig.events.iter().filter_map(log_key) {
        *copies.entry(key).or_default() += 1;
    }
    let after: Vec<&(LogKey, bool)> = rig.announced[carried_from..].iter().collect();
    // 10 blocks before the recovery, about 30 until the standby lets go, 5 after.
    assert!(after.len() >= 40, "{}", after.len());
    for (key, sent) in after {
        assert!(sent, "{key:?} reached no subscription");
        assert!(copies.contains_key(key), "{key:?} was lost");
    }
    // Duplicates come only from the overlap, and the sequencer's key makes them one leg each.
    let doubled = copies.values().filter(|count| **count > 1).count();
    assert!((1..=5).contains(&doubled), "{doubled}");
    let legs: HashSet<LogKey> = rig.events.iter().filter_map(log_key).collect();
    let live: HashSet<LogKey> = rig
        .announced
        .iter()
        .filter(|(_, sent)| *sent)
        .map(|(key, _)| *key)
        .collect();
    assert_eq!(legs, live);
    // The fail-back opened no gap: only the takeover did.
    assert_eq!(
        rig.gaps().iter().filter(|(id, _)| *id == S1).count(),
        1,
        "{:?}",
        rig.gaps()
    );
    assert!(position(&rig.events, live_on("hot", S1)).is_some());
}

#[tokio::test]
async fn a_stalled_consumer_causes_no_takeover_no_failover_and_no_gap() {
    let mut rig = Rig::start(None, 4_096).await;
    rig.subscribe_all().await;
    rig.run(10, 1).await;
    rig.take_queued();
    let before = rig.events.len();
    let stalled_at = rig.now();

    // Thirty virtual seconds in which nobody reads the feed, with heads and three logs a block.
    let mut statuses = Vec::new();
    let mut announced = Vec::new();
    for _ in 0..30 {
        let status = rig.second().await;
        if status.checked_at.as_millis() / 1000 % 2 == 0 {
            let n = rig.head.fetch_add(1, Ordering::SeqCst) + 1;
            assert_eq!(rig.hot.notify(is_heads, head_json(n)), 1);
            until(&mut rig.status, |status| {
                status.head.is_some_and(|head| head.number.get() == n)
            })
            .await;
            for index in 0..3 {
                assert_eq!(
                    rig.hot
                        .notify(logs_on(EXCHANGE), log_json(EXCHANGE, n, index, false)),
                    1
                );
                announced.push(key_of(n, index));
            }
        }
        statuses.push(rig.status.borrow().clone());
    }
    for status in &statuses {
        let hot = &status.providers[HOT].health;
        assert!(
            hot.carrying && hot.state == ProviderState::Fresh,
            "{status:#?}"
        );
        assert!(!status.providers[STANDBY].health.carrying);
        assert!(
            status
                .providers
                .iter()
                .any(|provider| provider.health.state == ProviderState::Fresh)
        );
    }
    assert!(
        rig.standby
            .calls()
            .iter()
            .all(|call| call.method != "eth_subscribe")
    );

    // The reader stamped heads as they came, not when they were read.
    for key in &announced {
        rig.take_log(*key).await;
    }
    let taken = &rig.events[before..];
    assert!(
        taken
            .iter()
            .all(|event| !matches!(event, FeedEvent::Gap { .. })),
        "{taken:?}"
    );
    let received: Vec<UtcMillis> = taken
        .iter()
        .filter_map(|event| match event {
            FeedEvent::Head { received_at, .. } => Some(*received_at),
            _ => None,
        })
        .collect();
    assert_eq!(received.len(), 15);
    assert_eq!(
        received.first(),
        Some(&stalled_at.saturating_add(2 * SECOND))
    );
    assert_eq!(
        received.last(),
        Some(&stalled_at.saturating_add(30 * SECOND))
    );
    let logs: Vec<LogKey> = taken.iter().filter_map(log_key).collect();
    assert_eq!(logs, announced);
}

#[tokio::test]
async fn a_full_buffer_gives_a_lossy_mark_and_a_backfill_of_that_range() {
    let mut rig = Rig::start(None, 4).await;
    rig.feed.subscribe(S1, s1_filter());
    until(&mut rig.status, |status| {
        status.providers[HOT].live.contains(&S1)
    })
    .await;
    let stored: Arc<Mutex<Vec<Value>>> = Arc::default();
    let served = Arc::clone(&stored);
    rig.hot.on("eth_getLogs", move |params| {
        let (from, to) = (
            number(&params[0]["fromBlock"]),
            number(&params[0]["toBlock"]),
        );
        let logs = served.lock().unwrap();
        let wanted: Vec<Value> = logs
            .iter()
            .filter(|log| (from..=to).contains(&number(&log["blockNumber"])))
            .cloned()
            .collect();
        RpcReply::Result(Value::Array(wanted))
    });
    rig.take_until(0, live_on("hot", S1)).await;
    rig.take_queued();
    let before = rig.events.len();

    // Ten logs while nobody reads: four fit.
    for n in 101..=110 {
        let log = log_json(EXCHANGE, n, 0, false);
        stored.lock().unwrap().push(log.clone());
        assert_eq!(rig.hot.notify(logs_on(EXCHANGE), log), 1);
    }
    // A head sent after them shows every one was read.
    rig.second().await;
    let n = rig.head.fetch_add(1, Ordering::SeqCst) + 1;
    let heard = rig
        .fakes()
        .map(|fake| fake.notify(is_heads, head_json(n)) > 0);
    rig.until_heard(heard).await;
    // The consumer makes room, and the next decision gives the gap its live mark.
    rig.take_queued();
    rig.second().await;
    rig.take_until(before, live_on("hot", S1)).await;
    let taken = rig.events[before..].to_vec();
    let blocks_of = |events: &[FeedEvent]| -> Vec<u64> {
        events
            .iter()
            .filter_map(|event| match event {
                FeedEvent::Log { log, .. } => Some(log.block.get()),
                _ => None,
            })
            .collect()
    };
    let gap = position(&taken, gap_of(S1)).unwrap();
    let live = position(&taken, live_on("hot", S1)).unwrap();
    assert!(gap < live, "{taken:?}");
    assert_eq!(blocks_of(&taken[..gap]), [101, 102, 103, 104]);
    assert_eq!(
        taken[gap],
        FeedEvent::Gap {
            subscription: S1,
            from: Some(BlockNumber::new(105))
        }
    );
    // Whatever comes between the gap and its live mark, the backfill covers.
    assert!(
        blocks_of(&taken[gap..live])
            .iter()
            .all(|block| (106..=110).contains(block)),
        "{taken:?}"
    );
    // The socket lost nothing, so S1 was not subscribed again.
    let resubscribed = rig
        .hot
        .calls()
        .iter()
        .filter(|call| call.method == "eth_subscribe" && logs_on(EXCHANGE)(&call.params))
        .count();
    assert_eq!(resubscribed, 1);
    assert_eq!(rig.hot.subscriptions().len(), 2);
    let status = rig.status.borrow().clone();
    assert!(
        !status.providers[STANDBY].health.carrying,
        "a full buffer is never a takeover"
    );

    // The backfill of the gap's range finds the dropped logs.
    let head = BlockNumber::new(110);
    let backfilled = rig.providers[HOT]
        .get_logs(&s1_filter(), BlockNumber::new(105), head)
        .await
        .unwrap();
    let blocks: Vec<u64> = backfilled.iter().map(|log| log.block.get()).collect();
    assert_eq!(blocks, [105, 106, 107, 108, 109, 110]);
}

#[tokio::test]
async fn reconnect_resubscribes_every_filter() {
    let mut rig = Rig::start(None, 4_096).await;
    rig.feed.subscribe(S1, s1_filter());
    rig.feed.subscribe(S4, filter_on(CTF));
    rig.feed.subscribe(WALLETS, filter_on(WALLET));
    let all: BTreeSet<SubscriptionId> = [S1, S4, WALLETS].into();
    until(&mut rig.status, |status| status.providers[HOT].live == all).await;
    rig.run(6, 1).await;
    let mut before = rig.hot.subscriptions();
    let last = rig.head.load(Ordering::SeqCst);
    rig.take_queued();
    let taken = rig.events.len();

    rig.hot.drop_connections();
    rig.run_until(10, 1, |status| status.providers[HOT].live.is_empty())
        .await;
    rig.run_until(10, 1, |status| status.providers[HOT].live == all)
        .await;
    let mut after = rig.hot.subscriptions();
    before.sort_by_key(Value::to_string);
    after.sort_by_key(Value::to_string);
    assert_eq!(before.len(), 4);
    assert_eq!(after, before);
    assert!(!rig.status.borrow().providers[STANDBY].health.carrying);

    rig.take_queued();
    let events = &rig.events[taken..];
    for id in all {
        let gap = position(events, gap_of(id)).unwrap();
        let live = position(events, live_on("hot", id)).unwrap();
        assert!(gap < live, "{events:?}");
        assert!(
            matches!(&events[gap], FeedEvent::Gap { from: Some(from), .. } if from.get() <= last - 2),
            "{:?}",
            events[gap]
        );
    }
}

#[tokio::test]
async fn removed_true_passes_through() {
    let mut rig = Rig::start(None, 4_096).await;
    rig.subscribe_all().await;
    let n = rig.block(0).await;
    assert_eq!(
        rig.hot
            .notify(logs_on(EXCHANGE), log_json(EXCHANGE, n, 3, true)),
        1
    );
    rig.take_log(key_of(n, 3)).await;
    let removed = rig.events.iter().find_map(|event| match event {
        FeedEvent::Log {
            log,
            subscription,
            provider,
            ..
        } if log.log_index == 3 => Some((log.removed, *subscription, provider.as_str().to_owned())),
        _ => None,
    });
    assert_eq!(removed, Some((true, S1, "hot".to_owned())));

    rig.hot.on("eth_getLogs", move |_| {
        RpcReply::Result(json!([log_json(EXCHANGE, n, 3, true)]))
    });
    let logs = rig.providers[HOT]
        .get_logs(&s1_filter(), BlockNumber::new(n), BlockNumber::new(n))
        .await
        .unwrap();
    assert!(logs.iter().all(|log| log.removed) && logs.len() == 1);
}

#[tokio::test]
async fn the_governor_moves_s1_off_the_standby_when_the_projection_drops_under_ten_days() {
    let mut rig = Rig::start(Some(DRPC_FREE), 65_536).await;
    rig.subscribe_all().await;
    // Probes alone: 20 CU every 5 s, which lasts months.
    rig.run(70, 1).await;
    let probing = rig.status.borrow().providers[STANDBY].health.cu_days_left;
    assert!(probing.is_some_and(|days| days > 10), "{probing:?}");

    rig.hot.freeze();
    let both: BTreeSet<SubscriptionId> = [S1, S4].into();
    let taken = rig
        .run_until(20, 1, |status| status.providers[STANDBY].live == both)
        .await;
    assert!(!taken.providers[STANDBY].health.trades_moved_off);
    let spent_at_takeover = rig.providers[STANDBY].compute_units_spent().unwrap();

    // S1 on the standby: eight logs a block, 100 CU a second with the heads.
    let moved = rig
        .run_until(70, 8, |status| {
            status.providers[STANDBY].health.trades_moved_off
        })
        .await;
    let standby = &moved.providers[STANDBY].health;
    assert!(
        standby.cu_days_left.is_some_and(|days| days <= 10),
        "{standby:?}"
    );
    assert!(standby.carrying);
    assert!(rig.providers[STANDBY].compute_units_spent().unwrap() > spent_at_takeover + 2_000);
    rig.run_until(5, 0, |status| status.providers[STANDBY].live == [S4].into())
        .await;
    eventually("S1 leaves the standby", || {
        !rig.standby
            .subscriptions()
            .iter()
            .any(|params| logs_on(EXCHANGE)(params))
    })
    .await;

    // It stays off while the takeover lasts, with a gap after its live mark.
    rig.run(20, 8).await;
    let status = rig.status.borrow().clone();
    assert!(status.providers[STANDBY].health.trades_moved_off);
    assert_eq!(status.providers[STANDBY].live, [S4].into());
    rig.take_queued();
    let live = position(&rig.events, live_on("standby", S1)).unwrap();
    let gaps: Vec<usize> = rig
        .events
        .iter()
        .enumerate()
        .filter(|(_, event)| gap_of(S1)(event))
        .map(|(index, _)| index)
        .collect();
    assert_eq!(gaps.len(), 2, "{:?}", rig.gaps());
    assert!(gaps[0] < live && live < gaps[1]);
}

#[tokio::test]
async fn cu_projection_counts_notifications() {
    let clock = ManualClock::new(START);
    let shared: Arc<dyn Clock> = Arc::new(clock.clone());
    let fake = FakeRpc::spawn(Arc::clone(&shared)).await.unwrap();
    let sockets = Arc::new(WsConnector::new(Arc::clone(&shared)).unwrap());
    let plan = CuPlan {
        per_call: 7,
        per_notification: 20,
        ..DRPC_FREE
    };
    let provider = Arc::new(
        Provider::new(
            config("metered", ProviderRole::Hot, &fake).with_compute_units(plan),
            Arc::clone(&shared),
            sockets,
        )
        .unwrap(),
    );
    assert_eq!(provider.compute_units_spent(), Some(0));
    let feed = Feed::spawn(
        shared,
        vec![Arc::clone(&provider)],
        NonZeroUsize::new(4_096).unwrap(),
    )
    .unwrap();
    let mut status = feed.status();
    feed.subscribe(S1, s1_filter());
    until(&mut status, |status| status.providers[0].live.contains(&S1)).await;
    // Two subscribes: newHeads and S1.
    assert_eq!(provider.compute_units_spent(), Some(14));

    for n in 1..=50 {
        let head = FIRST_BLOCK + n;
        assert_eq!(fake.notify(is_heads, head_json(head)), 1);
        assert_eq!(
            fake.notify(logs_on(EXCHANGE), log_json(EXCHANGE, head, 0, false)),
            1
        );
        until(&mut status, |status| {
            status.head.is_some_and(|block| block.number.get() == head)
        })
        .await;
    }
    let mut logs = 0;
    while logs < 50 {
        if matches!(
            tokio::time::timeout(PATIENCE, feed.next()).await.unwrap(),
            FeedEvent::Log { .. }
        ) {
            logs += 1;
        }
    }
    assert_eq!(provider.compute_units_spent(), Some(14 + 100 * 20));

    // A call is billed too.
    fake.on("eth_getBlockByNumber", |_| {
        RpcReply::Result(head_json(FIRST_BLOCK + 50))
    });
    provider.block(BlockTag::Latest).await.unwrap();
    assert_eq!(provider.compute_units_spent(), Some(14 + 100 * 20 + 7));

    // The projection, once a window is measured, is the governor's over what was billed.
    for _ in 0..61 {
        clock.advance(SECOND);
        let now = clock.now();
        until(&mut status, |status| status.checked_at >= now).await;
    }
    let days = status.borrow().providers[0].health.cu_days_left;
    assert!(days.is_some(), "{days:?}");
}

#[tokio::test]
async fn chunking_respects_100_and_1000_blocks() {
    let clock = ManualClock::new(START);
    let shared: Arc<dyn Clock> = Arc::new(clock.clone());
    let sockets = Arc::new(WsConnector::new(Arc::clone(&shared)).unwrap());
    for (width, from, to, ranges) in [
        (
            DRPC_FREE_LOG_RANGE,
            1_000,
            1_249,
            vec![(1_000, 1_099), (1_100, 1_199), (1_200, 1_249)],
        ),
        (
            PUBLICNODE_LOG_RANGE,
            0,
            2_500,
            vec![(0, 999), (1_000, 1_999), (2_000, 2_500)],
        ),
        (DRPC_FREE_LOG_RANGE, 7, 106, vec![(7, 106)]),
        (DRPC_FREE_LOG_RANGE, 9, 9, vec![(9, 9)]),
        (PUBLICNODE_LOG_RANGE, 10, 9, vec![]),
    ] {
        let fake = FakeRpc::spawn(Arc::clone(&shared)).await.unwrap();
        fake.on("eth_getLogs", |params| {
            let (from, to) = (
                number(&params[0]["fromBlock"]),
                number(&params[0]["toBlock"]),
            );
            RpcReply::Result(json!([
                log_json(EXCHANGE, from, 0, false),
                log_json(EXCHANGE, to, 1, false)
            ]))
        });
        let provider = Provider::new(
            config("chunked", ProviderRole::Standby, &fake).with_log_range(width),
            Arc::clone(&shared),
            Arc::clone(&sockets),
        )
        .unwrap();
        let logs = provider
            .get_logs(&s1_filter(), BlockNumber::new(from), BlockNumber::new(to))
            .await
            .unwrap();
        let asked: Vec<(u64, u64)> = fake
            .calls()
            .iter()
            .map(|call| {
                (
                    number(&call.params[0]["fromBlock"]),
                    number(&call.params[0]["toBlock"]),
                )
            })
            .collect();
        assert_eq!(asked, ranges, "{width}");
        assert!(asked.iter().all(|(first, last)| last - first < width.get()));
        let blocks: Vec<u64> = logs.iter().map(|log| log.block.get()).collect();
        let expected: Vec<u64> = ranges
            .iter()
            .flat_map(|(first, last)| [*first, *last])
            .collect();
        assert_eq!(blocks, expected);
        fake.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn provider_errors_and_limits_come_back_typed() {
    let clock = ManualClock::new(START);
    let shared: Arc<dyn Clock> = Arc::new(clock.clone());
    let sockets = Arc::new(WsConnector::new(Arc::clone(&shared)).unwrap());
    let fake = FakeRpc::spawn(Arc::clone(&shared)).await.unwrap();
    let provider = Arc::new(
        Provider::new(
            config("strict", ProviderRole::Standby, &fake),
            Arc::clone(&shared),
            sockets,
        )
        .unwrap(),
    );

    // A range the provider refuses.
    fake.on("eth_getLogs", |_| RpcReply::Error {
        code: LIMIT_EXCEEDED,
        message: "range too large".to_owned(),
    });
    let refused = provider
        .get_logs(&s1_filter(), BlockNumber::new(1), BlockNumber::new(2))
        .await;
    assert!(
        matches!(
            refused,
            Err(RpcError::Rpc {
                code: LIMIT_EXCEEDED,
                ..
            })
        ),
        "{refused:?}"
    );

    // A method the provider does not have.
    let unknown = provider.call("eth_chainId", json!([])).await;
    assert!(
        matches!(unknown, Err(RpcError::Rpc { code: -32601, .. })),
        "{unknown:?}"
    );

    // A receipt it does not know, and one it does.
    fake.on("eth_getTransactionReceipt", |params| {
        if params[0] == "0x33df0aa03dc8fcf369eeafbb41999a5027a74653f9fbc9d961b59b029bf6dc2b" {
            let text = std::fs::read_to_string(format!(
                "{}/../polyzing-testkit/fixtures/chain/receipt_v2_fill.json",
                env!("CARGO_MANIFEST_DIR")
            ))
            .unwrap();
            let answer: Value = serde_json::from_str(&text).unwrap();
            RpcReply::Result(answer["result"].clone())
        } else {
            RpcReply::Result(Value::Null)
        }
    });
    let tx: TxHash = "0x33df0aa03dc8fcf369eeafbb41999a5027a74653f9fbc9d961b59b029bf6dc2b"
        .parse()
        .unwrap();
    let receipt = provider.receipt(tx).await.unwrap().unwrap();
    assert_eq!(receipt.tx, tx);
    assert!(!receipt.logs.is_empty());
    assert_eq!(
        provider.receipt(TxHash::from_bytes([1; 32])).await.unwrap(),
        None
    );

    // balanceOfBatch goes 200 pairs a call, in order.
    fake.on("eth_call", |params| {
        let data = params[0]["data"].as_str().unwrap();
        let pairs = (data.len() - 2 - 8) / 64 / 2 - 2;
        let mut answer = format!("0x{:064x}{pairs:064x}", 32);
        for index in 0..pairs {
            answer.push_str(&format!("{index:064x}"));
        }
        RpcReply::Result(Value::String(answer))
    });
    let holdings: Vec<(Wallet, TokenId)> = (0..450u32)
        .map(|index| {
            let mut token = [0u8; 32];
            token[28..].copy_from_slice(&index.to_be_bytes());
            (wallet(WALLET), TokenId::from_be_bytes(token))
        })
        .collect();
    let balances = provider
        .balance_of_batch(wallet(CTF), &holdings, BlockTag::Finalized)
        .await
        .unwrap();
    assert_eq!(balances.len(), 450);
    assert_eq!(balances[199][31], 199);
    assert_eq!(balances[200][31], 0);
    let calls: Vec<usize> = fake
        .calls()
        .iter()
        .filter(|call| call.method == "eth_call")
        .map(|call| {
            assert_eq!(call.params[1], "finalized");
            (call.params[0]["data"].as_str().unwrap().len() - 2 - 8) / 64 / 2 - 2
        })
        .collect();
    assert_eq!(calls, [200, 200, 50]);
    assert!(
        provider
            .balance_of_batch(wallet(CTF), &[], BlockTag::Latest)
            .await
            .unwrap()
            .is_empty()
    );

    // A 429 holds every later call back for its Retry-After, plus at most a second of jitter.
    fake.on("eth_blockNumber", |_| RpcReply::Status {
        status: 429,
        retry_after: Some(3),
    });
    let limited = provider.call("eth_blockNumber", json!([])).await;
    assert!(
        matches!(limited, Err(RpcError::Status { status: 429, retry_after: Some(wait) }) if wait == Duration::from_secs(3)),
        "{limited:?}"
    );
    fake.on("eth_blockNumber", |_| RpcReply::Result(json!("0x10")));
    let calls_before = fake.calls().len();
    let later = tokio::spawn({
        let provider = Arc::clone(&provider);
        async move { provider.call("eth_blockNumber", json!([])).await }
    });
    clock.wait_for_sleepers(1).await;
    clock.advance(Duration::from_secs(2));
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    assert_eq!(fake.calls().len(), calls_before, "sent before Retry-After");
    clock.advance(Duration::from_secs(2));
    assert_eq!(later.await.unwrap().unwrap(), json!("0x10"));

    // No answer at all: the RPC timeout ends the call.
    fake.on("eth_blockNumber", |_| RpcReply::Hang);
    let hung = tokio::spawn({
        let provider = Arc::clone(&provider);
        async move { provider.call("eth_blockNumber", json!([])).await }
    });
    clock.wait_for_sleepers(1).await;
    clock.advance(Duration::from_secs(5));
    let timed_out = hung.await.unwrap();
    assert!(matches!(timed_out, Err(RpcError::Http(_))), "{timed_out:?}");
    fake.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_feed_needs_one_hot_provider_and_at_most_one_standby() {
    let clock = ManualClock::new(START);
    let shared: Arc<dyn Clock> = Arc::new(clock.clone());
    let sockets = Arc::new(WsConnector::new(Arc::clone(&shared)).unwrap());
    let fake = FakeRpc::spawn(Arc::clone(&shared)).await.unwrap();
    let provider = |name: &str, role| {
        Arc::new(
            Provider::new(
                config(name, role, &fake),
                Arc::clone(&shared),
                Arc::clone(&sockets),
            )
            .unwrap(),
        )
    };
    let capacity = NonZeroUsize::new(16).unwrap();
    let spawn =
        |providers: Vec<Arc<Provider>>| Feed::spawn(Arc::clone(&shared), providers, capacity).err();
    assert_eq!(spawn(vec![]), Some(FeedError::NoHotProvider));
    assert_eq!(
        spawn(vec![provider("a", ProviderRole::Standby)]),
        Some(FeedError::NoHotProvider)
    );
    assert_eq!(
        spawn(vec![
            provider("a", ProviderRole::Hot),
            provider("b", ProviderRole::Standby),
            provider("c", ProviderRole::Standby)
        ]),
        Some(FeedError::SecondStandby)
    );
    assert!(matches!(
        spawn(vec![
            provider("a", ProviderRole::Hot),
            provider("a", ProviderRole::Standby)
        ]),
        Some(FeedError::DuplicateName(_))
    ));
    assert_eq!(
        spawn(vec![
            provider("a", ProviderRole::Hot),
            provider("b", ProviderRole::Hot)
        ]),
        None
    );
}

/// Every event's fields, as text, for a test that reads what was logged.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<String>>>);

impl tracing::Subscriber for Captured {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut line = String::new();
        event.record(
            &mut |field: &tracing::field::Field, value: &dyn std::fmt::Debug| {
                line.push_str(&format!("{}={value:?} ", field.name()));
            },
        );
        self.0.lock().unwrap().push(line);
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// The calls of `fake` that subscribe logs, after `since`.
fn log_subscribes(fake: &FakeRpc, since: UtcMillis) -> Vec<UtcMillis> {
    fake.calls()
        .iter()
        .filter(|call| {
            call.method == "eth_subscribe" && call.params[0] == "logs" && call.at > since
        })
        .map(|call| call.at)
        .collect()
}

/// How many sockets subscribed `newHeads` on `fake`: one per connection.
fn head_subscribes(fake: &FakeRpc) -> usize {
    fake.calls()
        .iter()
        .filter(|call| call.method == "eth_subscribe" && is_heads(&call.params))
        .count()
}

/// The fake's own `eth_subscribe` for everything but logs on `refused`, which gets `reply`.
fn subscribe_except(refused: &'static str, reply: RpcReply) -> impl Fn(&Value) -> RpcReply {
    move |params| {
        if logs_on(refused)(params) {
            reply.clone()
        } else {
            RpcReply::Error {
                code: -32_601,
                message: "built in".to_owned(),
            }
        }
    }
}

/// A rig whose hot provider froze, was taken over, came back, and has just been given the
/// subscriptions again: it is asked for them, and has confirmed them.
async fn failing_back() -> Rig {
    let mut rig = Rig::start(None, 4_096).await;
    rig.subscribe_all().await;
    rig.run(10, 1).await;
    rig.hot.freeze();
    let both: BTreeSet<SubscriptionId> = [S1, S4].into();
    rig.run_until(20, 1, |status| status.providers[STANDBY].live == both)
        .await;
    rig.run(10, 1).await;
    rig.hot.thaw();
    rig.run_until(90, 1, |status| status.providers[HOT].health.carrying)
        .await;
    until(&mut rig.status, |status| status.providers[HOT].live == both).await;
    rig
}

#[tokio::test]
async fn the_takeover_comes_ten_seconds_after_the_last_hot_head_and_not_before() {
    let mut rig = Rig::start(None, 4_096).await;
    rig.subscribe_all().await;
    rig.run(10, 1).await;
    let last_head = rig.status.borrow().providers[HOT]
        .health
        .last_head_at
        .unwrap();
    rig.hot.freeze();
    let mut decisions = Vec::new();
    for _ in 0..14 {
        rig.run(1, 1).await;
        let status = rig.status.borrow().clone();
        decisions.push((
            status.checked_at.saturating_duration_since(last_head),
            status.providers[STANDBY].health.carrying,
        ));
    }
    for (silent, carrying) in &decisions {
        assert_eq!(
            *carrying,
            *silent >= Duration::from_secs(10),
            "{decisions:?}"
        );
    }
}

#[tokio::test]
async fn the_hot_provider_is_asked_for_logs_again_after_sixty_seconds_of_fresh_heads() {
    let mut rig = Rig::start(None, 4_096).await;
    rig.subscribe_all().await;
    rig.run(10, 1).await;
    rig.hot.freeze();
    rig.run_until(20, 1, |status| status.providers[STANDBY].health.carrying)
        .await;
    let taken_at = rig.now();
    rig.run(10, 1).await;
    let thawed_at = rig.now();
    rig.hot.thaw();
    // The first head after the thaw starts the run of fresh heads.
    let fresh_since = rig
        .run_until(40, 1, |status| {
            status.providers[HOT].health.last_head_at > Some(thawed_at)
        })
        .await
        .providers[HOT]
        .health
        .last_head_at
        .unwrap();
    rig.run_until(80, 1, |status| status.providers[HOT].health.carrying)
        .await;
    // The clock stays at the second of the decision until the subscribe is out, so the fake
    // stamps it with that second.
    eventually("the hot provider is asked for logs", || {
        !log_subscribes(&rig.hot, taken_at).is_empty()
    })
    .await;
    let asked = log_subscribes(&rig.hot, taken_at);
    let after = asked[0].saturating_duration_since(fresh_since);
    assert_eq!(
        after,
        Duration::from_secs(60),
        "asked {after:?} into the run"
    );
}

#[tokio::test]
async fn the_standby_lets_go_only_after_passing_the_handover_block() {
    let mut rig = failing_back().await;
    // Block n reaches the hot provider at once and the standby late, so the hot provider's
    // head, n, is the handover block, and n's logs come only from the standby.
    let n = rig.head.fetch_add(1, Ordering::SeqCst) + 1;
    assert_eq!(rig.hot.notify(is_heads, head_json(n)), 1);
    rig.until_heard([true, false]).await;
    // The first decision takes the handover block; the second must keep the standby.
    rig.second().await;
    rig.second().await;
    assert!(rig.status.borrow().providers[STANDBY].health.carrying);
    let heard = rig.standby.notify(is_heads, head_json(n)) > 0;
    rig.until_heard([false, heard]).await;
    for index in 0..3 {
        rig.standby
            .notify(logs_on(EXCHANGE), log_json(EXCHANGE, n, index, false));
    }
    for index in 0..3 {
        rig.take_log(key_of(n, index)).await;
    }
    // Past block n, the standby lets go.
    rig.run_until(6, 1, |status| !status.providers[STANDBY].health.carrying)
        .await;
}

#[tokio::test]
async fn a_standby_dying_during_the_overlap_leaves_gaps_and_the_hot_provider_carrying() {
    let mut rig = failing_back().await;
    rig.second().await;
    // The standby goes silent with the handover block taken and not passed.
    let standby_last = rig.head.load(Ordering::SeqCst);
    rig.standby.freeze();
    let released = rig
        .run_until(15, 1, |status| !status.providers[STANDBY].health.carrying)
        .await;
    assert!(released.providers[HOT].health.carrying);
    rig.take_queued();
    for id in [S1, S4] {
        let gap = rig.events.iter().rposition(gap_of(id)).unwrap();
        assert_eq!(
            rig.events[gap],
            FeedEvent::Gap {
                subscription: id,
                from: Some(BlockNumber::new(standby_last - 2))
            }
        );
        assert!(
            rig.events[gap..].iter().any(live_on("hot", id)),
            "{:?}",
            &rig.events[gap..]
        );
    }
}

#[tokio::test]
async fn no_takeover_without_a_fresh_standby() {
    let mut rig = Rig::start(None, 4_096).await;
    rig.subscribe_all().await;
    rig.run(10, 1).await;
    // The standby's head probes hang until they time out: it goes stale.
    rig.standby.freeze();
    rig.run(12, 1).await;
    assert_eq!(
        rig.status.borrow().providers[STANDBY].health.state,
        ProviderState::Stale
    );
    rig.hot.freeze();
    rig.run(15, 1).await;
    let status = rig.status.borrow().clone();
    assert_eq!(status.providers[HOT].health.state, ProviderState::Stale);
    assert!(!status.providers[STANDBY].health.carrying, "{status:#?}");
    assert!(rig.gaps().is_empty());
    // Fresh again, it takes over.
    rig.standby.thaw();
    rig.run_until(12, 1, |status| status.providers[STANDBY].health.carrying)
        .await;
}

#[tokio::test]
async fn a_subscription_dropped_and_wanted_again_in_one_change_runs_its_new_filter() {
    let mut rig = Rig::start(None, 4_096).await;
    rig.feed.subscribe(S4, filter_on(CTF));
    until(&mut rig.status, |status| {
        status.providers[HOT].live.contains(&S4)
    })
    .await;
    // Dropped and wanted again before the driver looks: it sees one change.
    rig.feed.unsubscribe(S4);
    rig.feed.subscribe(S4, filter_on(WALLET));
    eventually("the new filter runs alone", || {
        let running = rig.hot.subscriptions();
        running.iter().any(|params| logs_on(WALLET)(params))
            && !running.iter().any(|params| logs_on(CTF)(params))
    })
    .await;
}

#[tokio::test]
async fn an_unsubscribe_the_provider_does_not_confirm_closes_the_socket() {
    let mut rig = Rig::start(None, 4_096).await;
    rig.hot
        .on("eth_unsubscribe", |_| RpcReply::Result(json!(false)));
    rig.subscribe_all().await;
    rig.feed.unsubscribe(S1);
    // The provider still has S1 and bills it: only closing the socket ends it.
    eventually("S1 ends on the provider", || {
        !rig.hot
            .subscriptions()
            .iter()
            .any(|params| logs_on(EXCHANGE)(params))
    })
    .await;
    rig.run_until(10, 1, |status| status.providers[HOT].live == [S4].into())
        .await;
    assert_eq!(head_subscribes(&rig.hot), 2);
    assert_eq!(rig.hot.subscriptions().len(), 2);
}

#[tokio::test]
async fn socket_requests_wait_for_the_request_budget_while_reads_go_on() {
    let clock = ManualClock::new(START);
    let shared: Arc<dyn Clock> = Arc::new(clock.clone());
    let fake = FakeRpc::spawn(Arc::clone(&shared)).await.unwrap();
    let sockets = Arc::new(WsConnector::new(Arc::clone(&shared)).unwrap());
    let plan = CuPlan {
        per_call: 7,
        per_notification: 3,
        ..DRPC_FREE
    };
    // One request a second: ten at once, then one a second.
    let provider = Arc::new(
        Provider::new(
            config("paced", ProviderRole::Hot, &fake)
                .with_requests_per_second(NonZeroU32::MIN)
                .with_compute_units(plan),
            Arc::clone(&shared),
            sockets,
        )
        .unwrap(),
    );
    let feed = Feed::spawn(
        shared,
        vec![Arc::clone(&provider)],
        NonZeroUsize::new(4_096).unwrap(),
    )
    .unwrap();
    let mut status = feed.status();
    let ids: Vec<SubscriptionId> = (0..15).map(SubscriptionId::Logs).collect();
    for (index, id) in ids.iter().enumerate() {
        let address: Wallet = format!("0x{:040x}", 0x1000 + index).parse().unwrap();
        feed.subscribe(*id, LogFilter::new(vec![address], Vec::new()).unwrap());
    }
    let subscribes = || {
        fake.calls()
            .iter()
            .filter(|call| call.method == "eth_subscribe")
            .count()
    };
    // newHeads and nine filters fit the burst of ten; the rest wait.
    eventually("the burst is sent", || subscribes() >= 10).await;
    for _ in 0..1_000 {
        tokio::task::yield_now().await;
    }
    assert_eq!(subscribes(), 10);
    // Billed for what was sent, not for what waits.
    assert_eq!(provider.compute_units_spent(), Some(10 * 7));
    // Reads go on while requests wait.
    assert_eq!(fake.notify(is_heads, head_json(FIRST_BLOCK + 1)), 1);
    until(&mut status, |status| {
        status
            .head
            .is_some_and(|head| head.number.get() == FIRST_BLOCK + 1)
    })
    .await;
    for second in 1..=6 {
        clock.advance(SECOND);
        eventually("the next request is sent", || subscribes() >= 10 + second).await;
        for _ in 0..200 {
            tokio::task::yield_now().await;
        }
        assert_eq!(subscribes(), 10 + second);
    }
    let all: BTreeSet<SubscriptionId> = ids.into_iter().collect();
    until(&mut status, |status| status.providers[0].live == all).await;
    // Sixteen calls and the one head.
    assert_eq!(provider.compute_units_spent(), Some(16 * 7 + 3));
}

#[tokio::test]
async fn an_unanswered_request_breaks_its_socket_at_its_deadline_however_busy_it_is() {
    let mut rig = Rig::start(None, 4_096).await;
    rig.hot
        .on("eth_subscribe", subscribe_except(CTF, RpcReply::Hang));
    rig.feed.subscribe(S1, s1_filter());
    until(&mut rig.status, |status| {
        status.providers[HOT].live.contains(&S1)
    })
    .await;
    // S4's answer never comes: its socket is due to break five seconds on.
    rig.feed.subscribe(S4, filter_on(CTF));
    eventually("S4 is asked", || {
        rig.hot
            .calls()
            .iter()
            .any(|call| logs_on(CTF)(&call.params))
    })
    .await;
    rig.run(4, 0).await;
    // A burst of heads keeps the socket busy as the deadline passes.
    let first = rig.head.load(Ordering::SeqCst) + 1;
    let last = first + 899;
    for n in first..=last {
        rig.hot.notify(is_heads, head_json(n));
    }
    rig.head.store(last, Ordering::SeqCst);
    let mut seen = rig.status.clone();
    until(&mut seen, |status| {
        status
            .head
            .is_some_and(|head| head.number.get() >= first + 100)
    })
    .await;
    // The session does not run while this test does: the queue holds exactly what it has read.
    rig.take_queued();
    let read = newest_head(&rig.events);
    rig.clock.advance(SECOND);
    until(&mut seen, |status| {
        !status.providers[HOT].live.contains(&S1)
    })
    .await;
    rig.take_queued();
    assert!(read.is_some_and(|head| head < last));
    assert_eq!(
        newest_head(&rig.events),
        read,
        "frames were read past the deadline"
    );
}

/// The newest head among `events`.
fn newest_head(events: &[FeedEvent]) -> Option<u64> {
    events
        .iter()
        .filter_map(|event| match event {
            FeedEvent::Head { head, .. } => Some(head.number.get()),
            _ => None,
        })
        .max()
}

#[tokio::test]
async fn a_failed_head_probe_logs_no_provider_message() {
    let captured = Captured::default();
    let _logging = tracing::subscriber::set_default(captured.clone());
    let mut rig = Rig::start(None, 4_096).await;
    rig.standby.on("eth_getBlockByNumber", |_| RpcReply::Error {
        code: -32_000,
        message: "upstream https://lb.drpc.org/ogrpc?dkey=SECRET-KEY failed".to_owned(),
    });
    rig.subscribe_all().await;
    rig.run(12, 0).await;
    let lines = captured.0.lock().unwrap().clone();
    assert!(
        lines
            .iter()
            .any(|line| line.contains("head probe failed") && line.contains("standby")),
        "{lines:?}"
    );
    assert!(
        lines.iter().all(|line| !line.contains("SECRET-KEY")),
        "{lines:?}"
    );
}

#[tokio::test]
async fn a_refused_filter_is_reported_and_the_rest_keep_running() {
    let mut rig = Rig::start(None, 4_096).await;
    rig.hot.on(
        "eth_subscribe",
        subscribe_except(
            CTF,
            RpcReply::Error {
                code: LIMIT_EXCEEDED,
                message: "too wide".to_owned(),
            },
        ),
    );
    rig.feed.subscribe(S1, s1_filter());
    rig.feed.subscribe(S4, filter_on(CTF));
    until(&mut rig.status, |status| {
        status.providers[HOT].live.contains(&S1) && status.providers[HOT].refused.contains(&S4)
    })
    .await;
    rig.run(10, 1).await;
    // One socket all along, S1 live on it, and S4 asked once, with a gap open.
    assert_eq!(head_subscribes(&rig.hot), 1);
    let status = rig.status.borrow().clone();
    assert_eq!(status.providers[HOT].live, [S1].into());
    assert_eq!(status.providers[HOT].refused, [S4].into());
    let asked = rig
        .hot
        .calls()
        .iter()
        .filter(|call| logs_on(CTF)(&call.params))
        .count();
    assert_eq!(asked, 1);
    rig.take_queued();
    assert!(position(&rig.events, gap_of(S4)).is_some());
    assert!(rig.announced.iter().all(|(_, sent)| *sent));
    // A new filter is asked again.
    rig.feed.subscribe(S4, filter_on(WALLET));
    until(&mut rig.status, |status| {
        status.providers[HOT].live == [S1, S4].into() && status.providers[HOT].refused.is_empty()
    })
    .await;
}

/// A feed over one hot provider configured by `config`, on `clock`.
fn solo(clock: &ManualClock, config: ProviderConfig) -> (Arc<Provider>, Feed) {
    let shared: Arc<dyn Clock> = Arc::new(clock.clone());
    let sockets = Arc::new(WsConnector::new(Arc::clone(&shared)).unwrap());
    let provider = Arc::new(Provider::new(config, Arc::clone(&shared), sockets).unwrap());
    let feed = Feed::spawn(
        shared,
        vec![Arc::clone(&provider)],
        NonZeroUsize::new(4_096).unwrap(),
    )
    .unwrap();
    (provider, feed)
}

/// One virtual second on `clock`, and the feed's decision at it.
async fn tick(clock: &ManualClock, status: &mut watch::Receiver<FeedStatus>) -> FeedStatus {
    clock.advance(SECOND);
    let now = clock.now();
    until(status, |status| status.checked_at >= now).await
}

#[tokio::test]
async fn a_stalled_consumer_costs_one_gap_one_live_mark_and_no_resubscribe() {
    let mut rig = Rig::start(None, 16).await;
    rig.feed.subscribe(S1, s1_filter());
    until(&mut rig.status, |status| {
        status.providers[HOT].live.contains(&S1)
    })
    .await;
    // The consumer reads nothing for 30 s while 165 logs come, 11 a block.
    let mut sent = Vec::new();
    for _ in 0..30 {
        if rig.second().await.checked_at.as_millis() / 1000 % 2 == 0 {
            let n = rig.head.fetch_add(1, Ordering::SeqCst) + 1;
            let heard = rig
                .fakes()
                .map(|fake| fake.notify(is_heads, head_json(n)) > 0);
            rig.until_heard(heard).await;
            for index in 0..11 {
                let to = rig
                    .hot
                    .notify(logs_on(EXCHANGE), log_json(EXCHANGE, n, index, false));
                assert_eq!(to, 1);
                sent.push((n, key_of(n, index)));
            }
        }
    }
    assert_eq!(sent.len(), 165);
    // A later head shows every log before it was read.
    rig.second().await;
    let n = rig.head.fetch_add(1, Ordering::SeqCst) + 1;
    let heard = rig
        .fakes()
        .map(|fake| fake.notify(is_heads, head_json(n)) > 0);
    rig.until_heard(heard).await;
    // The socket lost nothing: S1 was never subscribed again.
    let since = START.saturating_sub(SECOND);
    assert_eq!(log_subscribes(&rig.hot, since).len(), 1);
    // The consumer catches up: one gap, and once logs fit again, one live mark after it.
    rig.take_queued();
    rig.run(4, 1).await;
    rig.take_queued();
    let gaps: Vec<usize> = (0..rig.events.len())
        .filter(|at| gap_of(S1)(&rig.events[*at]))
        .collect();
    assert_eq!(gaps.len(), 1, "{:?}", rig.gaps());
    let marks = rig.events[gaps[0]..]
        .iter()
        .filter(|event| live_on("hot", S1)(event))
        .count();
    assert_eq!(marks, 1);
    // Every log the queue had no room for is in the gap's backfill.
    let from = match rig.events[gaps[0]] {
        FeedEvent::Gap { from, .. } => from,
        _ => None,
    }
    .unwrap();
    let read: HashSet<LogKey> = rig.events.iter().filter_map(log_key).collect();
    let dropped: Vec<u64> = sent
        .iter()
        .filter(|(_, key)| !read.contains(key))
        .map(|(block, _)| *block)
        .collect();
    assert!(!dropped.is_empty());
    assert!(dropped.iter().all(|block| *block >= from.get()), "{from:?}");
}

#[tokio::test]
async fn a_log_of_a_replaced_filter_leaves_the_new_filters_gap_open() {
    let mut rig = Rig::start(None, 4).await;
    // The provider never answers a subscribe to the new filter, so it runs the old one on.
    rig.hot
        .on("eth_subscribe", subscribe_except(WALLET, RpcReply::Hang));
    rig.feed.subscribe(S4, filter_on(CTF));
    until(&mut rig.status, |status| {
        status.providers[HOT].live.contains(&S4)
    })
    .await;
    rig.take_queued();
    rig.feed.subscribe(S4, filter_on(WALLET));
    eventually("the new filter is asked for", || {
        rig.hot
            .calls()
            .iter()
            .any(|call| logs_on(WALLET)(&call.params))
    })
    .await;
    // The old filter's logs fill the queue, and the last ones find no room.
    let n = rig.head.fetch_add(1, Ordering::SeqCst) + 1;
    for index in 0..6 {
        let to = rig.hot.notify(logs_on(CTF), log_json(CTF, n, index, false));
        assert_eq!(to, 1);
    }
    // A head after them shows they were read.
    rig.second().await;
    let heard = rig
        .fakes()
        .map(|fake| fake.notify(is_heads, head_json(n)) > 0);
    rig.until_heard(heard).await;
    let from = rig.events.len();
    rig.take_queued();
    assert!(
        position(&rig.events[from..], gap_of(S4)).is_some(),
        "{:?}",
        rig.gaps()
    );
    // Another log of the old filter fits, and a decision follows: neither makes the new
    // filter's stream whole.
    assert_eq!(rig.hot.notify(logs_on(CTF), log_json(CTF, n, 6, false)), 1);
    rig.take_log(key_of(n, 6)).await;
    rig.second().await;
    rig.take_queued();
    assert!(
        position(&rig.events[from..], live_on("hot", S4)).is_none(),
        "{:?}",
        &rig.events[from..]
    );
}

#[tokio::test]
async fn a_socket_without_heads_is_replaced_thirty_seconds_after_the_last() {
    let clock = ManualClock::new(START);
    let fake = FakeRpc::spawn(Arc::new(clock.clone())).await.unwrap();
    let (_provider, feed) = solo(&clock, config("quiet", ProviderRole::Hot, &fake));
    let mut status = feed.status();
    feed.subscribe(S1, s1_filter());
    until(&mut status, |status| status.providers[0].live.contains(&S1)).await;
    assert_eq!(fake.notify(is_heads, head_json(FIRST_BLOCK + 1)), 1);
    until(&mut status, |status| {
        status.providers[0].health.last_head_at == Some(START)
    })
    .await;
    for _ in 1..30 {
        let now = tick(&clock, &mut status).await;
        assert_ne!(
            now.providers[0].health.state,
            ProviderState::Connecting,
            "{now:#?}"
        );
    }
    // Twenty-nine seconds on, it is stale on the socket it had; at thirty that socket goes.
    assert_eq!(
        status.borrow().providers[0].health.state,
        ProviderState::Stale
    );
    assert_eq!(head_subscribes(&fake), 1);
    clock.advance(SECOND);
    until(&mut status, |status| {
        status.providers[0].health.state == ProviderState::Connecting
    })
    .await;
}

#[tokio::test]
async fn a_provider_out_of_reach_shows_down_while_it_waits_to_try_again() {
    let clock = ManualClock::new(START);
    // Never accepts: each connect waits out its timeout on the virtual clock.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let config = ProviderConfig::new(
        ProviderName::new("gone").unwrap(),
        ProviderRole::Hot,
        Url::parse(&format!("ws://{address}")).unwrap(),
        Url::parse(&format!("http://{address}")).unwrap(),
    )
    .unwrap();
    let (_provider, feed) = solo(&clock, config);
    let mut status = feed.status();
    feed.subscribe(S1, s1_filter());
    // Twenty connects of up to ten seconds each, with backoff between them, count it down.
    let mut seconds = 0;
    while status.borrow().providers[0].health.state != ProviderState::Down {
        assert!(seconds < 1_500, "never down: {:#?}", *status.borrow());
        parked_tick(&clock, &mut status).await;
        seconds += 1;
    }
    // It waits thirty seconds before the next attempt, and shows down all along.
    for _ in 0..29 {
        let now = parked_tick(&clock, &mut status).await;
        assert_eq!(now.providers[0].health.state, ProviderState::Down);
    }
    drop(listener);
}

/// One virtual second on `clock` once the feed's driver and its one session both wait on it,
/// and the feed's decision at it.
async fn parked_tick(clock: &ManualClock, status: &mut watch::Receiver<FeedStatus>) -> FeedStatus {
    let parked = tokio::time::timeout(PATIENCE, clock.wait_for_sleepers(2)).await;
    assert!(parked.is_ok(), "the session never waited on the clock");
    tick(clock, status).await
}
