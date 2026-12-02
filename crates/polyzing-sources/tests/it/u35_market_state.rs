//! U35 (milestone 2): the CLOB market-state task: the large first frame, bursts, a full facts lane,
//! coalescing, resnapshots, reconnects and rebalancing.
//!
//! One fake CLOB on loopback and a `MarketState` under a `ManualClock`; the edges lane is a fake
//! whose capacity the test sets and which it drains as the engine would.
#![cfg(test)]

use std::collections::{BTreeSet, VecDeque};
use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::Poll;
use std::time::Duration;

use futures_util::future::BoxFuture;
use polyzing_core::book::{Best, PriceChange};
use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::detect::price_move::PriceMove;
use polyzing_core::detect::registry::{Detector, DetectorSpec, RegisterError, Registration};
use polyzing_core::detect::window::DetectorWindow;
use polyzing_core::entitlements::{Cap, Limits};
use polyzing_core::event::kinds::{Edge, SignalEdge};
use polyzing_core::ids::{RuleId, RuleVersion, TenantId, TokenId};
use polyzing_core::money::{Price, parse_strict};
use polyzing_core::rules::ast::BookPrice;
use polyzing_core::rules::compile::{MoveDirection, Rearm};
use polyzing_core::seams::{EdgeRefused, EdgeSink, EngineStopped};
use polyzing_net::budget::{Budget, CLOB_BOOKS};
use polyzing_net::http::{ClientKind, HttpClient};
use polyzing_net::ws::WsConnector;
use polyzing_sources::clob::MarketHint;
use polyzing_sources::clob::market_state::{MarketState, MarketStateDeps, WatchError};
use polyzing_sources::clob::resnapshot::{Resnapshots, parse_books};
use polyzing_sources::clob::shards::ShardStats;
use polyzing_sources::clob::subscriptions::MAX_TOKENS_PER_SHARD;
use polyzing_sources::clob::ws::{
    FrameError, MarketEvent, PING_EVERY, PONG_WITHIN, Parsed, parse_frame,
};
use polyzing_sources::data_api::types::{ParseNotes, RowError};
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::fake_clob::FakeClob;
use polyzing_testkit::fake_data_api::Reply;
use serde_json::{Value, json};
use tokio::sync::{Notify, broadcast, mpsc};
use url::Url;

/// The recorded first frame's timestamp.
const START: UtcMillis = UtcMillis::from_millis(1_796_181_685_000);
const PATIENCE: Duration = Duration::from_secs(30);
const SECOND: Duration = Duration::from_secs(1);
const MARKET: &str = "0xabababababababababababababababababababababababababababababababab";
/// How many bursts the watchdog test tries before the shard is still behind the reader when the
/// `PONG` arrives; the first nearly always is.
const MAX_BURST_ROUNDS: u64 = 5;

fn fixture(name: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../polyzing-testkit/fixtures/clob")
        .join(name);
    std::fs::read_to_string(path).unwrap()
}

fn price(text: &str) -> Price {
    parse_strict(text).unwrap()
}

fn token(text: &str) -> TokenId {
    text.parse().unwrap()
}

fn rule(n: u32) -> RuleId {
    format!("rul_{n:032x}").parse().unwrap()
}

fn tenant() -> TenantId {
    format!("ten_{:032x}", 1).parse().unwrap()
}

/// Rule `n` (version 1): the best bid rising by 0.05 within a minute, clearing after 10 s below
/// 0.04.
fn bid_rises(n: u32, token: TokenId) -> Registration {
    bid_moves(n, token, DetectorWindow::OneMinute)
}

fn bid_moves(n: u32, token: TokenId, window: DetectorWindow) -> Registration {
    Registration {
        tenant: tenant(),
        rule_id: rule(n),
        rule_version: RuleVersion::new(1).unwrap(),
        token,
        spec: DetectorSpec {
            detector: Detector::PriceMove(PriceMove {
                price: BookPrice::BestBid,
                direction: MoveDirection::Up,
                delta: price("0.05"),
            }),
            window,
            rearm: Rearm {
                clear_after: Duration::from_secs(10),
                clear_ratio: "0.8".parse().unwrap(),
            },
        },
    }
}

fn book_frame(token: &str, at: UtcMillis, bid: &str, ask: &str) -> String {
    json!({
        "event_type": "book",
        "market": MARKET,
        "asset_id": token,
        "timestamp": at.as_millis().to_string(),
        "hash": "0",
        "bids": [{ "price": "0.01", "size": "100" }, { "price": bid, "size": "100" }],
        "asks": [{ "price": "0.99", "size": "100" }, { "price": ask, "size": "100" }],
        "tick_size": "0.01",
        "last_trade_price": "0.5",
    })
    .to_string()
}

/// A `price_change` of one level of `token`, reporting `best` (bid, ask).
fn change_frame(
    token: &str,
    at: UtcMillis,
    (side, level, size): (&str, &str, &str),
    best: (&str, &str),
) -> String {
    json!({
        "event_type": "price_change",
        "market": MARKET,
        "timestamp": at.as_millis().to_string(),
        "price_changes": [{
            "asset_id": token, "price": level, "size": size, "side": side, "hash": "0",
            "best_bid": best.0, "best_ask": best.1,
        }],
    })
    .to_string()
}

/// The tokens a socket's messages leave subscribed.
fn subscribed(messages: &[Value]) -> BTreeSet<String> {
    let mut tokens = BTreeSet::new();
    for message in messages {
        let ids = message["assets_ids"].as_array().into_iter().flatten();
        let ids = ids.filter_map(Value::as_str).map(str::to_owned);
        if message["operation"] == "unsubscribe" {
            for id in ids {
                tokens.remove(&id);
            }
        } else {
            tokens.extend(ids);
        }
    }
    tokens
}

/// The edges lane: `capacity` edges wait in it until the test drains them, as the engine would.
#[derive(Debug)]
struct FakeEdges {
    lane: Mutex<Lane>,
    room: Notify,
}

#[derive(Debug, Default)]
struct Lane {
    capacity: usize,
    waiting: VecDeque<SignalEdge>,
    taken: Vec<SignalEdge>,
}

impl FakeEdges {
    fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            lane: Mutex::new(Lane {
                capacity,
                ..Lane::default()
            }),
            room: Notify::new(),
        })
    }

    fn lane(&self) -> MutexGuard<'_, Lane> {
        self.lane.lock().unwrap()
    }

    /// Takes every waiting edge, which makes room.
    fn drain(&self) -> Vec<SignalEdge> {
        let drained: Vec<SignalEdge> = {
            let mut lane = self.lane();
            let drained: Vec<SignalEdge> = lane.waiting.drain(..).collect();
            lane.taken.extend(drained.iter().cloned());
            drained
        };
        self.room.notify_waiters();
        drained
    }

    /// Every edge the lane took, drained or waiting.
    fn all(&self) -> Vec<SignalEdge> {
        let lane = self.lane();
        lane.taken.iter().chain(&lane.waiting).cloned().collect()
    }
}

impl EdgeSink for FakeEdges {
    fn try_send(&self, edge: SignalEdge) -> Result<(), EdgeRefused> {
        let mut lane = self.lane();
        if lane.waiting.len() < lane.capacity {
            lane.waiting.push_back(edge);
            Ok(())
        } else {
            Err(EdgeRefused::Full(edge))
        }
    }

    fn ready(&self) -> BoxFuture<'_, Result<(), EngineStopped>> {
        Box::pin(async move {
            loop {
                let mut notified = pin!(self.room.notified());
                notified.as_mut().enable();
                {
                    let lane = self.lane();
                    if lane.waiting.len() < lane.capacity {
                        return Ok(());
                    }
                }
                notified.await;
            }
        })
    }
}

struct Rig {
    clock: ManualClock,
    fake: FakeClob,
    state: MarketState,
    edges: Arc<FakeEdges>,
    budget: Arc<Budget>,
    hints: broadcast::Receiver<MarketHint>,
}

impl Rig {
    async fn start(capacity: usize) -> Self {
        let clock = ManualClock::new(START);
        let shared: Arc<dyn Clock> = Arc::new(clock.clone());
        let fake = FakeClob::spawn(Arc::clone(&shared)).await.unwrap();
        let budget = Arc::new(Budget::new(Arc::clone(&shared), [CLOB_BOOKS]).unwrap());
        let http = HttpClient::new(ClientKind::Polymarket, Arc::clone(&shared)).unwrap();
        let origin = Url::parse(&fake.rest_origin()).unwrap();
        let resnapshots =
            Resnapshots::new(http, origin, Arc::clone(&budget), Arc::clone(&shared)).unwrap();
        let edges = FakeEdges::new(capacity);
        let (hints_out, hints) = broadcast::channel(16);
        let lane: Arc<dyn EdgeSink> = Arc::clone(&edges) as Arc<dyn EdgeSink>;
        let state = MarketState::new(MarketStateDeps {
            clock: Arc::clone(&shared),
            connector: Arc::new(WsConnector::new(Arc::clone(&shared)).unwrap()),
            ws_url: Url::parse(&fake.ws_url()).unwrap(),
            resnapshots,
            edges: lane,
            hints: hints_out,
        });
        Self {
            clock,
            fake,
            state,
            edges,
            budget,
            hints,
        }
    }

    fn now(&self) -> UtcMillis {
        self.clock.now()
    }

    fn stats(&self) -> ShardStats {
        self.state.stats()
    }

    /// Sends `frame` to the sockets that subscribed `token`; returns how many got it.
    fn send_to(&self, token: &str, frame: &str) -> usize {
        self.fake
            .send(|messages| subscribed(messages).contains(token), frame)
    }

    /// How many sockets are open: each gets an empty array of events.
    fn open_sockets(&self) -> usize {
        self.fake.send(|_| true, "[]")
    }

    /// The tokens each socket left subscribed, by socket.
    fn sockets(&self) -> Vec<BTreeSet<String>> {
        let messages = self.fake.messages();
        let count = messages.iter().map(|m| m.socket + 1).max().unwrap_or(0);
        (0..count)
            .map(|socket| {
                let mine: Vec<Value> = messages
                    .iter()
                    .filter(|m| m.socket == socket)
                    .map(|m| m.message.clone())
                    .collect();
                subscribed(&mine)
            })
            .collect()
    }

    /// Waits, in real time, until `check` holds.
    async fn until(&self, what: &str, check: impl Fn(&Self) -> bool) {
        let waited = tokio::time::timeout(PATIENCE, async {
            while !check(self) {
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(waited.is_ok(), "never: {what}; {:?}", self.stats());
    }

    /// Advances the clock by `step` until `check` holds, letting the tasks run between steps.
    async fn advance_until(&self, what: &str, step: Duration, check: impl Fn(&Self) -> bool) {
        for _ in 0..600 {
            if check(self) {
                return;
            }
            self.clock.advance(step);
            let _ = tokio::time::timeout(Duration::from_millis(20), async {
                while !check(self) {
                    tokio::task::yield_now().await;
                }
            })
            .await;
        }
        assert!(check(self), "never, however long the clock ran: {what}");
    }

    /// Advances one second and waits until the shard has handled it and sleeps again.
    async fn step(&self) {
        self.clock.advance(SECOND);
        within("the shard sleeps again", self.clock.wait_for_sleepers(1)).await;
    }

    /// Advances one second and gives the tasks a moment at it.
    async fn tick(&self) {
        self.clock.advance(SECOND);
        settle().await;
    }

    async fn register(&mut self, registration: Registration) {
        self.state
            .register(registration, &Limits::default(), None)
            .await
            .unwrap();
    }

    async fn subscribed(&self, token: &str) {
        self.until("the token is subscribed", |rig| {
            rig.sockets().iter().any(|socket| socket.contains(token))
        })
        .await;
    }
}

/// Lets the shard, the fake and the reader run for a short real moment.
async fn settle() {
    let _ = tokio::time::timeout(Duration::from_millis(20), std::future::pending::<()>()).await;
}

fn edges_of(edges: &[SignalEdge]) -> Vec<(Edge, u32)> {
    edges
        .iter()
        .map(|edge| (edge.edge, edge.incident))
        .collect()
}

async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    let done = tokio::time::timeout(PATIENCE, future).await;
    assert!(done.is_ok(), "never: {what}");
    done.unwrap()
}

/// The events and rejections of a parsed frame that held events.
fn events_of(parsed: Result<Parsed, FrameError>) -> Option<(Vec<MarketEvent>, Vec<RowError>)> {
    match parsed.ok()? {
        Parsed::Events { events, rejected } => Some((events, rejected)),
        Parsed::Pong => None,
    }
}

fn change_of(event: &MarketEvent) -> Option<&PriceChange> {
    match event {
        MarketEvent::PriceChange { change, .. } => Some(change),
        _ => None,
    }
}

#[test]
fn the_recorded_frames_parse_strictly() {
    let mut notes = ParseNotes::default();
    let (events, rejected) =
        events_of(parse_frame(&fixture("market_first_frame.json"), &mut notes)).unwrap();
    assert!(rejected.is_empty(), "{rejected:?}");
    assert_eq!(events.len(), 638);
    assert!(
        events
            .iter()
            .all(|event| matches!(event, MarketEvent::Book { .. }))
    );
    // 30 books have no bids and 30 no asks: an empty side, not an error.
    let empty_bids = events
        .iter()
        .filter(
            |event| matches!(event, MarketEvent::Book { snapshot, .. } if snapshot.bids.is_empty()),
        )
        .count();
    assert_eq!(empty_bids, 30);

    let (mut changes, mut books, mut ticks, mut ignored) = (0, 0, 0, 0);
    let mut unexpected = Vec::new();
    for line in fixture("market_frames.jsonl").lines() {
        let (events, rejected) = events_of(parse_frame(line, &mut notes)).unwrap();
        assert!(rejected.is_empty(), "{line}: {rejected:?}");
        for event in events {
            match event {
                MarketEvent::PriceChange { change, .. } => {
                    assert!(change.reported.is_some());
                    changes += 1;
                }
                MarketEvent::Book { .. } => books += 1,
                MarketEvent::TickSize { tick, .. } => {
                    assert_eq!(tick.get(), price("0.001"));
                    ticks += 1;
                }
                MarketEvent::Ignored => ignored += 1,
                other => unexpected.push(other),
            }
        }
    }
    assert!(unexpected.is_empty(), "{unexpected:?}");
    // Each of the 30 price_change frames covers both tokens of its market.
    assert_eq!((changes, books, ticks, ignored), (60, 3, 1, 5));
    assert_eq!(notes.unknown_fields().count(), 0, "{notes:?}");
}

#[test]
fn unknown_fields_are_noted_and_bad_events_rejected_alone() {
    let mut notes = ParseNotes::default();
    let good = json!({
        "event_type": "price_change", "market": MARKET, "timestamp": "1796181689745", "extra": 1,
        "price_changes": [
            { "asset_id": "7", "price": "0.4", "size": "0", "side": "BUY", "hash": "0", "best_bid": "", "best_ask": "0.6" },
            { "asset_id": "7", "price": "0.41", "size": "5", "side": "BUY", "hash": "0", "best_bid": "0.41", "best_ask": "" },
        ],
    });
    let bad = json!({ "event_type": "book", "market": MARKET, "asset_id": "-1", "timestamp": "1", "bids": [], "asks": [] });
    let odd = json!({ "event_type": "something_new" });
    let frame = Value::Array(vec![good, bad, odd]).to_string();
    let (events, rejected) = events_of(parse_frame(&frame, &mut notes)).unwrap();
    assert_eq!(rejected.len(), 1);
    assert_eq!(rejected[0].field(), "asset_id");
    assert_eq!(events.len(), 2);
    let change = change_of(&events[0]).unwrap();
    // Both changes of the token in frame order; the last one's report, an empty ask an empty side.
    assert_eq!(change.changes.len(), 2);
    let reported = change.reported.unwrap();
    assert_eq!((reported.bid, reported.ask), (Some(price("0.41")), None));
    assert_eq!(events[1], MarketEvent::Unknown);
    assert_eq!(
        notes.unknown_fields().collect::<Vec<_>>(),
        ["price_change.extra"]
    );

    assert_eq!(parse_frame(" PONG ", &mut notes), Ok(Parsed::Pong));
    assert!(parse_frame("hello", &mut notes).is_err());
    assert!(parse_frame("[1, ", &mut notes).is_err());
    let (events, rejected) = events_of(parse_frame("[]", &mut notes)).unwrap();
    assert!(events.is_empty() && rejected.is_empty());
}

#[test]
fn rest_books_parse_with_their_own_fields() {
    let body = json!([
        { "market": MARKET, "asset_id": "7", "timestamp": "1796181690000", "hash": "h",
          "bids": [{ "price": "0.5", "size": "10" }], "asks": [], "min_order_size": "5",
          "tick_size": "0.01", "neg_risk": false, "last_trade_price": "0.5" },
        { "market": MARKET, "asset_id": "8", "timestamp": "soon", "bids": [], "asks": [] },
    ]);
    let mut notes = ParseNotes::default();
    let (books, rejected) = parse_books(body.to_string().as_bytes(), &mut notes).unwrap();
    assert_eq!(books.len(), 1);
    assert_eq!(books[0].token, token("7"));
    assert_eq!(
        books[0].snapshot.timestamp,
        UtcMillis::from_millis(1_796_181_690_000)
    );
    assert_eq!(rejected[0].field(), "timestamp");
    assert_eq!(notes.unknown_fields().count(), 0);
    assert!(parse_books(b"{}", &mut notes).is_err());
}

#[tokio::test]
async fn the_2mb_first_frame_builds_every_watched_book() {
    let mut rig = Rig::start(64).await;
    let first = fixture("market_first_frame.json");
    let mut notes = ParseNotes::default();
    let (events, _) = events_of(parse_frame(&first, &mut notes)).unwrap();
    // Two watched tokens with both sides, whose best bid can rise by 0.05, and their book times.
    let watched: Vec<(TokenId, Price, UtcMillis)> = events
        .iter()
        .filter_map(|event| match event {
            MarketEvent::Book {
                token, snapshot, ..
            } => {
                let best = snapshot.bids.iter().map(|level| level.price).max()?;
                (!snapshot.asks.is_empty() && best < price("0.9")).then_some((
                    *token,
                    best,
                    snapshot.timestamp,
                ))
            }
            _ => None,
        })
        .take(2)
        .collect();
    for (n, (token, _, _)) in (1..).zip(&watched) {
        rig.register(bid_rises(n, *token)).await;
    }
    rig.subscribed(&watched[1].0.to_string()).await;
    assert_eq!(rig.send_to(&watched[0].0.to_string(), &first), 1);
    rig.until("the first frame is read", |rig| rig.stats().frames == 1)
        .await;
    assert_eq!(rig.stats().rejected, 0);
    assert_eq!(rig.stats().lost, 0);

    rig.tick().await;
    for (token, best, at) in &watched {
        let risen = Price::from_micros(best.as_micros() + 50_000).unwrap();
        let later = at.saturating_add(SECOND);
        let frame = book_frame(&token.to_string(), later, &risen.to_string(), "0.999");
        rig.send_to(&token.to_string(), &frame);
    }
    rig.until("both books cross", |rig| rig.edges.all().len() == 2)
        .await;
    let crossed = rig.edges.all();
    assert!(
        crossed
            .iter()
            .all(|edge| edge.edge == Edge::Crossed && edge.incident == 1)
    );
    let tokens: BTreeSet<TokenId> = crossed.iter().map(|edge| edge.token).collect();
    assert_eq!(tokens, watched.iter().map(|(token, _, _)| *token).collect());
    rig.state.shutdown().await;
    rig.fake.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_burst_of_5000_frames_neither_delays_a_chain_fact_nor_trips_the_watchdog() {
    let mut rig = Rig::start(64).await;
    let a = "1001";
    rig.register(bid_rises(1, token(a))).await;
    rig.subscribed(a).await;
    rig.send_to(a, &book_frame(a, rig.now(), "0.50", "0.60"));
    rig.until("the book is read", |rig| rig.stats().frames == 1)
        .await;
    let at = rig.now().saturating_add(Duration::from_millis(1));
    let mut sent: u64 = 1;
    // Each round queues a burst, then sends a PING, whose PONG the fake queues behind the burst.
    // Once the reader has received that PONG and the shard has not read it yet, the clock passes
    // the deadline: the PONG still counts. A round whose PONG the shard read too soon tries again.
    for round in 1..=MAX_BURST_ROUNDS {
        for size in 1..=5_000 {
            let frame = change_frame(a, at, ("SELL", "0.99", &size.to_string()), ("0.5", "0.6"));
            rig.send_to(a, &frame);
        }
        if round == 1 {
            // The chain task sends a fact once the shard is working through the burst, and the
            // fact arrives while burst frames remain.
            rig.until("the shard reads the burst", |rig| rig.stats().frames > sent)
                .await;
            let (facts, mut lane) = mpsc::channel(1);
            let chain = tokio::spawn(async move { facts.send("leg").await.is_ok() });
            assert_eq!(within("the chain fact", lane.recv()).await, Some("leg"));
            let frames = rig.stats().frames;
            assert!(
                frames > sent && frames < sent + 5_000,
                "the chain fact did not arrive mid-burst: {:?}",
                rig.stats()
            );
            assert!(within("the chain task", chain).await.unwrap());
        }
        let pong = sent + 5_001;
        sent = pong;
        rig.clock.advance(PING_EVERY);
        rig.until("the reader receives the PONG", |rig| {
            rig.stats().received >= pong
        })
        .await;
        let queued = rig.stats().frames < pong;
        // Strictly past the deadline: a PONG judged by when it is read would not count.
        rig.clock
            .advance(PONG_WITHIN.saturating_add(Duration::from_millis(1)));
        rig.until("the PONG is read", |rig| rig.stats().frames >= pong)
            .await;
        let stats = rig.stats();
        assert_eq!((stats.connects, stats.silent, stats.lost), (1, 0, 0));
        assert_eq!(stats.pongs, round);
        if queued {
            assert_eq!(stats.pongs_after_deadline, 1);
            break;
        }
    }
    let stats = rig.stats();
    assert_eq!(stats.pongs_after_deadline, 1, "{stats:?}");
    assert_eq!((stats.rejected, stats.mismatches), (0, 0));
    assert_eq!(rig.open_sockets(), 1);
    rig.state.shutdown().await;
    rig.fake.shutdown().await.unwrap();
}

/// Opens rule 1's incident on token `a` at second 2, clears it at second 15 and opens a second
/// one at second 29, with PINGs answered all along.
async fn open_clear_open(rig: &Rig, a: &str) {
    rig.send_to(a, &book_frame(a, rig.now(), "0.50", "0.60"));
    for second in 1..=30 {
        rig.tick().await;
        let bid = match second {
            2 => Some("0.56"),
            4 => Some("0.50"),
            29 => Some("0.57"),
            _ => None,
        };
        if let Some(bid) = bid {
            rig.send_to(a, &book_frame(a, rig.now(), bid, "0.60"));
            settle().await;
        }
        if second % 10 == 0 {
            let pongs = second / 10;
            rig.until("the PONG", |rig| rig.stats().pongs >= pongs)
                .await;
        }
    }
}

#[tokio::test]
async fn a_lane_held_full_for_30_seconds_keeps_the_socket_and_windows_and_sends_the_latest_edge() {
    // A stalled engine: neither lane is drained for 30 virtual seconds.
    let mut rig = Rig::start(0).await;
    let (facts, _stalled) = mpsc::channel::<&str>(1);
    facts
        .try_send("an older fact fills the facts lane")
        .unwrap();
    let a = "1001";
    rig.register(bid_rises(1, token(a))).await;
    rig.subscribed(a).await;
    open_clear_open(&rig, a).await;
    let stats = rig.stats();
    assert_eq!((stats.connects, stats.silent), (1, 0));
    assert_eq!(stats.edges_sent, 0);
    // Crossed 1, cleared 1 and crossed 2 were kept as one: the latest.
    assert_eq!(stats.edges_coalesced, 2);
    assert!(rig.edges.all().is_empty());

    rig.edges.lane().capacity = 4;
    rig.edges.room.notify_waiters();
    rig.until("the kept edge goes", |rig| rig.edges.all().len() == 1)
        .await;
    let edge = &rig.edges.all()[0];
    // Crossed against the window's low of 0.50 from second 4: the windows survived the wait.
    assert_eq!((edge.edge, edge.incident), (Edge::Crossed, 2));
    assert_eq!(edge.at, START.saturating_add(Duration::from_secs(29)));
    assert_eq!(edge.facts["reference_price"], json!("0.500000"));
    assert_eq!(rig.open_sockets(), 1);
    rig.state.shutdown().await;
    rig.fake.shutdown().await.unwrap();
}

#[tokio::test]
async fn open_clear_open_under_a_saturated_lane_reaches_the_engine_as_two_incidents() {
    let mut rig = Rig::start(1).await;
    let a = "1001";
    rig.register(bid_rises(1, token(a))).await;
    rig.subscribed(a).await;
    open_clear_open(&rig, a).await;
    // The first crossing filled the lane; the clear and the second crossing were coalesced.
    assert_eq!(edges_of(&rig.edges.drain()), [(Edge::Crossed, 1)]);
    rig.until("the kept edge goes", |rig| rig.edges.all().len() == 2)
        .await;
    // The engine sees incident 2 cross while incident 1 is open: it clears the first alert with
    // reason `coalesced` and fires the second (polyzing-engine, revisions::edge).
    assert_eq!(edges_of(&rig.edges.drain()), [(Edge::Crossed, 2)]);
    assert_eq!(rig.stats().edges_coalesced, 1);
    rig.state.shutdown().await;
    rig.fake.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_best_level_mismatch_queues_one_rest_resnapshot_within_budget() {
    let mut rig = Rig::start(64).await;
    let a = "1001";
    let asked = Arc::new(Mutex::new(Vec::new()));
    let repaired_at = rig.now();
    let seen = Arc::clone(&asked);
    rig.fake.on_books(move |body| {
        seen.lock().unwrap().push(body.clone());
        let book = json!([{
            "market": MARKET, "asset_id": "1001", "timestamp": repaired_at.as_millis().to_string(),
            "hash": "0", "bids": [{ "price": "0.55", "size": "10" }],
            "asks": [{ "price": "0.60", "size": "10" }], "tick_size": "0.01",
            "min_order_size": "5", "neg_risk": false, "last_trade_price": "0.55",
        }]);
        Reply::Body {
            status: 200,
            headers: Vec::new(),
            body: book.to_string().into_bytes(),
        }
    });
    rig.register(bid_rises(1, token(a))).await;
    rig.subscribed(a).await;
    let now = rig.now();
    rig.send_to(a, &book_frame(a, now, "0.50", "0.60"));
    // The frame says the best bid is 0.55, which the book never saw: a frame was missed.
    rig.send_to(
        a,
        &change_frame(a, now, ("BUY", "0.40", "5"), ("0.55", "0.6")),
    );
    rig.send_to(
        a,
        &change_frame(a, now, ("BUY", "0.41", "5"), ("0.55", "0.6")),
    );
    rig.until("the REST request", |rig| rig.fake.requests().len() == 1)
        .await;
    // Consistent with the repaired book: no new mismatch.
    rig.send_to(
        a,
        &change_frame(a, now, ("BUY", "0.42", "5"), ("0.55", "0.6")),
    );
    rig.until("every frame is read", |rig| rig.stats().frames == 4)
        .await;
    settle().await;
    let stats = rig.stats();
    assert_eq!((stats.mismatches, stats.rest_requests), (1, 1));
    assert_eq!(rig.fake.requests().len(), 1);
    assert_eq!(rig.budget.spent(&CLOB_BOOKS).unwrap(), 1);
    assert_eq!(
        asked.lock().unwrap().clone(),
        [json!([{ "token_id": "1001" }])]
    );
    rig.state.shutdown().await;
    rig.fake.shutdown().await.unwrap();
}

#[tokio::test]
async fn close_1013_and_a_silent_socket_reconnect_and_resubscribe() {
    let mut rig = Rig::start(64).await;
    let a = "1001";
    rig.register(bid_rises(1, token(a))).await;
    rig.subscribed(a).await;
    rig.fake.close_all(1013);
    rig.advance_until("a second socket subscribes", SECOND, |rig| {
        rig.sockets()
            .get(1)
            .is_some_and(|socket| socket.contains(a))
    })
    .await;
    assert_eq!(rig.stats().connects, 2);

    rig.fake.set_silent(true);
    rig.advance_until("the silent socket is given up", SECOND, |rig| {
        rig.stats().silent == 1
    })
    .await;
    rig.fake.set_silent(false);
    rig.advance_until("a third socket subscribes", SECOND, |rig| {
        rig.sockets()
            .get(2)
            .is_some_and(|socket| socket.contains(a))
    })
    .await;
    assert_eq!(rig.open_sockets(), 1);

    rig.fake.close_all(1006);
    rig.advance_until("a fourth socket subscribes", SECOND, |rig| {
        rig.sockets()
            .get(3)
            .is_some_and(|socket| socket.contains(a))
    })
    .await;
    assert_eq!(rig.stats().connects, 4);
    rig.state.shutdown().await;
    rig.fake.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_quiet_shard_with_pongs_stays_connected() {
    let mut rig = Rig::start(64).await;
    let a = "1001";
    rig.register(bid_rises(1, token(a))).await;
    rig.subscribed(a).await;
    rig.send_to(a, &book_frame(a, rig.now(), "0.50", "0.60"));
    for pongs in 1..=12 {
        rig.clock.advance(Duration::from_secs(10));
        rig.until("the PONG", |rig| rig.stats().pongs >= pongs)
            .await;
    }
    let stats = rig.stats();
    assert_eq!(
        (stats.connects, stats.silent, stats.rest_requests),
        (1, 0, 0)
    );
    assert_eq!(rig.open_sockets(), 1);
    assert_eq!(rig.sockets().len(), 1);
    rig.state.shutdown().await;
    rig.fake.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_quiet_token_gets_a_rest_snapshot_after_five_minutes() {
    let mut rig = Rig::start(64).await;
    rig.fake.on_books(|_| Reply::Body {
        status: 200,
        headers: Vec::new(),
        body: b"[]".to_vec(),
    });
    let a = "1001";
    rig.register(bid_rises(1, token(a))).await;
    rig.subscribed(a).await;
    rig.send_to(a, &book_frame(a, rig.now(), "0.50", "0.60"));
    rig.until("the book", |rig| rig.stats().frames == 1).await;
    for pongs in 1..=29 {
        rig.clock.advance(Duration::from_secs(10));
        rig.until("the PONG", |rig| rig.stats().pongs >= pongs)
            .await;
    }
    assert_eq!(rig.fake.requests().len(), 0);
    rig.advance_until("the quiet token's snapshot", SECOND, |rig| {
        rig.fake.requests().len() == 1
    })
    .await;
    assert_eq!(rig.stats().connects, 1);
    rig.state.shutdown().await;
    rig.fake.shutdown().await.unwrap();
}

#[tokio::test]
async fn unsubscribing_one_token_keeps_the_other_until_both_are_released() {
    let mut rig = Rig::start(64).await;
    let (a, b) = ("1001", "1002");
    let market = Some(MARKET.parse().unwrap());
    rig.state
        .register(bid_rises(1, token(a)), &Limits::default(), market)
        .await
        .unwrap();
    rig.state
        .register(bid_rises(2, token(b)), &Limits::default(), market)
        .await
        .unwrap();
    // A second rule on b holds it too.
    rig.register(bid_moves(3, token(b), DetectorWindow::TenSeconds))
        .await;
    rig.subscribed(a).await;
    rig.subscribed(b).await;
    assert_eq!(rig.state.shard_count(), 1);

    rig.state.unregister(rule(1), RuleVersion::new(1).unwrap());
    rig.until("a is unsubscribed", |rig| !rig.sockets()[0].contains(a))
        .await;
    assert!(rig.sockets()[0].contains(b));
    rig.state.unregister(rule(2), RuleVersion::new(1).unwrap());
    settle().await;
    assert_eq!(rig.sockets()[0], BTreeSet::from([b.to_owned()]));
    // b still feeds its remaining rule.
    rig.send_to(b, &book_frame(b, rig.now(), "0.50", "0.60"));
    rig.until("b's book is read", |rig| rig.stats().frames >= 1)
        .await;

    rig.state.unregister(rule(3), RuleVersion::new(1).unwrap());
    assert_eq!((rig.state.shard_count(), rig.state.token_count()), (0, 0));
    rig.until("the socket closes", |rig| rig.open_sockets() == 0)
        .await;
    // An unknown rule version changes nothing.
    rig.state.unregister(rule(9), RuleVersion::new(1).unwrap());
    rig.state.shutdown().await;
    rig.fake.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_refused_registration_keeps_nothing() {
    let mut rig = Rig::start(64).await;
    let a = "1001";
    let one = Limits {
        detectors_per_token: Cap::AtMost(1),
        ..Limits::default()
    };
    rig.state
        .register(bid_rises(1, token(a)), &one, None)
        .await
        .unwrap();
    let other_key = bid_moves(2, token(a), DetectorWindow::TenSeconds);
    let refused = rig.state.register(other_key, &one, None).await;
    assert!(matches!(
        refused,
        Err(WatchError::Register(RegisterError::Limit(_)))
    ));
    let again = rig.state.register(bid_rises(1, token(a)), &one, None).await;
    assert!(matches!(
        again,
        Err(WatchError::Register(RegisterError::Duplicate))
    ));
    // Releasing the one registration that was kept closes the shard.
    rig.state.unregister(rule(1), RuleVersion::new(1).unwrap());
    assert_eq!((rig.state.shard_count(), rig.state.token_count()), (0, 0));
    rig.state.unregister(rule(2), RuleVersion::new(1).unwrap());
    rig.state.shutdown().await;
    rig.fake.shutdown().await.unwrap();
}

#[tokio::test]
async fn past_300_tokens_a_second_shard_takes_the_rest() {
    let mut rig = Rig::start(64).await;
    let count = MAX_TOKENS_PER_SHARD + 1;
    for n in 0..count {
        let id = 10_000 + n;
        rig.register(bid_rises(u32::try_from(n).unwrap(), token(&id.to_string())))
            .await;
    }
    assert_eq!(rig.state.shard_count(), 2);
    assert_eq!(rig.state.token_count(), count);
    // Connects to one host are staggered on the clock.
    rig.advance_until(
        "both sockets subscribe",
        Duration::from_millis(500),
        |rig| {
            let sizes: BTreeSet<usize> = rig.sockets().iter().map(BTreeSet::len).collect();
            sizes == BTreeSet::from([1, MAX_TOKENS_PER_SHARD])
        },
    )
    .await;
    let all: BTreeSet<String> = rig.sockets().into_iter().flatten().collect();
    assert_eq!(all.len(), count);
    assert_eq!(rig.open_sockets(), 2);
    rig.state.shutdown().await;
    rig.fake.shutdown().await.unwrap();
}

#[tokio::test]
async fn lifecycle_hints_are_coalesced_per_condition() {
    let mut rig = Rig::start(64).await;
    rig.state.set_lifecycle(true);
    rig.until("the lifecycle socket subscribes", |rig| {
        rig.fake
            .messages()
            .iter()
            .any(|m| m.message["custom_feature_enabled"] == true)
    })
    .await;
    assert_eq!(rig.fake.messages()[0].message["assets_ids"], json!([]));
    let listed = json!({
        "event_type": "new_market", "id": "1", "question": "q", "market": MARKET, "slug": "s",
        "description": "d", "assets_ids": ["1001", "1002"], "outcomes": ["Yes", "No"],
        "event_message": {}, "timestamp": START.as_millis().to_string(),
    })
    .to_string();
    let resolved = json!({
        "event_type": "market_resolved", "id": "1", "market": MARKET, "assets_ids": ["1001", "1002"],
        "winning_asset_id": "1002", "winning_outcome": "No", "timestamp": START.as_millis().to_string(),
    })
    .to_string();
    for frame in [&listed, &listed, &resolved] {
        assert_eq!(rig.fake.send(|_| true, frame), 1);
    }
    let first = within("the listing", rig.hints.recv()).await.unwrap();
    assert_eq!(
        first,
        MarketHint::Listed {
            condition_id: MARKET.parse().unwrap(),
            tokens: vec![token("1001"), token("1002")],
            at: START,
        }
    );
    let second = within("the resolution", rig.hints.recv()).await.unwrap();
    assert_eq!(
        second,
        MarketHint::Resolved {
            condition_id: MARKET.parse().unwrap(),
            winner: Some(token("1002")),
            at: START,
        }
    );
    assert_eq!(rig.stats().hints_coalesced, 1);
    rig.state.set_lifecycle(false);
    rig.until("the lifecycle socket closes", |rig| rig.open_sockets() == 0)
        .await;
    rig.state.shutdown().await;
    rig.fake.shutdown().await.unwrap();
}

#[test]
fn a_null_best_level_is_an_empty_side_and_an_omitted_one_no_report() {
    let frame = json!({
        "event_type": "price_change", "market": MARKET, "timestamp": "1796181689745",
        "price_changes": [
            { "asset_id": "7", "price": "0.4", "size": "5", "side": "BUY", "hash": "0", "best_bid": null, "best_ask": "0.6" },
            { "asset_id": "8", "price": "0.4", "size": "5", "side": "BUY", "hash": "0", "best_ask": "0.6" },
        ],
    });
    let mut notes = ParseNotes::default();
    let (events, rejected) = events_of(parse_frame(&frame.to_string(), &mut notes)).unwrap();
    assert!(rejected.is_empty(), "{rejected:?}");
    let reported: Vec<Option<Best>> = events
        .iter()
        .filter_map(change_of)
        .map(|change| change.reported)
        .collect();
    assert_eq!(
        reported,
        [
            Some(Best {
                bid: None,
                ask: Some(price("0.6")),
            }),
            None,
        ]
    );
}

#[test]
fn a_new_market_without_its_tokens_is_rejected() {
    let listed = json!({
        "event_type": "new_market", "id": "1", "question": "q", "market": MARKET, "slug": "s",
        "description": "d", "outcomes": ["Yes", "No"], "event_message": {},
        "timestamp": START.as_millis().to_string(),
    });
    let mut notes = ParseNotes::default();
    let (events, rejected) = events_of(parse_frame(&listed.to_string(), &mut notes)).unwrap();
    assert!(events.is_empty(), "{events:?}");
    assert_eq!(rejected.len(), 1);
    assert_eq!(rejected[0].field(), "assets_ids");
}

#[tokio::test]
async fn kept_edges_reach_the_lane_while_the_socket_is_down() {
    let mut rig = Rig::start(0).await;
    let a = "1001";
    rig.register(bid_rises(1, token(a))).await;
    rig.subscribed(a).await;
    rig.send_to(a, &book_frame(a, rig.now(), "0.50", "0.60"));
    rig.until("the first book", |rig| rig.stats().frames == 1)
        .await;
    rig.clock.advance(SECOND);
    rig.send_to(a, &book_frame(a, rig.now(), "0.56", "0.60"));
    rig.until("the crossing book", |rig| rig.stats().frames == 2)
        .await;
    assert!(rig.edges.all().is_empty());
    // The fake goes away: the socket closes and every reconnect fails.
    let Rig {
        fake, state, edges, ..
    } = rig;
    fake.shutdown().await.unwrap();
    within("the socket ends", async {
        while state.stats().disconnects == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    edges.lane().capacity = 1;
    edges.room.notify_waiters();
    within("the kept edge goes", async {
        while edges.all().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert_eq!(edges_of(&edges.all()), [(Edge::Crossed, 1)]);
    let stats = state.stats();
    assert_eq!((stats.connects, stats.edges_sent), (1, 1));
    state.shutdown().await;
}

#[tokio::test]
async fn a_registration_cancelled_while_waiting_is_released_and_can_be_retried() {
    let mut rig = Rig::start(64).await;
    let a = "1001";
    // Polled once, so the shard has the command, then dropped before its answer.
    {
        let limits = Limits::default();
        let mut registering = pin!(rig.state.register(bid_rises(1, token(a)), &limits, None));
        let polled = std::future::poll_fn(|cx| Poll::Ready(registering.as_mut().poll(cx))).await;
        assert!(polled.is_pending());
    }
    assert_eq!(rig.state.token_count(), 1);
    rig.state.unregister(rule(1), RuleVersion::new(1).unwrap());
    assert_eq!((rig.state.shard_count(), rig.state.token_count()), (0, 0));
    rig.register(bid_rises(1, token(a))).await;
    rig.subscribed(a).await;
    assert_eq!((rig.state.shard_count(), rig.state.token_count()), (1, 1));
    rig.state.shutdown().await;
    rig.fake.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_token_whose_first_book_never_came_gets_a_rest_snapshot_at_five_minutes() {
    let mut rig = Rig::start(64).await;
    rig.fake.on_books(|_| Reply::Body {
        status: 200,
        headers: Vec::new(),
        body: b"[]".to_vec(),
    });
    let a = "1001";
    rig.register(bid_rises(1, token(a))).await;
    rig.subscribed(a).await;
    // No book comes; every PING is answered.
    for pongs in 1..=29 {
        rig.clock.advance(PING_EVERY);
        rig.until("the PONG", |rig| rig.stats().pongs >= pongs)
            .await;
    }
    for _ in 0..9 {
        rig.step().await;
    }
    assert_eq!(rig.now(), START.saturating_add(Duration::from_secs(299)));
    assert_eq!(rig.stats().rest_requests, 0);
    assert!(rig.fake.requests().is_empty());
    rig.step().await;
    rig.until("the REST snapshot at five minutes", |rig| {
        rig.fake.requests().len() == 1
    })
    .await;
    let stats = rig.stats();
    assert_eq!(
        (stats.rest_requests, stats.mismatches, stats.connects),
        (1, 0, 1)
    );
    rig.state.shutdown().await;
    rig.fake.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_failed_mismatch_repair_is_dropped_by_a_reconnect() {
    let mut rig = Rig::start(64).await;
    let a = "1001";
    rig.register(bid_rises(1, token(a))).await;
    rig.subscribed(a).await;
    let now = rig.now();
    rig.send_to(a, &book_frame(a, now, "0.50", "0.60"));
    rig.send_to(
        a,
        &change_frame(a, now, ("BUY", "0.40", "5"), ("0.55", "0.6")),
    );
    // No REST handler: the repair fails.
    rig.until("the failed repair", |rig| rig.fake.requests().len() == 1)
        .await;
    rig.fake.close_all(1013);
    rig.advance_until("a second socket subscribes", SECOND, |rig| {
        rig.sockets()
            .get(1)
            .is_some_and(|socket| socket.contains(a))
    })
    .await;
    let reconnected = rig.now();
    // The new socket's book never comes: a quiet token, five minutes, not a repair in 30 s.
    let pongs = rig.stats().pongs;
    for n in 1..=29 {
        rig.clock.advance(PING_EVERY);
        rig.until("the PONG", |rig| rig.stats().pongs >= pongs + n)
            .await;
    }
    for _ in 0..9 {
        rig.step().await;
    }
    assert_eq!(
        rig.now(),
        reconnected.saturating_add(Duration::from_secs(299))
    );
    assert_eq!(rig.fake.requests().len(), 1);
    rig.step().await;
    rig.until("the REST snapshot at five minutes", |rig| {
        rig.fake.requests().len() == 2
    })
    .await;
    assert_eq!(rig.stats().mismatches, 1);
    rig.state.shutdown().await;
    rig.fake.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_repair_answered_after_a_reconnect_is_dropped() {
    let mut rig = Rig::start(64).await;
    let a = "1001";
    let repaired_at = rig.now();
    rig.fake.on_books(move |_| {
        let book = json!([{
            "market": MARKET, "asset_id": "1001", "timestamp": repaired_at.as_millis().to_string(),
            "hash": "0", "bids": [{ "price": "0.50", "size": "10" }],
            "asks": [{ "price": "0.70", "size": "10" }], "tick_size": "0.01",
        }]);
        Reply::Body {
            status: 200,
            headers: Vec::new(),
            body: book.to_string().into_bytes(),
        }
    });
    rig.register(bid_rises(1, token(a))).await;
    rig.subscribed(a).await;
    // Twice the budget is spent: the repair waits for it until after the reconnect.
    rig.budget.charge(&CLOB_BOOKS, 250).unwrap();
    rig.send_to(a, &book_frame(a, repaired_at, "0.50", "0.70"));
    rig.send_to(
        a,
        &change_frame(a, repaired_at, ("BUY", "0.40", "5"), ("0.52", "0.7")),
    );
    rig.until("the mismatch", |rig| rig.stats().rest_requests == 1)
        .await;
    rig.fake.close_all(1013);
    rig.advance_until("a second socket subscribes", SECOND, |rig| {
        rig.sockets()
            .get(1)
            .is_some_and(|socket| socket.contains(a))
    })
    .await;
    assert!(
        rig.fake.requests().is_empty(),
        "{:?} {:?}",
        rig.now().saturating_duration_since(repaired_at),
        rig.stats()
    );
    rig.advance_until("the old repair is answered", SECOND, |rig| {
        rig.stats().rest_discarded == 1
    })
    .await;
    assert_eq!(rig.fake.requests().len(), 1);
    // The new socket's first book is 0.06 above the old repair's 0.50: no crossing, since the
    // repair's book never reached the new epoch.
    rig.send_to(a, &book_frame(a, rig.now(), "0.56", "0.70"));
    rig.until("the new socket's book", |rig| rig.stats().frames == 3)
        .await;
    rig.clock.advance(SECOND);
    rig.send_to(a, &book_frame(a, rig.now(), "0.62", "0.70"));
    rig.until("the crossing", |rig| !rig.edges.all().is_empty())
        .await;
    let edges = rig.edges.all();
    assert_eq!(edges_of(&edges), [(Edge::Crossed, 1)]);
    assert_eq!(edges[0].facts["reference_price"], json!("0.560000"));
    rig.state.shutdown().await;
    rig.fake.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_new_socket_starts_every_book_afresh() {
    let mut rig = Rig::start(64).await;
    let a = "1001";
    rig.register(bid_rises(1, token(a))).await;
    rig.subscribed(a).await;
    rig.send_to(a, &book_frame(a, rig.now(), "0.50", "0.60"));
    rig.until("the first book", |rig| rig.stats().frames == 1)
        .await;
    rig.fake.close_all(1013);
    rig.advance_until("a second socket subscribes", SECOND, |rig| {
        rig.sockets()
            .get(1)
            .is_some_and(|socket| socket.contains(a))
    })
    .await;
    // 0.06 above the first socket's 0.50; but the windows start over with the new socket.
    rig.send_to(a, &book_frame(a, rig.now(), "0.56", "0.70"));
    rig.until("the new socket's book", |rig| rig.stats().frames == 2)
        .await;
    rig.clock.advance(SECOND);
    rig.send_to(a, &book_frame(a, rig.now(), "0.62", "0.70"));
    rig.until("the crossing", |rig| !rig.edges.all().is_empty())
        .await;
    let edges = rig.edges.all();
    assert_eq!(edges_of(&edges), [(Edge::Crossed, 1)]);
    assert_eq!(edges[0].facts["reference_price"], json!("0.560000"));
    rig.state.shutdown().await;
    rig.fake.shutdown().await.unwrap();
}

#[test]
fn unknown_socket_fields_are_counted() {
    let counted = counters::Counted::default();
    metrics::with_local_recorder(&counted, || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let mut rig = Rig::start(64).await;
                let a = "1001";
                rig.register(bid_rises(1, token(a))).await;
                rig.subscribed(a).await;
                let mut book: Value =
                    serde_json::from_str(&book_frame(a, rig.now(), "0.50", "0.60")).unwrap();
                book["surprise"] = json!(1);
                rig.send_to(a, &book.to_string());
                rig.until("the book", |rig| rig.stats().frames == 1).await;
                rig.state.shutdown().await;
                rig.fake.shutdown().await.unwrap();
            });
    });
    // The name is the label unless the process-wide label bound is already full.
    assert_eq!(
        counted.sum("api_unknown_fields_total", ("endpoint", "clob_ws")),
        1
    );
}

mod counters {
    //! A metrics recorder that keeps the counters one thread increments.

    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use metrics::{
        Counter, CounterFn, Gauge, Histogram, Key, KeyName, Metadata, SharedString, Unit,
    };

    /// A counter's name and labels.
    type CounterKey = (String, Vec<(String, String)>);

    /// Counter totals by name and labels.
    #[derive(Clone, Debug, Default)]
    pub(super) struct Counted(Arc<Mutex<BTreeMap<CounterKey, u64>>>);

    impl Counted {
        /// The sum of the counters `name` that carry `label`.
        pub(super) fn sum(&self, name: &str, label: (&str, &str)) -> u64 {
            self.0
                .lock()
                .unwrap()
                .iter()
                .filter(|((counter, labels), _)| {
                    counter == name
                        && labels
                            .iter()
                            .any(|(key, value)| key == label.0 && value == label.1)
                })
                .map(|(_, count)| count)
                .sum()
        }
    }

    struct Cell {
        key: CounterKey,
        counted: Counted,
    }

    impl CounterFn for Cell {
        fn increment(&self, value: u64) {
            *self
                .counted
                .0
                .lock()
                .unwrap()
                .entry(self.key.clone())
                .or_default() += value;
        }

        fn absolute(&self, value: u64) {
            self.counted
                .0
                .lock()
                .unwrap()
                .insert(self.key.clone(), value);
        }
    }

    impl metrics::Recorder for Counted {
        fn describe_counter(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
        fn describe_gauge(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
        fn describe_histogram(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

        fn register_counter(&self, key: &Key, _: &Metadata<'_>) -> Counter {
            let labels = key
                .labels()
                .map(|label| (label.key().to_owned(), label.value().to_owned()))
                .collect();
            Counter::from_arc(Arc::new(Cell {
                key: (key.name().to_owned(), labels),
                counted: self.clone(),
            }))
        }

        fn register_gauge(&self, _: &Key, _: &Metadata<'_>) -> Gauge {
            Gauge::noop()
        }

        fn register_histogram(&self, _: &Key, _: &Metadata<'_>) -> Histogram {
            Histogram::noop()
        }
    }
}
