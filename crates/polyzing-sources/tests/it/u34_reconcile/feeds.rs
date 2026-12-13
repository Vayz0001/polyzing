//! U34a: the trade feeds' walks, grouping and page budget, and the Data API leg builder.

#![cfg(test)]

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use futures_util::future::BoxFuture;
use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::event::envelope::{Finality, SourceRef};
use polyzing_core::event::fact::ChainId;
use polyzing_core::event::kinds::{EventKind, MarketLink, Role, TradeLeg};
use polyzing_core::ids::{
    BlockHash, BlockNumber, ConditionId, ProtocolVersion, TokenId, TxHash, Wallet,
};
use polyzing_core::money::{FillError, Price, Rounded, Shares, Side, Usdc};
use polyzing_core::seams::{ChainBlock, TradeFeed};
use polyzing_net::budget::{Budget, DATA_API, DATA_API_TRADES};
use polyzing_net::http::{ClientKind, HttpClient};
use polyzing_sources::chain::contracts::ContractRegistry;
use polyzing_sources::chain::decode::v2_condition;
use polyzing_sources::data_api::MarketResolver;
use polyzing_sources::data_api::client::{ApiError, DataApiClient, PageLimit, TradesQuery};
use polyzing_sources::data_api::feeds::{
    Blind, BuiltLeg, Cadence, Covered, Fills, LegBuilder, LegError, MAX_WALK_BACK, NoExchange,
    Reached, Read, Refused, RowGroup, RowKey, Seen, TradePages, WaitingForCursor, Walk, WalkError,
    WalkOutcome, Watermarks, group, max_walk_pages, read, walk, walk_wallet, walk_wallets,
};
use polyzing_sources::data_api::types::{
    DataCursor, Lenient, Page, RejectedRow, RowError, Rows, TradeRow,
};
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::fake_data_api::{FakeDataApi, Reply, Request};
use url::Url;

/// A whole second, so row times (whole seconds) compare exactly with it.
const START: UtcMillis = UtcMillis::from_millis(1_796_181_500_000);

const CTF_EXCHANGE: &str = "0xE111180000d2663C0091e4f400237545B87B996B";
const EXCHANGE_V3: &str = "0xe3333700cA9d93003F00f0F71f8515005F6c00Aa";

fn limit(rows: u16) -> PageLimit {
    PageLimit::new(rows).unwrap()
}

fn wallet(byte: u8) -> Wallet {
    Wallet::from_bytes([byte; 20])
}

fn tx(n: u64) -> TxHash {
    let mut bytes = [0_u8; 32];
    bytes[24..].copy_from_slice(&n.to_be_bytes());
    TxHash::from_bytes(bytes)
}

/// A CTF (V1) token: its condition is never its own top 31 bytes.
fn v1_token() -> TokenId {
    TokenId::from_be_bytes([0x07; 32])
}

fn v1_condition() -> ConditionId {
    ConditionId::from_bytes([0xcd; 32])
}

/// A PositionManager token of `module` (1 binary, 3 combo) with outcome 1.
fn v2_token(module: u8) -> TokenId {
    let mut bytes = [0x42_u8; 32];
    bytes[0] = module;
    bytes[31] = 1;
    TokenId::from_be_bytes(bytes)
}

fn secs(at: UtcMillis) -> i64 {
    at.as_millis() / 1_000
}

fn at_secs(seconds: i64) -> UtcMillis {
    UtcMillis::from_millis(seconds * 1_000)
}

fn shares(micros: i64) -> Shares {
    Shares::from_micros(micros).unwrap()
}

fn price(micros: u32) -> Price {
    Price::from_micros(micros).unwrap()
}

/// A parsed row of `wallet` in `tx`: one share of the V1 token at 0.5, bought.
fn row(wallet: Wallet, tx: TxHash, at: UtcMillis) -> TradeRow {
    TradeRow {
        wallet,
        side: Side::Buy,
        token: v1_token(),
        condition: v1_condition(),
        size: Lenient {
            value: shares(1_000_000),
            rounded: Rounded::No,
        },
        price: Lenient {
            value: price(500_000),
            rounded: Rounded::No,
        },
        at,
        tx,
        outcome: None,
        outcome_index: None,
        slug: None,
        title: None,
    }
}

/// `row` with its size and price in micro-units.
fn sized(mut row: TradeRow, size: i64, at_price: u32) -> TradeRow {
    row.size.value = shares(size);
    row.price.value = price(at_price);
    row
}

/// The JSON of `row`, as the API sends it.
fn row_json(row: &TradeRow) -> String {
    let side = match row.side {
        Side::Buy => "BUY",
        Side::Sell => "SELL",
    };
    format!(
        r#"{{"proxy_wallet":"{}","side":"{side}","token_id":"{}","condition_id":"{}","size":{},"price":{},"timestamp":{},"transaction_hash":"{}"}}"#,
        row.wallet,
        row.token,
        row.condition,
        row.size.value,
        row.price.value,
        secs(row.at),
        row.tx,
    )
}

fn page(rows: &[String], next: Option<&str>) -> Reply {
    let cursor = next.map_or_else(|| "null".to_owned(), |cursor| format!("\"{cursor}\""));
    let body = format!(
        r#"{{"data":[{}],"pagination":{{"has_more":{},"next_cursor":{cursor}}}}}"#,
        rows.join(","),
        next.is_some(),
    );
    Reply::Body {
        status: 200,
        headers: Vec::new(),
        body: body.into_bytes(),
    }
}

fn rows_page(rows: &[TradeRow], next: Option<&str>) -> Reply {
    page(&rows.iter().map(row_json).collect::<Vec<_>>(), next)
}

fn param<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    request
        .query
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

fn client(clock: &ManualClock, origin: &str) -> (DataApiClient, Arc<Budget>) {
    let clock: Arc<dyn Clock> = Arc::new(clock.clone());
    let budget = Arc::new(Budget::new(Arc::clone(&clock), [DATA_API, DATA_API_TRADES]).unwrap());
    let http = HttpClient::new(ClientKind::Polymarket, Arc::clone(&clock)).unwrap();
    let client = DataApiClient::new(
        http,
        Url::parse(origin).unwrap(),
        Arc::clone(&budget),
        clock,
    )
    .unwrap();
    (client, budget)
}

/// Fails the test after 10 real seconds instead of hanging: on a clock nobody advances, a read
/// the page budget makes wait never ends.
async fn bounded<T>(work: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(10), work)
        .await
        .expect("the read waited: the page budget did not hold")
}

/// Serves `pages` by cursor (the first under no cursor), and 500 for any other.
fn script(fake: &FakeDataApi, pages: Vec<(Option<&'static str>, Reply)>) {
    fake.on("/v2/trades", move |request| {
        let cursor = param(request, "cursor");
        pages
            .iter()
            .find(|(at, _)| *at == cursor)
            .map_or_else(|| page_error(500), |(_, reply)| reply.clone())
    });
}

fn page_error(status: u16) -> Reply {
    Reply::Body {
        status,
        headers: Vec::new(),
        body: br#"{"error":"boom","code":"internal"}"#.to_vec(),
    }
}

fn covered(walk: &Walk) -> Covered {
    assert!(
        walk.covered().is_some(),
        "the walk failed: {:?}",
        walk.outcome
    );
    *walk.covered().expect("checked above")
}

fn times(walk: &Walk) -> Vec<i64> {
    walk.rows.iter().map(|row| secs(row.at)).collect()
}

/// `count` rows of wallet 0xaa a second apart, newest first from `newest`.
fn seconds_back(newest: i64, count: i64) -> Vec<TradeRow> {
    (0..count)
        .map(|back| {
            let at = newest - back;
            row(wallet(0xaa), tx(u64::try_from(at).unwrap()), at_secs(at))
        })
        .collect()
}

#[tokio::test]
async fn a_walk_stops_at_the_watermark() {
    let clock = ManualClock::new(START);
    let fake = FakeDataApi::spawn().await.unwrap();
    let now = secs(START);
    let rows = seconds_back(now, 6);
    script(
        &fake,
        vec![
            (None, rows_page(&rows[0..3], Some("p2"))),
            (Some("p2"), rows_page(&rows[3..6], Some("p3"))),
        ],
    );
    let (client, budget) = client(&clock, &fake.origin());
    let watermark = at_secs(now - 4);
    let walked = bounded(walk(
        &client,
        &clock,
        TradeFeed::Taker,
        limit(3),
        Some(watermark),
    ))
    .await;
    assert_eq!(walked.feed, TradeFeed::Taker);
    assert_eq!(times(&walked), [now, now - 1, now - 2, now - 3]);
    assert_eq!(walked.pages, 2);
    assert_eq!(
        budget.spent(&DATA_API_TRADES).unwrap(),
        2,
        "each page from the budget"
    );
    assert_eq!(budget.spent(&DATA_API).unwrap(), 2);
    assert_eq!(
        covered(&walked),
        Covered {
            after: watermark,
            through: START,
            reached: Reached::Watermark,
        }
    );
    let requests = fake.requests();
    let asked: Vec<Option<&str>> = requests
        .iter()
        .map(|request| param(request, "cursor"))
        .collect();
    assert_eq!(asked, [None, Some("p2")], "page 3 is never read");
    assert!(requests.iter().all(|request| {
        param(request, "taker_only") == Some("true") && param(request, "limit") == Some("3")
    }));
    fake.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_walk_reaches_back_two_hours_at_most() {
    let clock = ManualClock::new(START);
    let fake = FakeDataApi::spawn().await.unwrap();
    let now = secs(START);
    let hour = 3_600;
    let rows = vec![
        row(wallet(0xaa), tx(1), at_secs(now - hour)),
        row(wallet(0xaa), tx(2), at_secs(now - 2 * hour)),
        row(wallet(0xaa), tx(3), at_secs(now - 2 * hour - 1)),
    ];
    script(&fake, vec![(None, rows_page(&rows, Some("p2")))]);
    let (client, _) = client(&clock, &fake.origin());
    let cap = START.saturating_sub(MAX_WALK_BACK);
    for watermark in [None, Some(at_secs(now - 3 * hour)), Some(cap)] {
        let walked = bounded(walk(&client, &clock, TradeFeed::Full, limit(3), watermark)).await;
        assert_eq!(times(&walked), [now - hour], "{watermark:?}");
        let reached = if watermark == Some(cap) {
            Reached::Watermark
        } else {
            Reached::Cap
        };
        assert_eq!(
            covered(&walked),
            Covered {
                after: cap,
                through: START,
                reached,
            }
        );
    }
    assert_eq!(
        fake.requests().len(),
        3,
        "one page per walk, never the next"
    );
    fake.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_page_that_fails_counts_nothing_as_read_and_the_next_walk_reads_it() {
    let clock = ManualClock::new(START);
    let fake = FakeDataApi::spawn().await.unwrap();
    let now = secs(START);
    let rows = seconds_back(now, 4);
    let first = rows_page(&rows[0..2], Some("p2"));
    let second = rows_page(&rows[2..4], None);
    let truncated = Reply::Body {
        status: 200,
        headers: Vec::new(),
        body: br#"{"data":[{"proxy_wallet":"0x"#.to_vec(),
    };
    let failures = Arc::new(Mutex::new(vec![page_error(500), truncated]));
    let queued = Arc::clone(&failures);
    fake.on("/v2/trades", move |request| {
        if param(request, "cursor").is_none() {
            return first.clone();
        }
        let mut queued = queued.lock().unwrap_or_else(PoisonError::into_inner);
        if queued.is_empty() {
            second.clone()
        } else {
            queued.remove(0)
        }
    });
    let (client, _) = client(&clock, &fake.origin());
    let watermark = Some(at_secs(now - 10));

    let failed = bounded(walk(&client, &clock, TradeFeed::Taker, limit(2), watermark)).await;
    assert!(failed.covered().is_none());
    assert!(matches!(
        failed.outcome,
        WalkOutcome::Failed(WalkError::Api(ApiError::Status { status: 500, .. }))
    ));
    assert_eq!(failed.pages, 2);
    assert_eq!(
        times(&failed),
        [now, now - 1],
        "only the fully read page's rows"
    );

    let cut = bounded(walk(&client, &clock, TradeFeed::Taker, limit(2), watermark)).await;
    assert!(cut.covered().is_none(), "a body cut short is no page");
    assert!(matches!(
        cut.outcome,
        WalkOutcome::Failed(WalkError::Api(ApiError::Parse(_)))
    ));

    let whole = bounded(walk(&client, &clock, TradeFeed::Taker, limit(2), watermark)).await;
    assert_eq!(times(&whole), [now, now - 1, now - 2, now - 3]);
    assert_eq!(
        covered(&whole),
        Covered {
            after: at_secs(now - 10),
            through: START,
            reached: Reached::FeedEnd,
        }
    );
    fake.shutdown().await.unwrap();
}

#[tokio::test]
async fn rows_repeated_across_overlapping_pages_count_once() {
    let clock = ManualClock::new(START);
    let fake = FakeDataApi::spawn().await.unwrap();
    let now = secs(START);
    let rows = seconds_back(now, 4);
    let first = rows_page(&rows[0..3], Some("p2"));
    // The feed moved: page 2 starts with page 1's last row, and holds two identical fills.
    let second = rows_page(&[rows[2].clone(), rows[3].clone(), rows[3].clone()], None);
    script(&fake, vec![(None, first), (Some("p2"), second)]);
    let (client, _) = client(&clock, &fake.origin());
    let walked = bounded(walk(&client, &clock, TradeFeed::Full, limit(3), None)).await;
    assert_eq!(times(&walked), [now, now - 1, now - 2, now - 3, now - 3]);
    assert_eq!(covered(&walked).reached, Reached::FeedEnd);
    fake.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_cursor_that_does_not_move_fails_the_walk() {
    let clock = ManualClock::new(START);
    let fake = FakeDataApi::spawn().await.unwrap();
    let now = secs(START);
    let rows = seconds_back(now, 2);
    script(
        &fake,
        vec![
            (None, rows_page(&rows[0..1], Some("p2"))),
            (Some("p2"), rows_page(&rows[1..2], Some("p2"))),
        ],
    );
    let (client, _) = client(&clock, &fake.origin());
    let walked = bounded(walk(&client, &clock, TradeFeed::Taker, limit(1), None)).await;
    assert!(matches!(
        walked.outcome,
        WalkOutcome::Failed(WalkError::CursorCycle)
    ));
    assert_eq!(fake.requests().len(), 2);
    fake.shutdown().await.unwrap();
}

#[tokio::test]
async fn an_empty_feed_and_rejected_rows_still_cover() {
    let clock = ManualClock::new(START);
    let fake = FakeDataApi::spawn().await.unwrap();
    let now = secs(START);
    let good = row_json(&row(wallet(0xaa), tx(1), at_secs(now)));
    let bad = good.replace(r#""side":"BUY""#, r#""side":"HOLD""#);
    fake.on("/v2/trades", move |request| {
        if param(request, "taker_only") == Some("true") {
            page(&[], None)
        } else {
            page(&[good.clone(), bad.clone()], None)
        }
    });
    let (client, _) = client(&clock, &fake.origin());
    let both = bounded(read(&client, &clock, limit(10), Watermarks::default())).await;
    assert!(both.taker.rows.is_empty());
    assert_eq!(covered(&both.taker).reached, Reached::FeedEnd);
    assert_eq!(both.full.rows.len(), 1);
    assert_eq!(both.full.rejected, 1);
    assert_eq!(covered(&both.full).reached, Reached::FeedEnd);
    let requests = fake.requests();
    let feeds: Vec<Option<&str>> = requests
        .iter()
        .map(|request| param(request, "taker_only"))
        .collect();
    assert_eq!(feeds, [Some("false"), Some("true")], "the full feed first");
    fake.shutdown().await.unwrap();
}

/// A walk of `feed` holding `rows` that covered the window in seconds, or failed.
fn walked(feed: TradeFeed, rows: Vec<TradeRow>, window: Option<(i64, i64)>) -> Walk {
    let outcome = window.map_or(
        WalkOutcome::Failed(WalkError::CursorCycle),
        |(after, through)| {
            WalkOutcome::Covered(Covered {
                after: at_secs(after),
                through: at_secs(through),
                reached: Reached::Watermark,
            })
        },
    );
    Walk {
        feed,
        rows,
        pages: 1,
        rejected: 0,
        truncated_at: None,
        blind: Vec::new(),
        merged: 0,
        outcome,
    }
}

#[test]
fn the_feeds_tell_takers_from_followed_makers() {
    let now = secs(START);
    let (taker, followed, other) = (wallet(0x01), wallet(0x02), wallet(0x03));
    let taken = row(taker, tx(1), at_secs(now - 5));
    let made = row(followed, tx(1), at_secs(now - 5));
    let late = row(followed, tx(2), at_secs(now + 1));
    let unfollowed = row(other, tx(1), at_secs(now - 5));
    let read_both = |taker_window| Read {
        full: walked(
            TradeFeed::Full,
            vec![
                late.clone(),
                taken.clone(),
                made.clone(),
                unfollowed.clone(),
            ],
            Some((now - 60, now + 1)),
        ),
        taker: walked(TradeFeed::Taker, vec![taken.clone()], taker_window),
    };
    let follows: BTreeSet<Wallet> = [taker, followed].into_iter().collect();

    let groups = group(&read_both(Some((now - 60, now))), &follows);
    let seen: Vec<(RowKey, Seen, Option<Role>, usize, usize)> = groups
        .iter()
        .map(|group| {
            (
                group.key,
                group.seen,
                group.seen.role(),
                group.taker.len(),
                group.full.len(),
            )
        })
        .collect();
    assert_eq!(
        seen,
        [
            (
                RowKey::of(&taken),
                Seen::TakerAndFull,
                Some(Role::Taker),
                1,
                1
            ),
            (RowKey::of(&late), Seen::FullUnchecked, None, 0, 1),
            (RowKey::of(&made), Seen::FullOnly, Some(Role::Maker), 0, 1),
        ],
        "an unfollowed wallet's full-feed row is dropped; one after the taker read is unchecked"
    );

    let blind = group(&read_both(None), &follows);
    assert_eq!(blind.len(), 3);
    assert_eq!(
        blind[0].seen,
        Seen::TakerAndFull,
        "the taker rows still count"
    );
    assert_eq!(
        blind[2].seen,
        Seen::FullUnchecked,
        "a failed taker walk checks nothing"
    );

    let alone = group(
        &Read {
            full: walked(TradeFeed::Full, Vec::new(), None),
            taker: walked(TradeFeed::Taker, vec![unfollowed.clone()], None),
        },
        &BTreeSet::new(),
    );
    assert_eq!(alone.len(), 1);
    assert_eq!(
        alone[0].seen,
        Seen::Taker,
        "every taker-feed row, followed or not"
    );
    assert_eq!(group(&read_both(None), &BTreeSet::new()).len(), 1);
}

/// A resolver that records each call and answers `answer` for every token.
#[derive(Debug)]
struct Recording {
    calls: Mutex<Vec<Vec<TokenId>>>,
    answer: MarketLink,
}

impl Recording {
    fn new(answer: MarketLink) -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::new(Vec::new()),
            answer,
        })
    }

    fn calls(&self) -> Vec<Vec<TokenId>> {
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl MarketResolver for Recording {
    fn markets<'a>(&'a self, tokens: &'a [TokenId]) -> BoxFuture<'a, Vec<MarketLink>> {
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(tokens.to_vec());
        let links = vec![self.answer.clone(); tokens.len()];
        Box::pin(async move { links })
    }
}

/// What the recording resolver answers in the lookup tests: a link no row makes by itself.
fn looked_up() -> MarketLink {
    MarketLink::Combo {
        condition_id: ConditionId::from_bytes([0xee; 32]),
    }
}

fn reference() -> ChainBlock {
    ChainBlock {
        number: BlockNumber::new(98_000_000),
        hash: BlockHash::from_bytes([0xbb; 32]),
        time: START,
    }
}

fn builder(resolver: &Arc<Recording>) -> LegBuilder {
    let resolver: Arc<dyn MarketResolver> = resolver.clone();
    LegBuilder::new(&ContractRegistry::polygon(), resolver).unwrap()
}

/// A group of `rows` seen as `seen`, keyed by the first row.
fn rows_group(rows: Vec<TradeRow>, seen: Seen) -> RowGroup {
    let key = RowKey::of(&rows[0]);
    let (taker, full) = match seen {
        Seen::Taker | Seen::TakerAndFull => (rows, Vec::new()),
        Seen::FullOnly | Seen::FullUnchecked => (Vec::new(), rows),
    };
    RowGroup {
        key,
        taker,
        full,
        taker_fills: Fills::Whole,
        full_fills: Fills::Whole,
        seen,
    }
}

fn leg_of(built: &BuiltLeg) -> &TradeLeg {
    match &built.envelope.kind {
        EventKind::TradeLeg(leg) => Some(leg),
        _ => None,
    }
    .expect("a trade leg")
}

#[tokio::test]
async fn v1_and_v2_rows_take_their_protocol_exchange_and_reference_block() {
    let resolver = Recording::new(looked_up());
    let now = secs(START);
    let v1 = row(wallet(0x01), tx(1), at_secs(now - 30));
    let mut v2 = row(wallet(0x02), tx(2), at_secs(now - 20));
    v2.token = v2_token(1);
    v2.condition = v2_condition(&v2.token);
    v2.side = Side::Sell;
    let groups = [
        rows_group(vec![v1.clone()], Seen::TakerAndFull),
        rows_group(vec![v2.clone()], Seen::FullOnly),
    ];
    let built = builder(&resolver)
        .build(&groups, Some(reference()), START)
        .await
        .unwrap();
    assert!(built.refused.is_empty());
    assert_eq!(built.legs.len(), 2);
    let ctf: Wallet = CTF_EXCHANGE.parse().unwrap();
    let v3: Wallet = EXCHANGE_V3.parse().unwrap();
    let expected = [
        (ProtocolVersion::CtfV1, ctf, Role::Taker, Side::Buy, &v1),
        (ProtocolVersion::PmV2, v3, Role::Maker, Side::Sell, &v2),
    ];
    for (built_leg, (protocol, exchange, role, side, row)) in built.legs.iter().zip(expected) {
        let leg = leg_of(built_leg);
        let envelope = &built_leg.envelope;
        assert_eq!(leg.protocol, protocol);
        assert_eq!(leg.exchange, exchange);
        assert_eq!(leg.role, role);
        assert_eq!(leg.side, side);
        assert_eq!(leg.wallet, row.wallet);
        assert_eq!(leg.token, row.token);
        assert_eq!(leg.tx, row.tx);
        assert_eq!(
            leg.block,
            reference().number,
            "the reference block, not the inclusion block"
        );
        assert_eq!(leg.block_hash, None);
        assert_eq!(leg.shares, shares(1_000_000));
        assert_eq!(leg.notional, Usdc::from_micros(500_000).unwrap());
        assert_eq!(leg.price, price(500_000));
        assert_eq!(leg.fills, 1);
        assert_eq!(leg.market, looked_up());
        assert_eq!(envelope.fact_key, leg.fact_key(ChainId::POLYGON));
        assert_eq!(envelope.revision, 0);
        assert_eq!(envelope.source, SourceRef::DataApi);
        assert_eq!(envelope.finality, Finality::Provisional);
        assert_eq!(envelope.occurred_at, row.at);
        assert_eq!(envelope.observed_at, START);
        assert!(!envelope.delayed);
    }
    let mut asked = vec![v1.token, v2.token];
    asked.sort_unstable();
    assert_eq!(resolver.calls(), [asked], "one lookup for every leg");
}

#[tokio::test]
async fn a_combo_id_links_without_a_lookup() {
    let resolver = Recording::new(looked_up());
    let mut combo = row(wallet(0x01), tx(1), START);
    combo.token = v2_token(3);
    combo.condition = v2_condition(&combo.token);
    let groups = [rows_group(vec![combo.clone()], Seen::Taker)];
    let built = builder(&resolver)
        .build(&groups, Some(reference()), START)
        .await
        .unwrap();
    let leg = leg_of(&built.legs[0]);
    assert_eq!(leg.protocol, ProtocolVersion::PmV2);
    assert_eq!(
        leg.market,
        MarketLink::Combo {
            condition_id: v2_condition(&combo.token),
        }
    );
    assert!(resolver.calls().is_empty(), "a combo is never looked up");
}

#[tokio::test]
async fn notional_is_rounded_half_even_once_and_price_follows() {
    let resolver = Recording::new(MarketLink::Unknown);
    let now = secs(START);
    let base = |n: u64| row(wallet(0x01), tx(n), at_secs(now));
    // Two fills of one micro-share at 0.5: rounding each would make 0 + 0.
    let halves = vec![sized(base(1), 1, 500_000), sized(base(1), 1, 500_000)];
    // 1.5 micro-dollars rounds up to the even 2; 2.5 down to the even 2.
    let up = vec![sized(base(2), 3, 500_000)];
    let down = vec![sized(base(3), 5, 500_000)];
    // Rows of one tx at different times: the leg takes the newest.
    let spread = vec![
        sized(
            row(wallet(0x01), tx(4), at_secs(now - 2)),
            2_000_000,
            250_000,
        ),
        sized(
            row(wallet(0x01), tx(4), at_secs(now - 1)),
            1_000_000,
            400_000,
        ),
    ];
    let groups: Vec<RowGroup> = [halves, up, down, spread]
        .into_iter()
        .map(|rows| rows_group(rows, Seen::Taker))
        .collect();
    let built = builder(&resolver)
        .build(&groups, Some(reference()), START)
        .await
        .unwrap();
    let got: Vec<(i64, i64, u32, u16)> = built
        .legs
        .iter()
        .map(leg_of)
        .map(|leg| {
            (
                leg.shares.as_micros(),
                leg.notional.as_micros(),
                leg.price.as_micros(),
                leg.fills,
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            (2, 1, 500_000, 2),
            (3, 2, 666_667, 1),
            (5, 2, 400_000, 1),
            (3_000_000, 900_000, 300_000, 2),
        ]
    );
    assert_eq!(built.legs[3].envelope.occurred_at, at_secs(now - 1));
    assert_eq!(leg_of(&built.legs[0]).market, MarketLink::Unknown);
}

#[tokio::test]
async fn rounded_sizes_and_prices_are_counted() {
    let resolver = Recording::new(MarketLink::Unknown);
    let mut rounded_size = row(wallet(0x01), tx(1), START);
    rounded_size.size.rounded = Rounded::Yes;
    let mut rounded_both = row(wallet(0x01), tx(1), START);
    rounded_both.size.rounded = Rounded::Yes;
    rounded_both.price.rounded = Rounded::Yes;
    let mut rounded_price = row(wallet(0x02), tx(2), START);
    rounded_price.price.rounded = Rounded::Yes;
    let exact = row(wallet(0x03), tx(3), START);
    let groups = [
        rows_group(vec![rounded_size, rounded_both], Seen::Taker),
        rows_group(vec![rounded_price], Seen::FullOnly),
        rows_group(vec![exact], Seen::Taker),
    ];
    let built = builder(&resolver)
        .build(&groups, Some(reference()), START)
        .await
        .unwrap();
    assert_eq!(built.legs.len(), 3);
    let per_leg: Vec<(u64, u64)> = built
        .legs
        .iter()
        .map(|leg| (leg.rounded.sizes, leg.rounded.prices))
        .collect();
    assert_eq!(per_leg, [(2, 1), (0, 1), (0, 0)]);
}

#[tokio::test]
async fn without_a_chain_cursor_the_builder_waits() {
    let resolver = Recording::new(MarketLink::Unknown);
    let groups = [rows_group(
        vec![row(wallet(0x01), tx(1), START)],
        Seen::Taker,
    )];
    assert_eq!(
        builder(&resolver).build(&groups, None, START).await,
        Err(WaitingForCursor)
    );
    assert_eq!(
        builder(&resolver).build(&[], None, START).await,
        Err(WaitingForCursor),
        "even with nothing to build"
    );
    assert!(resolver.calls().is_empty());
    let none = builder(&resolver)
        .build(&[], Some(reference()), START)
        .await
        .unwrap();
    assert!(none.legs.is_empty() && none.refused.is_empty());
    assert!(resolver.calls().is_empty(), "no lookup for no legs");
}

#[tokio::test]
async fn groups_that_make_no_leg_are_refused_and_the_rest_built() {
    let resolver = Recording::new(MarketLink::Unknown);
    let zero = sized(row(wallet(0x01), tx(1), START), 0, 500_000);
    let unchecked = row(wallet(0x02), tx(2), START);
    let fine = row(wallet(0x03), tx(3), START);
    let groups = [
        rows_group(vec![zero.clone()], Seen::Taker),
        rows_group(vec![unchecked.clone()], Seen::FullUnchecked),
        rows_group(vec![fine], Seen::Taker),
    ];
    let built = builder(&resolver)
        .build(&groups, Some(reference()), START)
        .await
        .unwrap();
    assert_eq!(built.legs.len(), 1);
    assert_eq!(
        built.refused,
        [
            Refused {
                key: RowKey::of(&zero),
                reason: LegError::Fill(FillError::ZeroShares),
            },
            Refused {
                key: RowKey::of(&unchecked),
                reason: LegError::RoleUnknown,
            },
        ]
    );
}

#[test]
fn a_registry_without_an_exchange_of_a_protocol_is_refused() {
    let only_v1 = ContractRegistry::from_json(&format!(
        r#"{{"contracts":[{{"name":"CTF Exchange","address":"{CTF_EXCHANGE}","role":"exchange","protocol":"ctf_v1"}}]}}"#
    ))
    .unwrap();
    let resolver: Arc<dyn MarketResolver> = Recording::new(MarketLink::Unknown);
    assert_eq!(
        LegBuilder::new(&only_v1, resolver).map(|_| ()).unwrap_err(),
        NoExchange(ProtocolVersion::PmV2)
    );
}

/// Trade volume as rows per 100 s per feed, at pages of 10 rows: the real feeds at pages of
/// 1,000 scaled down a hundredfold, so a walk reads as many pages. The average is about 11
/// taker legs and 50 full-feed rows a second (A `3.3; A `3.4 expects 3 to 4 pages per 15 s).
#[derive(Clone, Copy, Debug)]
struct Volume {
    taker: i64,
    full: i64,
}

const AVERAGE: Volume = Volume {
    taker: 11,
    full: 50,
};

const FIVE_TIMES: Volume = Volume {
    taker: 55,
    full: 250,
};

const SCALED_PAGE: u16 = 10;

/// Feeds of evenly spaced rows that began 3 h before START, by index cursor, taking each page
/// from the page budget as the Data API client does. In memory: an hour of reads over loopback
/// HTTP is tens of thousands of requests.
struct Synthetic {
    clock: ManualClock,
    budget: Arc<Budget>,
    volume: Volume,
}

impl Synthetic {
    fn page(&self, query: &TradesQuery, cursor: Option<&DataCursor>) -> Page<TradeRow> {
        let began = START.as_millis() - 3 * 3_600_000;
        let (rate, offset) = match query.feed {
            TradeFeed::Taker => (self.volume.taker, 0),
            TradeFeed::Full => (self.volume.full, 1_u64 << 40),
        };
        let newest = (self.clock.now().as_millis() - began) * rate / 100_000;
        let from: i64 = cursor.map_or(newest, |cursor| cursor.as_str().parse().unwrap());
        let size = i64::from(query.limit.get());
        let mut rows = Rows::new();
        rows.parsed = (0..size)
            .map(|back| from - back)
            .filter(|index| *index >= 0)
            .map(|index| {
                let at = UtcMillis::from_millis(began + index * 100_000 / rate);
                let n = u64::try_from(index).unwrap() + offset;
                row(wallet(0xaa), tx(n), at_secs(secs(at)))
            })
            .collect();
        let next = (from - size >= 0).then(|| DataCursor::new(&(from - size).to_string()).unwrap());
        Page { rows, next }
    }
}

impl TradePages for Synthetic {
    fn trades<'a>(
        &'a self,
        query: &'a TradesQuery,
        cursor: Option<&'a DataCursor>,
    ) -> BoxFuture<'a, Result<Page<TradeRow>, ApiError>> {
        Box::pin(async move {
            self.budget.acquire(&DATA_API, 1).await?;
            self.budget.acquire(&DATA_API_TRADES, 1).await?;
            Ok(self.page(query, cursor))
        })
    }
}

/// Reads both feeds every period for an hour of virtual time, each back to the window its
/// caller reads (the reconciler about 35 s: 15 s plus its watermark's finality lag; the failover
/// 63 s: its watermark is the newest row minus 60 s). No read may wait on the page budget, and
/// every page is taken from it. Returns the pages read.
async fn an_hour_of(cadence: Cadence, volume: Volume) -> u64 {
    let clock = ManualClock::new(START);
    let budget =
        Arc::new(Budget::new(Arc::new(clock.clone()), [DATA_API, DATA_API_TRADES]).unwrap());
    let feeds = Synthetic {
        clock: clock.clone(),
        budget: Arc::clone(&budget),
        volume,
    };
    let window = match cadence {
        Cadence::Reconcile => Duration::from_secs(35),
        Cadence::Failover => Duration::from_secs(63),
    };
    let hour = Duration::from_secs(3_600);
    let cycles = hour.as_secs() / cadence.period().as_secs();
    let mut pages = 0_u64;
    for _ in 0..cycles {
        clock.advance(cadence.period());
        let floor = Some(clock.now().saturating_sub(window));
        let watermarks = Watermarks {
            full: floor,
            taker: floor,
        };
        let both = bounded(read(&feeds, &clock, limit(SCALED_PAGE), watermarks)).await;
        for walk in [&both.full, &both.taker] {
            assert_eq!(covered(walk).reached, Reached::Watermark, "{cadence:?}");
            assert!(!walk.rows.is_empty());
        }
        pages += u64::from(both.full.pages + both.taker.pages);
    }
    let trades = budget.spent(&DATA_API_TRADES).unwrap();
    assert_eq!(trades, pages, "every page is taken from the trades budget");
    assert_eq!(
        budget.spent(&DATA_API).unwrap(),
        pages,
        "and from the /v2 one"
    );
    // 75 pages per 10 s, plus the 75 a full bucket holds at the start.
    let allowed = 75 * (hour.as_secs() / 10) + 75;
    assert!(trades <= allowed, "{cadence:?} {volume:?}: {trades} pages");
    trades
}

#[tokio::test]
async fn the_page_budget_holds_for_an_hour_of_reconciles_at_average_volume() {
    let pages = an_hour_of(Cadence::Reconcile, AVERAGE).await;
    // About 3 pages per 15 s, as A `3.4 expects.
    assert!((600..=1_000).contains(&pages), "{pages}");
}

#[tokio::test]
async fn the_page_budget_holds_for_an_hour_of_reconciles_at_five_times_volume() {
    an_hour_of(Cadence::Reconcile, FIVE_TIMES).await;
}

#[tokio::test]
async fn the_page_budget_holds_for_an_hour_of_failover_at_average_volume() {
    let pages = an_hour_of(Cadence::Failover, AVERAGE).await;
    // About 1.5 pages a second, as A `3.4 expects.
    assert!((4_800..=7_200).contains(&pages), "{pages}");
}

#[tokio::test]
async fn the_page_budget_holds_for_an_hour_of_failover_at_five_times_volume() {
    an_hour_of(Cadence::Failover, FIVE_TIMES).await;
}

#[test]
fn the_cadences_are_15_and_3_seconds() {
    assert_eq!(Cadence::Reconcile.period(), Duration::from_secs(15));
    assert_eq!(Cadence::Failover.period(), Duration::from_secs(3));
}

#[tokio::test]
async fn a_transaction_split_across_a_failed_continuation_builds_no_leg_until_read_whole() {
    let clock = ManualClock::new(START);
    let fake = FakeDataApi::spawn().await.unwrap();
    let now = secs(START);
    let whole = row(wallet(0x01), tx(1), at_secs(now));
    let first_fill = row(wallet(0x02), tx(2), at_secs(now - 1));
    let second_fill = sized(
        row(wallet(0x02), tx(2), at_secs(now - 1)),
        2_000_000,
        500_000,
    );
    let older = row(wallet(0x03), tx(3), at_secs(now - 2));
    let first = rows_page(&[whole.clone(), first_fill.clone()], Some("p2"));
    let second = rows_page(&[second_fill, older], None);
    let failures = Arc::new(Mutex::new(vec![page_error(500)]));
    let queued = Arc::clone(&failures);
    fake.on("/v2/trades", move |request| {
        if param(request, "cursor").is_none() {
            return first.clone();
        }
        let mut queued = queued.lock().unwrap_or_else(PoisonError::into_inner);
        if queued.is_empty() {
            second.clone()
        } else {
            queued.remove(0)
        }
    });
    let (client, _) = client(&clock, &fake.origin());
    let resolver = Recording::new(MarketLink::Unknown);
    let watermark = Some(at_secs(now - 10));
    let no_full = || walked(TradeFeed::Full, Vec::new(), Some((now - 10, now)));

    let cut = bounded(walk(&client, &clock, TradeFeed::Taker, limit(2), watermark)).await;
    assert!(cut.covered().is_none());
    assert_eq!(cut.truncated_at, Some(at_secs(now - 1)));
    let groups = group(
        &Read {
            full: no_full(),
            taker: cut,
        },
        &BTreeSet::new(),
    );
    let fills: Vec<(RowKey, Fills)> = groups.iter().map(|g| (g.key, g.taker_fills)).collect();
    assert_eq!(
        fills,
        [
            (RowKey::of(&whole), Fills::Whole),
            (RowKey::of(&first_fill), Fills::Partial),
        ]
    );
    let built = builder(&resolver)
        .build(&groups, Some(reference()), START)
        .await
        .unwrap();
    assert_eq!(built.legs.len(), 1, "the newer transaction is whole");
    assert_eq!(
        built.refused,
        [Refused {
            key: RowKey::of(&first_fill),
            reason: LegError::Incomplete,
        }]
    );

    let read_whole = bounded(walk(&client, &clock, TradeFeed::Taker, limit(2), watermark)).await;
    assert_eq!(read_whole.truncated_at, None);
    let groups = group(
        &Read {
            full: no_full(),
            taker: read_whole,
        },
        &BTreeSet::new(),
    );
    let built = builder(&resolver)
        .build(&groups, Some(reference()), START)
        .await
        .unwrap();
    assert!(built.refused.is_empty());
    let split = built
        .legs
        .iter()
        .map(leg_of)
        .find(|leg| leg.tx == tx(2))
        .expect("the split transaction's leg");
    assert_eq!((split.fills, split.shares), (2, shares(3_000_000)));
    fake.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_rejected_taker_row_proves_no_full_feed_row_absent() {
    let clock = ManualClock::new(START);
    let fake = FakeDataApi::spawn().await.unwrap();
    let now = secs(START);
    let followed = wallet(0x0f);
    let taker_row = |at: i64| {
        row_json(&row(
            wallet(0x01),
            tx(u64::try_from(at).unwrap()),
            at_secs(at),
        ))
    };
    let garbled = taker_row(now - 2).replace(r#""side":"BUY""#, r#""side":"HOLD""#);
    // Page 1: parsed, rejected, parsed, rejected; page 2 starts at now - 6.
    let taker_first = page(
        &[
            taker_row(now - 1),
            garbled.clone(),
            taker_row(now - 3),
            garbled,
        ],
        Some("p2"),
    );
    let taker_second = page(&[taker_row(now - 6), taker_row(now - 20)], None);
    let in_first_gap = row(followed, tx(100), at_secs(now - 2));
    let in_second_gap = row(followed, tx(101), at_secs(now - 5));
    let clear = row(followed, tx(102), at_secs(now - 10));
    let full_page = rows_page(
        &[in_first_gap.clone(), in_second_gap.clone(), clear.clone()],
        None,
    );
    fake.on("/v2/trades", move |request| {
        match (param(request, "taker_only"), param(request, "cursor")) {
            (Some("true"), None) => taker_first.clone(),
            (Some("true"), Some("p2")) => taker_second.clone(),
            (Some("false"), None) => full_page.clone(),
            _ => page_error(500),
        }
    });
    let (client, _) = client(&clock, &fake.origin());
    let floor = Some(at_secs(now - 30));
    let both = bounded(read(
        &client,
        &clock,
        limit(4),
        Watermarks {
            full: floor,
            taker: floor,
        },
    ))
    .await;
    assert_eq!(both.taker.rejected, 2);
    assert_eq!(covered(&both.taker).reached, Reached::FeedEnd);
    assert_eq!(
        both.taker.blind,
        [
            Blind {
                from: at_secs(now - 3),
                through: at_secs(now - 1),
            },
            Blind {
                from: at_secs(now - 6),
                through: at_secs(now - 3),
            },
        ]
    );
    let groups = group(&both, &[followed].into_iter().collect());
    let seen: Vec<(RowKey, Seen)> = groups
        .iter()
        .filter(|group| group.key.wallet == followed)
        .map(|group| (group.key, group.seen))
        .collect();
    assert_eq!(
        seen,
        [
            (RowKey::of(&in_first_gap), Seen::FullUnchecked),
            (RowKey::of(&in_second_gap), Seen::FullUnchecked),
            (RowKey::of(&clear), Seen::FullOnly),
        ]
    );
    let resolver = Recording::new(MarketLink::Unknown);
    let built = builder(&resolver)
        .build(&groups, Some(reference()), START)
        .await
        .unwrap();
    let unknown: Vec<RowKey> = built
        .refused
        .iter()
        .filter(|refused| refused.reason == LegError::RoleUnknown)
        .map(|refused| refused.key)
        .collect();
    assert_eq!(
        unknown,
        [RowKey::of(&in_first_gap), RowKey::of(&in_second_gap)]
    );
    fake.shutdown().await.unwrap();
}

/// A feed whose every page holds only rows that did not parse, without end.
struct Unreadable;

impl TradePages for Unreadable {
    fn trades<'a>(
        &'a self,
        _query: &'a TradesQuery,
        cursor: Option<&'a DataCursor>,
    ) -> BoxFuture<'a, Result<Page<TradeRow>, ApiError>> {
        Box::pin(async move {
            tokio::task::yield_now().await;
            let at: u64 = cursor.map_or(0, |cursor| cursor.as_str().parse().unwrap());
            let mut rows = Rows::new();
            rows.rejected.push(RejectedRow {
                index: 0,
                error: RowError::Shape("not a row".to_owned()),
            });
            Ok(Page {
                rows,
                next: DataCursor::new(&(at + 1).to_string()),
            })
        })
    }
}

#[tokio::test]
async fn pages_of_rejected_rows_stop_at_the_page_cap() {
    let clock = ManualClock::new(START);
    let walked = bounded(walk(
        &Unreadable,
        &clock,
        TradeFeed::Taker,
        PageLimit::MAX,
        None,
    ))
    .await;
    assert!(matches!(
        walked.outcome,
        WalkOutcome::Failed(WalkError::PageCap)
    ));
    assert_eq!(walked.pages, 4_000);
    assert_eq!(walked.rejected, 4_000);
}

#[test]
fn the_page_cap_scales_inversely_with_the_page_size() {
    assert_eq!(max_walk_pages(PageLimit::MAX), 4_000);
    assert_eq!(max_walk_pages(limit(500)), 8_000);
    assert_eq!(max_walk_pages(limit(10)), 400_000);
    assert_eq!(max_walk_pages(limit(3)), 1_333_334, "rounded up");
    assert_eq!(max_walk_pages(limit(1)), 4_000_000);
}

/// A cold walk reaches back the whole 2 h. At five times the volume that is about 1,800 pages of
/// the scaled feed, as many as of the real one at 1,000 rows a page, and the cap for real pages
/// leaves at least twice that.
#[tokio::test]
async fn a_cold_walk_at_five_times_volume_reaches_the_cap_with_room_to_spare() {
    let clock = ManualClock::new(START);
    let budget =
        Arc::new(Budget::new(Arc::new(clock.clone()), [DATA_API, DATA_API_TRADES]).unwrap());
    let feeds = Synthetic {
        clock: clock.clone(),
        budget,
        volume: FIVE_TIMES,
    };
    let walking = walk(&feeds, &clock, TradeFeed::Full, limit(SCALED_PAGE), None);
    // The pages wait on the page budget for minutes of virtual time.
    let walked = bounded(async {
        tokio::pin!(walking);
        loop {
            tokio::select! {
                walked = &mut walking => break walked,
                () = clock.wait_for_sleepers(1) => clock.advance(Duration::from_secs(1)),
            }
        }
    })
    .await;
    assert_eq!(covered(&walked).reached, Reached::Cap);
    assert!((1_800..=1_801).contains(&walked.pages), "{}", walked.pages);
    assert!(
        2 * walked.pages <= max_walk_pages(PageLimit::MAX),
        "{} pages",
        walked.pages
    );
}

/// A row is one fill by what it trades: the same row re-served with edited labels counts once,
/// while one differing in its market alone, or in its size, is another fill.
#[tokio::test]
async fn rows_are_one_fill_by_their_economics_not_their_labels() {
    let clock = ManualClock::new(START);
    let fake = FakeDataApi::spawn().await.unwrap();
    let now = secs(START);
    let first = row(wallet(0x01), tx(1), at_secs(now));
    let repeated = row(wallet(0x02), tx(2), at_secs(now - 1));
    let mut other_market = repeated.clone();
    other_market.condition = ConditionId::from_bytes([0xab; 32]);
    let mut other_size = repeated.clone();
    other_size.size.value = shares(7_000_000);
    let last = row(wallet(0x03), tx(3), at_secs(now - 2));
    let page_one = rows_page(&[first, repeated.clone()], Some("p2"));
    // The labels are not in row_json: the repeat re-served with a title, slug and outcome added.
    let relabelled = row_json(&repeated).replacen(
        '{',
        r#"{"title":"Another title","slug":"another-slug","outcome":"No","#,
        1,
    );
    let page_two = vec![
        row_json(&other_market),
        row_json(&other_size),
        relabelled,
        row_json(&last),
    ];
    script(
        &fake,
        vec![(None, page_one), (Some("p2"), page(&page_two, None))],
    );
    let (client, _) = client(&clock, &fake.origin());
    let walked = bounded(walk(&client, &clock, TradeFeed::Full, limit(4), None)).await;
    let kept: Vec<(TxHash, ConditionId, Shares, Option<String>)> = walked
        .rows
        .iter()
        .map(|row| (row.tx, row.condition, row.size.value, row.title.clone()))
        .collect();
    let one = repeated.size.value;
    assert_eq!(
        kept,
        [
            (tx(1), v1_condition(), one, None),
            (tx(2), v1_condition(), one, None),
            (tx(2), other_market.condition, one, None),
            (tx(2), v1_condition(), shares(7_000_000), None),
            (tx(3), v1_condition(), one, None),
        ]
    );
    assert_eq!(walked.merged, 1, "the relabelled repeat is merged");
    fake.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_cursor_cycle_fails_the_walk() {
    let clock = ManualClock::new(START);
    let fake = FakeDataApi::spawn().await.unwrap();
    let now = secs(START);
    let rows = seconds_back(now, 3);
    script(
        &fake,
        vec![
            (None, rows_page(&rows[0..1], Some("p2"))),
            (Some("p2"), rows_page(&rows[1..2], Some("p3"))),
            (Some("p3"), rows_page(&rows[2..3], Some("p2"))),
        ],
    );
    let (client, _) = client(&clock, &fake.origin());
    let walked = bounded(walk(&client, &clock, TradeFeed::Taker, limit(1), None)).await;
    assert!(matches!(
        walked.outcome,
        WalkOutcome::Failed(WalkError::CursorCycle)
    ));
    assert_eq!(fake.requests().len(), 3, "p2 is never asked twice");
    fake.shutdown().await.unwrap();
}

/// Counters recorded while a test runs `work` on its own current-thread runtime.
mod counted {
    use std::collections::BTreeMap;
    use std::future::Future;
    use std::sync::{Arc, Mutex, PoisonError};

    use metrics::{
        Counter, CounterFn, Gauge, Histogram, Key, KeyName, Metadata, Recorder, SharedString, Unit,
    };

    type Totals = Arc<Mutex<BTreeMap<String, u64>>>;

    /// `name{label=value}` of every counter incremented while `work` ran, with its total.
    pub fn observed<T>(work: impl Future<Output = T>) -> (T, BTreeMap<String, u64>) {
        let totals = Totals::default();
        let recorder = Counted(Arc::clone(&totals));
        let done = metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(work)
        });
        let totals = totals
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        (done, totals)
    }

    struct Counted(Totals);

    struct Cell {
        name: String,
        totals: Totals,
    }

    impl CounterFn for Cell {
        fn increment(&self, value: u64) {
            *self
                .totals
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .entry(self.name.clone())
                .or_default() += value;
        }

        fn absolute(&self, value: u64) {
            self.totals
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(self.name.clone(), value);
        }
    }

    impl Recorder for Counted {
        fn describe_counter(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
        fn describe_gauge(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
        fn describe_histogram(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

        fn register_counter(&self, key: &Key, _: &Metadata<'_>) -> Counter {
            let labels: Vec<String> = key
                .labels()
                .map(|label| format!("{}={}", label.key(), label.value()))
                .collect();
            Counter::from_arc(Arc::new(Cell {
                name: format!("{}{{{}}}", key.name(), labels.join(",")),
                totals: Arc::clone(&self.0),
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

#[test]
fn building_counts_no_rounded_metric_so_a_repeated_leg_is_never_counted_twice() {
    let resolver = Recording::new(MarketLink::Unknown);
    let mut rounded = row(wallet(0x01), tx(1), START);
    rounded.size.rounded = Rounded::Yes;
    rounded.price.rounded = Rounded::Yes;
    let groups = [rows_group(vec![rounded], Seen::Taker)];
    let leg_builder = builder(&resolver);
    let (_, counters) = counted::observed(async {
        for _ in 0..2 {
            leg_builder
                .build(&groups, Some(reference()), START)
                .await
                .unwrap();
        }
    });
    assert!(
        !counters
            .keys()
            .any(|name| name.starts_with("data_api_legs_rounded_total")),
        "{counters:?}"
    );
}

#[test]
fn a_caller_counts_a_new_legs_rounded_rows_once() {
    let resolver = Recording::new(MarketLink::Unknown);
    let mut rounded = row(wallet(0x01), tx(1), START);
    rounded.size.rounded = Rounded::Yes;
    let mut both = row(wallet(0x01), tx(1), START);
    both.size.rounded = Rounded::Yes;
    both.price.rounded = Rounded::Yes;
    let groups = [rows_group(vec![rounded, both], Seen::Taker)];
    let leg_builder = builder(&resolver);
    let (_, counters) = counted::observed(async {
        let built = leg_builder
            .build(&groups, Some(reference()), START)
            .await
            .unwrap();
        built.legs[0].rounded.count();
    });
    assert_eq!(
        counters.get("data_api_legs_rounded_total{field=size}"),
        Some(&2)
    );
    assert_eq!(
        counters.get("data_api_legs_rounded_total{field=price}"),
        Some(&1)
    );
}

#[tokio::test]
async fn blind_spans_reach_the_read_time_and_the_floor_and_include_their_ends() {
    let clock = ManualClock::new(START);
    let fake = FakeDataApi::spawn().await.unwrap();
    let now = secs(START);
    let followed = wallet(0x0f);
    let taker_row = |at: i64| {
        row_json(&row(
            wallet(0x01),
            tx(u64::try_from(at).unwrap()),
            at_secs(at),
        ))
    };
    let garbled = taker_row(now - 1).replace(r#""side":"BUY""#, r#""side":"HOLD""#);
    // Rejected rows first on the first page and last on the last one.
    let taker_page = page(
        &[
            garbled.clone(),
            taker_row(now - 2),
            taker_row(now - 10),
            garbled,
        ],
        None,
    );
    let full_at = |n: u64, at: i64| row(followed, tx(n), at_secs(at));
    let at_read = full_at(200, now);
    let tied_first = full_at(201, now - 2);
    let between = full_at(202, now - 5);
    let tied_last = full_at(203, now - 10);
    let above_floor = full_at(204, now - 29);
    let full_page = rows_page(
        &[
            at_read.clone(),
            tied_first.clone(),
            between.clone(),
            tied_last.clone(),
            above_floor.clone(),
        ],
        None,
    );
    fake.on("/v2/trades", move |request| {
        if param(request, "taker_only") == Some("true") {
            taker_page.clone()
        } else {
            full_page.clone()
        }
    });
    let (client, _) = client(&clock, &fake.origin());
    let floor = Some(at_secs(now - 30));
    let both = bounded(read(
        &client,
        &clock,
        limit(10),
        Watermarks {
            full: floor,
            taker: floor,
        },
    ))
    .await;
    assert_eq!(
        both.taker.blind,
        [
            Blind {
                from: at_secs(now - 2),
                through: START,
            },
            Blind {
                from: at_secs(now - 30),
                through: at_secs(now - 10),
            },
        ]
    );
    let groups = group(&both, &[followed].into_iter().collect());
    let seen: Vec<(RowKey, Seen)> = groups
        .iter()
        .filter(|group| group.key.wallet == followed)
        .map(|group| (group.key, group.seen))
        .collect();
    assert_eq!(
        seen,
        [
            (RowKey::of(&at_read), Seen::FullUnchecked),
            (RowKey::of(&tied_first), Seen::FullUnchecked),
            (RowKey::of(&between), Seen::FullOnly),
            (RowKey::of(&tied_last), Seen::FullUnchecked),
            (RowKey::of(&above_floor), Seen::FullUnchecked),
        ]
    );
    let resolver = Recording::new(MarketLink::Unknown);
    let built = builder(&resolver)
        .build(&groups, Some(reference()), START)
        .await
        .unwrap();
    let unknown: Vec<RowKey> = built
        .refused
        .iter()
        .filter(|refused| refused.reason == LegError::RoleUnknown)
        .map(|refused| refused.key)
        .collect();
    assert_eq!(
        unknown,
        [
            RowKey::of(&at_read),
            RowKey::of(&tied_first),
            RowKey::of(&tied_last),
            RowKey::of(&above_floor),
        ]
    );
    let made = built
        .legs
        .iter()
        .map(leg_of)
        .find(|leg| leg.wallet == followed)
        .expect("the maker leg between the spans");
    assert_eq!((made.tx, made.role), (between.tx, Role::Maker));
    fake.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_maker_row_whose_full_feed_continuation_failed_builds_no_leg() {
    let now = secs(START);
    let followed = wallet(0x0f);
    let made = row(followed, tx(7), at_secs(now - 5));
    let resolver = Recording::new(MarketLink::Unknown);
    for (truncated_at, built_roles) in [(Some(at_secs(now - 5)), 0), (None, 1)] {
        let mut full = walked(TradeFeed::Full, vec![made.clone()], None);
        full.truncated_at = truncated_at;
        let taker = walked(TradeFeed::Taker, Vec::new(), Some((now - 60, now)));
        let groups = group(&Read { full, taker }, &[followed].into_iter().collect());
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].seen, Seen::FullOnly);
        let built = builder(&resolver)
            .build(&groups, Some(reference()), START)
            .await
            .unwrap();
        assert_eq!(built.legs.len(), built_roles, "{truncated_at:?}");
        if truncated_at.is_some() {
            assert_eq!(groups[0].full_fills, Fills::Partial);
            assert_eq!(
                built.refused,
                [Refused {
                    key: RowKey::of(&made),
                    reason: LegError::Incomplete,
                }]
            );
        } else {
            assert_eq!(leg_of(&built.legs[0]).role, Role::Maker);
        }
    }
}

#[test]
fn merged_repeats_are_counted_by_feed() {
    let now = secs(START);
    let rows = seconds_back(now, 3);
    let ((), counters) = counted::observed(async {
        let clock = ManualClock::new(START);
        let fake = FakeDataApi::spawn().await.unwrap();
        // Page 2 repeats page 1's last row.
        script(
            &fake,
            vec![
                (None, rows_page(&rows[0..2], Some("p2"))),
                (Some("p2"), rows_page(&rows[1..3], None)),
            ],
        );
        let (client, _) = client(&clock, &fake.origin());
        let full = bounded(walk(&client, &clock, TradeFeed::Full, limit(2), None)).await;
        assert_eq!((full.merged, full.rows.len()), (1, 3));
        // Two taker walks over the same pages: two repeats.
        for _ in 0..2 {
            let taker = bounded(walk(&client, &clock, TradeFeed::Taker, limit(2), None)).await;
            assert_eq!((taker.merged, taker.rows.len()), (1, 3));
        }
        fake.shutdown().await.unwrap();
    });
    assert_eq!(
        counters.get("data_api_rows_merged_total{feed=full}"),
        Some(&1)
    );
    assert_eq!(
        counters.get("data_api_rows_merged_total{feed=taker}"),
        Some(&2)
    );
}

/// One page of fixed rows, newest first, recording each query.
struct Fixed {
    rows: Vec<TradeRow>,
    asked: Mutex<Vec<TradesQuery>>,
}

impl TradePages for Fixed {
    fn trades<'a>(
        &'a self,
        query: &'a TradesQuery,
        _cursor: Option<&'a DataCursor>,
    ) -> BoxFuture<'a, Result<Page<TradeRow>, ApiError>> {
        Box::pin(async move {
            self.asked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(*query);
            let mut rows = Rows::new();
            rows.parsed.clone_from(&self.rows);
            Ok(Page { rows, next: None })
        })
    }
}

#[tokio::test]
async fn a_wallets_walk_asks_from_a_second_below_its_floor_and_keeps_only_its_own_rows() {
    let clock = ManualClock::new(START);
    let now = secs(START);
    let (mine, sibling) = (wallet(0x01), wallet(0x02));
    // The user shape aggregates a multi-wallet account's siblings: each row names its wallet.
    let fixed = Fixed {
        rows: vec![
            row(mine, tx(1), at_secs(now - 1)),
            row(sibling, tx(2), at_secs(now - 2)),
            row(mine, tx(3), at_secs(now - 3)),
            row(sibling, tx(4), at_secs(now - 20)),
        ],
        asked: Mutex::new(Vec::new()),
    };
    for feed in [TradeFeed::Full, TradeFeed::Taker] {
        let walked = bounded(walk_wallet(
            &fixed,
            &clock,
            mine,
            feed,
            limit(50),
            Some(at_secs(now - 10)),
        ))
        .await;
        let kept: Vec<TxHash> = walked.rows.iter().map(|row| row.tx).collect();
        assert_eq!(kept, [tx(1), tx(3)], "{feed:?}");
        // A sibling's row still shows how far the page reached.
        assert_eq!(covered(&walked).reached, Reached::Watermark, "{feed:?}");
    }
    let asked = fixed
        .asked
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert_eq!(asked.len(), 2);
    for (query, feed) in asked.iter().zip([TradeFeed::Full, TradeFeed::Taker]) {
        assert_eq!(query.feed, feed);
        assert_eq!(query.user, Some(mine));
        assert_eq!(
            query.start,
            Some(at_secs(now - 11)),
            "a second below the floor"
        );
    }
}

#[tokio::test]
async fn the_global_walk_asks_no_user_and_no_start() {
    let clock = ManualClock::new(START);
    let now = secs(START);
    let fixed = Fixed {
        rows: vec![
            row(wallet(0x01), tx(1), at_secs(now - 1)),
            row(wallet(0x02), tx(2), at_secs(now - 20)),
        ],
        asked: Mutex::new(Vec::new()),
    };
    let walked = bounded(walk(
        &fixed,
        &clock,
        TradeFeed::Full,
        limit(50),
        Some(at_secs(now - 10)),
    ))
    .await;
    assert_eq!(walked.rows.len(), 1);
    let asked = fixed
        .asked
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert_eq!((asked[0].user, asked[0].start), (None, None));
}

/// Empty pages, the clock a second on after each.
struct Ticking {
    clock: ManualClock,
}

impl TradePages for Ticking {
    fn trades<'a>(
        &'a self,
        _query: &'a TradesQuery,
        _cursor: Option<&'a DataCursor>,
    ) -> BoxFuture<'a, Result<Page<TradeRow>, ApiError>> {
        Box::pin(async move {
            self.clock.advance(Duration::from_secs(1));
            Ok(Page {
                rows: Rows::new(),
                next: None,
            })
        })
    }
}

#[tokio::test]
async fn wallets_read_one_after_another_cover_from_the_latest_floor_through_the_first_read() {
    let clock = ManualClock::new(START);
    let pages = Ticking {
        clock: clock.clone(),
    };
    let wallets: BTreeSet<Wallet> = [wallet(0x01), wallet(0x02)].into();
    let walked = bounded(walk_wallets(
        &pages,
        &clock,
        &wallets,
        TradeFeed::Full,
        limit(50),
        None,
    ))
    .await;
    assert_eq!(walked.pages, 2);
    let covered = covered(&walked);
    assert_eq!(covered.through, START, "when the first wallet was read");
    assert_eq!(
        covered.after,
        START
            .saturating_add(Duration::from_secs(1))
            .saturating_sub(MAX_WALK_BACK),
        "the second wallet's floor, 2 h before its read"
    );
}

/// A rejected row of a per-wallet walk, and the wallet it may belong to.
mod wallet_blind {
    use std::collections::BTreeMap;

    use polyzing_sources::data_api::feeds::{group_scoped, walk_wallets_scoped};

    use super::*;

    /// Each wallet's own read (`user=`) as one page, the same for either feed; any other read is
    /// empty.
    struct ByUser(BTreeMap<Wallet, Rows<TradeRow>>);

    impl TradePages for ByUser {
        fn trades<'a>(
            &'a self,
            query: &'a TradesQuery,
            _cursor: Option<&'a DataCursor>,
        ) -> BoxFuture<'a, Result<Page<TradeRow>, ApiError>> {
            Box::pin(async move {
                let rows = query
                    .user
                    .and_then(|user| self.0.get(&user))
                    .cloned()
                    .unwrap_or_default();
                Ok(Page { rows, next: None })
            })
        }
    }

    /// The followed wallets' full-feed-only groups, by wallet.
    fn full_only(groups: &[RowGroup]) -> Vec<(Wallet, Seen)> {
        groups
            .iter()
            .filter(|group| group.taker.is_empty())
            .map(|group| (group.key.wallet, group.seen))
            .collect()
    }

    #[tokio::test]
    async fn a_row_rejected_in_a_wallets_own_read_hides_only_that_wallets_rows() {
        let clock = ManualClock::new(START);
        let now = secs(START);
        let (a, b, sibling) = (wallet(0x01), wallet(0x02), wallet(0x03));
        // B's read: a row that does not parse, then a row of B's sibling, which bounds its span.
        let mut b_read = Rows::new();
        b_read.rejected.push(RejectedRow {
            index: 0,
            error: RowError::Shape("not a row".to_owned()),
        });
        b_read.parsed.push(row(sibling, tx(1), at_secs(now - 20)));
        let pages = ByUser([(a, Rows::new()), (b, b_read)].into());
        let wallets: BTreeSet<Wallet> = [a, b].into();
        let floor = Some(at_secs(now - 30));
        let span = Blind {
            from: at_secs(now - 20),
            through: START,
        };
        let scoped = bounded(walk_wallets_scoped(
            &pages,
            &clock,
            &wallets,
            TradeFeed::Taker,
            limit(50),
            floor,
        ))
        .await;
        assert_eq!(scoped.walk.rejected, 1);
        assert!(scoped.walk.blind.is_empty(), "{:?}", scoped.walk.blind);
        assert_eq!(scoped.wallet_blind, BTreeMap::from([(b, vec![span])]));
        // Both wallets' maker rows, inside B's span.
        let made = || {
            let rows = [a, b].map(|wallet| row(wallet, tx(2), at_secs(now - 10)));
            walked(TradeFeed::Full, rows.to_vec(), Some((now - 30, now)))
        };
        let read = Read {
            full: made(),
            taker: scoped.walk,
        };
        assert_eq!(
            full_only(&group_scoped(&read, &wallets, &scoped.wallet_blind)),
            [(a, Seen::FullOnly), (b, Seen::FullUnchecked)]
        );
        // walk_wallets keeps every wallet's span on the walk, where it may hide any wallet's row.
        let merged = bounded(walk_wallets(
            &pages,
            &clock,
            &wallets,
            TradeFeed::Taker,
            limit(50),
            floor,
        ))
        .await;
        assert_eq!(merged.blind, [span]);
        let read = Read {
            full: made(),
            taker: merged,
        };
        assert_eq!(
            full_only(&group(&read, &wallets)),
            [(a, Seen::FullUnchecked), (b, Seen::FullUnchecked)]
        );
    }

    #[test]
    fn the_walks_own_blind_spans_still_hide_every_wallets_rows() {
        let now = secs(START);
        let (a, b) = (wallet(0x01), wallet(0x02));
        let at = at_secs(now - 10);
        let mut taker = walked(TradeFeed::Taker, Vec::new(), Some((now - 30, now)));
        taker.blind = vec![Blind {
            from: at_secs(now - 20),
            through: START,
        }];
        // A span of B's own read that does not reach the rows changes nothing.
        let wallet_blind = BTreeMap::from([(
            b,
            vec![Blind {
                from: at_secs(now - 29),
                through: at_secs(now - 25),
            }],
        )]);
        let read = Read {
            full: walked(
                TradeFeed::Full,
                vec![row(a, tx(2), at), row(b, tx(2), at)],
                Some((now - 30, now)),
            ),
            taker,
        };
        let wallets: BTreeSet<Wallet> = [a, b].into();
        assert_eq!(
            full_only(&group_scoped(&read, &wallets, &wallet_blind)),
            [(a, Seen::FullUnchecked), (b, Seen::FullUnchecked)]
        );
    }
}
