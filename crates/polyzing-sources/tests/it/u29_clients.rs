//! U29 (milestone 2): the Data API and Gamma clients against their fakes: fixtures parse, paging
//! caps, `Retry-After`, Gamma resets, lenient numbers, missing fields.

use std::future::Future;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use polyzing_core::clock::{Clock, Interval, Sleep, UtcMillis};
use polyzing_core::ids::{ConditionId, ProtocolVersion, TokenId, TxHash, Wallet};
use polyzing_core::money::{Price, Rounded, Shares, Side};
use polyzing_core::seams::{GammaOrder, TradeFeed};
use polyzing_net::budget::{Budget, DATA_API, DATA_API_POSITIONS, DATA_API_TRADES, GAMMA_MARKETS};
use polyzing_net::http::{ClientKind, HttpClient, HttpError};
use polyzing_sources::data_api::client::{
    ApiError, BatchError, ConditionBatch, DataApiClient, InvalidOrigin, MAX_SEEN_FIELDS,
    MAX_THROTTLE_RETRIES, PageLimit, PositionsQuery, TokenBatch, TradesQuery,
};
use polyzing_sources::data_api::types::{
    DataCursor, DecimalText, Lenient, MAX_UNKNOWN_PER_RESPONSE, OTHER_FIELD, ParseError,
    ParseNotes, RejectedRow, ResolutionStatus, RowError, TokenModule, parse_positions,
    parse_resolutions, parse_status, parse_tokens, parse_trades,
};
use polyzing_sources::gamma::client::{GammaClient, GammaLimit, GammaListing};
use polyzing_sources::gamma::types::{parse_gamma_time, parse_markets};
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::fake_data_api::{FakeDataApi, Reply, Request};
use polyzing_testkit::fake_gamma::FakeGamma;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use url::Url;

const START: UtcMillis = UtcMillis::from_millis(1_796_181_499_946);

macro_rules! fixture {
    ($path:literal) => {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../polyzing-testkit/fixtures/",
            $path
        ))
        .as_slice()
    };
}

const TRADES_TAKER_P1: &[u8] = fixture!("data_api/v2_trades_taker_p1.json");
const TRADES_TAKER_P2: &[u8] = fixture!("data_api/v2_trades_taker_p2.json");
const TRADES_FULL_P1: &[u8] = fixture!("data_api/v2_trades_full_p1.json");
const TRADES_FULL_P2: &[u8] = fixture!("data_api/v2_trades_full_p2.json");
const TRADES_COMBO_HOLDER: &[u8] = fixture!("data_api/v2_trades_combo_holder.json");
const POSITIONS_P1: &[u8] = fixture!("data_api/v2_positions_open_p1.json");
const POSITIONS_P2: &[u8] = fixture!("data_api/v2_positions_open_p2.json");
const TOKENS_COMBO: &[u8] = fixture!("data_api/v2_tokens_combo.json");
const GAMMA_P1: &[u8] = fixture!("gamma/markets_keyset_updated_p1.json");
const GAMMA_P2: &[u8] = fixture!("gamma/markets_keyset_updated_p2.json");

const MAKER_WALLET: &str = "0x3ffda9af081465ed3820681c015cb12e4dd860f1";
const COMBO_HOLDER: &str = "0x12ad6dff7f1cc61df52fab556c959ab558f71053";

/// The Polymarket client's total timeout: every send registers a sleep this long.
fn send_total() -> Duration {
    ClientKind::Polymarket.timeouts().total
}

fn ok(body: &[u8]) -> Reply {
    Reply::Body {
        status: 200,
        headers: Vec::new(),
        body: body.to_vec(),
    }
}

fn throttled(status: u16, retry_after: Option<&str>) -> Reply {
    Reply::Body {
        status,
        headers: retry_after
            .map(|value| vec![("retry-after".to_owned(), value.to_owned())])
            .unwrap_or_default(),
        body: br#"{"error":"slow down","code":"rate_limited","retryable":true}"#.to_vec(),
    }
}

fn param<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    request
        .query
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

fn params<'a>(request: &'a Request, name: &str) -> Vec<&'a str> {
    request
        .query
        .iter()
        .filter(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
        .collect()
}

#[cfg(test)]
fn budget(clock: Arc<dyn Clock>) -> Arc<Budget> {
    let families = [DATA_API, DATA_API_TRADES, DATA_API_POSITIONS, GAMMA_MARKETS];
    Arc::new(Budget::new(clock, families).unwrap())
}

#[cfg(test)]
fn data_client(clock: Arc<dyn Clock>, origin: &str, budget: Arc<Budget>) -> DataApiClient {
    let http = HttpClient::new(ClientKind::Polymarket, Arc::clone(&clock)).unwrap();
    DataApiClient::new(http, Url::parse(origin).unwrap(), budget, clock).unwrap()
}

#[cfg(test)]
fn gamma_client(clock: Arc<dyn Clock>, origin: &str) -> GammaClient {
    let http = HttpClient::new(ClientKind::Polymarket, Arc::clone(&clock)).unwrap();
    let budget = budget(Arc::clone(&clock));
    GammaClient::new(http, Url::parse(origin).unwrap(), budget, clock).unwrap()
}

#[cfg(test)]
fn cursor_of(page: &[u8]) -> DataCursor {
    parse_trades(page, &mut ParseNotes::default())
        .unwrap()
        .next
        .unwrap()
}

const fn lenient<T>(value: T, rounded: Rounded) -> Lenient<T> {
    Lenient { value, rounded }
}

#[cfg(test)]
fn shares(micros: i64) -> Shares {
    Shares::from_micros(micros).unwrap()
}

#[cfg(test)]
fn price(micros: u32) -> Price {
    Price::from_micros(micros).unwrap()
}

/// A [`ManualClock`] that records how far ahead each sleep was set, so a test can tell a
/// throttled wait from a send's deadline.
#[derive(Clone, Debug)]
struct RecordingClock {
    inner: ManualClock,
    sleeps: Arc<watch::Sender<Vec<Duration>>>,
}

#[cfg(test)]
impl RecordingClock {
    fn new() -> Self {
        Self {
            inner: ManualClock::new(START),
            sleeps: Arc::new(watch::Sender::new(Vec::new())),
        }
    }

    /// Waits until `count` sleeps shorter than a send's deadline were set, and returns them.
    async fn throttle_waits(&self, count: usize) -> Vec<Duration> {
        let total = send_total();
        let short = |sleeps: &Vec<Duration>| -> Vec<Duration> {
            sleeps
                .iter()
                .copied()
                .filter(|span| *span < total)
                .collect()
        };
        let mut sleeps = self.sleeps.subscribe();
        let seen = sleeps
            .wait_for(|sleeps| short(sleeps).len() >= count)
            .await
            .unwrap();
        short(&seen)
    }
}

impl Clock for RecordingClock {
    fn now(&self) -> UtcMillis {
        self.inner.now()
    }

    fn sleep_until(&self, deadline: UtcMillis) -> Sleep {
        let span = deadline.saturating_duration_since(self.inner.now());
        self.sleeps.send_modify(|sleeps| sleeps.push(span));
        self.inner.sleep_until(deadline)
    }

    fn interval(&self, period: Duration) -> Interval {
        Interval::new(Arc::new(self.clone()), period)
    }
}

/// Runs `work`, moving `clock` on by 250 ms whenever a send waits for a retry or a connect
/// turn (its deadline and that wait are two sleepers).
async fn drive<T>(clock: &ManualClock, work: impl Future<Output = T>) -> T {
    let mut work = std::pin::pin!(work);
    loop {
        tokio::select! {
            done = &mut work => return done,
            () = clock.wait_for_sleepers(2) => clock.advance(Duration::from_millis(250)),
        }
    }
}

async fn yield_a_while() {
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn both_trade_feeds_parse_and_walk_by_cursor_with_a_cache_buster() {
    let fake = FakeDataApi::spawn().await.unwrap();
    let (taker_next, full_next) = (cursor_of(TRADES_TAKER_P1), cursor_of(TRADES_FULL_P1));
    fake.on("/v2/trades", move |request| {
        let taker = param(request, "taker_only") == Some("true");
        match (taker, param(request, "cursor")) {
            (true, None) => ok(TRADES_TAKER_P1),
            (false, None) => ok(TRADES_FULL_P1),
            (true, Some(cursor)) if cursor == taker_next.as_str() => ok(TRADES_TAKER_P2),
            (false, Some(cursor)) if cursor == full_next.as_str() => ok(TRADES_FULL_P2),
            _ => throttled(400, None),
        }
    });
    let clock = ManualClock::new(START);
    let shared: Arc<dyn Clock> = Arc::new(clock.clone());
    let budget = budget(Arc::clone(&shared));
    let client = data_client(shared, &fake.origin(), Arc::clone(&budget));

    for feed in [TradeFeed::Taker, TradeFeed::Full] {
        let query = TradesQuery {
            feed,
            limit: PageLimit::MAX,
            user: None,
            start: None,
        };
        let first = client.trades(&query, None).await.unwrap();
        assert_eq!(first.rows.parsed.len(), 100, "{feed:?}");
        assert!(first.rows.rejected.is_empty(), "{:?}", first.rows.rejected);
        let next = first.next.clone().unwrap();
        let second = client.trades(&query, Some(&next)).await.unwrap();
        assert_eq!(second.rows.parsed.len(), 100, "{feed:?}");
        assert!(
            second.rows.rejected.is_empty(),
            "{:?}",
            second.rows.rejected
        );
        assert!(second.next.is_some());
    }

    let requests = fake.requests();
    assert_eq!(requests.len(), 4);
    for request in &requests {
        assert_eq!(request.method, "GET");
        assert_eq!(param(request, "limit"), Some("1000"));
        assert_eq!(param(request, "_cb"), Some("1796181499946"));
        assert_eq!(param(request, "user"), None);
    }
    let feeds: Vec<_> = requests.iter().map(|r| param(r, "taker_only")).collect();
    assert_eq!(
        feeds,
        [Some("true"), Some("true"), Some("false"), Some("false")]
    );
    assert_eq!(params(&requests[0], "cursor"), Vec::<&str>::new());
    assert_eq!(params(&requests[1], "cursor").len(), 1);
    // Each page is one page of the all-`/v2` and the trades budgets.
    assert_eq!(budget.spent(&DATA_API).unwrap(), 4);
    assert_eq!(budget.spent(&DATA_API_TRADES).unwrap(), 4);
    assert_eq!(budget.spent(&DATA_API_POSITIONS).unwrap(), 0);
    fake.shutdown().await.unwrap();
}

#[test]
fn a_fixture_trade_row_reads_exactly() {
    let page = parse_trades(TRADES_FULL_P1, &mut ParseNotes::default()).unwrap();
    let row = &page.rows.parsed[0];
    assert_eq!(
        row.wallet,
        "0xebfe15f24117751dc4b04c2fafb0113b4883c8c3"
            .parse::<Wallet>()
            .unwrap()
    );
    assert_eq!(row.side, Side::Buy);
    assert_eq!(
        row.token,
        "68281046319313657006221853456919714045893555651975501118765288686202120531174"
            .parse::<TokenId>()
            .unwrap()
    );
    assert_eq!(
        row.size,
        Lenient {
            value: shares(321_987_666),
            rounded: Rounded::No
        }
    );
    // 0.9720868066 rounds half-even to 0.972087.
    assert_eq!(
        row.price,
        Lenient {
            value: price(972_087),
            rounded: Rounded::Yes
        }
    );
    assert_eq!(row.at, UtcMillis::from_millis(1_796_181_497_000));
    assert_eq!(row.outcome.as_deref(), Some("Bulls"));
    assert_eq!(row.outcome_index, None, "999 is the unlabelled sentinel");
    assert_eq!(
        row.slug.as_ref().map(|slug| slug.as_str()),
        Some("nba-nyk-chi-2026-12-01-spread-away-6pt5")
    );
    assert_eq!(
        row.tx,
        "0x6967c0d90b233b0017b9daf142ec907bfc787bac85af91d6649c6daa2e34e02f"
            .parse::<TxHash>()
            .unwrap()
    );
}

#[tokio::test]
async fn a_wallets_trades_are_attributed_by_proxy_wallet_and_combo_rows_miss_their_labels() {
    let other = "0x00000000000000000000000000000000000000aa";
    let foreign_row = format!(
        r#"{{"data":[{{"proxy_wallet":"{other}","side":"SELL","token_id":"1","condition_id":"0x{cond}","size":5,"price":0.5,"timestamp":1796181400,"transaction_hash":"0x{tx}","outcome":"Yes","outcome_index":0,"slug":"a-market","title":"A market"}}],"pagination":{{"limit":50,"offset":0,"has_more":false,"next_cursor":null}}}}"#,
        cond = "11".repeat(32),
        tx = "22".repeat(32),
    );
    let fake = FakeDataApi::spawn().await.unwrap();
    fake.on("/v2/trades", move |request| match param(request, "user") {
        Some(COMBO_HOLDER) => ok(TRADES_COMBO_HOLDER),
        _ => ok(foreign_row.as_bytes()),
    });
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(START));
    let client = data_client(Arc::clone(&clock), &fake.origin(), budget(clock));
    let holder: Wallet = COMBO_HOLDER.parse().unwrap();
    let query = TradesQuery {
        feed: TradeFeed::Full,
        limit: PageLimit::new(50).unwrap(),
        user: Some(holder),
        start: None,
    };

    let page = client.trades(&query, None).await.unwrap();

    assert_eq!(page.rows.parsed.len(), 50);
    assert!(page.rows.parsed.iter().all(|row| row.wallet == holder));
    let tx: TxHash = "0x14ae0a20c632e7634bb7cb1aea9708d4c02272c01b817eb3fab70a76a3e23ace"
        .parse()
        .unwrap();
    let combo = page.rows.parsed.iter().find(|row| row.tx == tx).unwrap();
    let padded: ConditionId = "0x03f3c6fcd1469ad0056e36dc42d7965c14000000000000000000000000000000"
        .parse()
        .unwrap();
    assert_eq!(combo.condition, padded, "a bytes31 id is right-padded");
    assert_eq!(combo.side, Side::Buy);
    assert_eq!(combo.size.value, shares(294_869_690));
    assert_eq!(
        combo.price,
        Lenient {
            value: price(115_782),
            rounded: Rounded::Yes
        }
    );
    assert_eq!(combo.outcome_index, None);
    assert_eq!(combo.outcome, None);
    assert_eq!(combo.slug, None);
    let request = &fake.requests()[0];
    assert_eq!(param(request, "user"), Some(COMBO_HOLDER));
    assert_eq!(param(request, "limit"), Some("50"));

    // Asked about one wallet, a row of another stays that other wallet's.
    let query = TradesQuery {
        user: Some(MAKER_WALLET.parse().unwrap()),
        ..query
    };
    let page = client.trades(&query, None).await.unwrap();
    assert_eq!(page.rows.parsed[0].wallet, other.parse::<Wallet>().unwrap());
    assert_eq!(page.rows.parsed[0].outcome_index, Some(0), "0 is an index");
    assert_eq!(page.next, None);
    fake.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_wallets_trades_read_sends_its_start_in_whole_seconds_on_every_page() {
    let fake = FakeDataApi::spawn().await.unwrap();
    fake.on("/v2/trades", |_| ok(TRADES_COMBO_HOLDER));
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(START));
    let client = data_client(Arc::clone(&clock), &fake.origin(), budget(clock));
    let query = TradesQuery {
        feed: TradeFeed::Taker,
        limit: PageLimit::new(50).unwrap(),
        user: Some(COMBO_HOLDER.parse().unwrap()),
        start: Some(UtcMillis::from_millis(1_796_181_399_999)),
    };
    let page = client.trades(&query, None).await.unwrap();
    client.trades(&query, page.next.as_ref()).await.unwrap();
    let requests = fake.requests();
    assert_eq!(requests.len(), 2);
    for request in &requests {
        assert_eq!(param(request, "start"), Some("1796181399"));
        assert_eq!(param(request, "user"), Some(COMBO_HOLDER));
        assert_eq!(param(request, "taker_only"), Some("true"));
    }
    fake.shutdown().await.unwrap();
}

/// A one-row trades page whose row has `fields` after the required ones.
fn trade_page(rows: &[&str]) -> Vec<u8> {
    let rows: Vec<String> = rows
        .iter()
        .map(|fields| {
            format!(
                r#"{{"proxy_wallet":"0x{w}","side":"BUY","token_id":"7","condition_id":"0x{c}","timestamp":1796181400,"transaction_hash":"0x{t}",{fields}}}"#,
                w = "ab".repeat(20),
                c = "cd".repeat(32),
                t = "ef".repeat(32),
            )
        })
        .collect();
    format!(
        r#"{{"data":[{}],"pagination":{{"has_more":false,"next_cursor":null}}}}"#,
        rows.join(",")
    )
    .into_bytes()
}

#[test]
fn lenient_numbers_round_half_even_and_say_so() {
    let page = parse_trades(
        &trade_page(&[
            r#""size":10,"price":0.9599999999"#,
            r#""size":1e-7,"price":0.5"#,
            r#""size":2.0000005,"price":0.0000025"#,
            r#""size":16.0,"price":1"#,
        ]),
        &mut ParseNotes::default(),
    )
    .unwrap();
    assert!(page.rows.rejected.is_empty(), "{:?}", page.rows.rejected);
    let read: Vec<_> = page
        .rows
        .parsed
        .iter()
        .map(|row| (row.size, row.price))
        .collect();
    assert_eq!(
        read,
        [
            (
                lenient(shares(10_000_000), Rounded::No),
                lenient(price(960_000), Rounded::Yes)
            ),
            (
                lenient(shares(0), Rounded::Yes),
                lenient(price(500_000), Rounded::No)
            ),
            (
                lenient(shares(2_000_000), Rounded::Yes),
                lenient(price(2), Rounded::Yes)
            ),
            (
                lenient(shares(16_000_000), Rounded::No),
                lenient(price(1_000_000), Rounded::No)
            ),
        ]
    );
}

#[test]
fn a_bad_row_is_rejected_with_its_reason_and_the_others_are_kept() {
    let page = parse_trades(
        &trade_page(&[
            r#""size":1,"price":0.5"#,
            r#""size":1,"price":1.5"#,
            r#""size":null,"price":0.5"#,
            r#""size":-1,"price":0.5"#,
            r#""size":"1","price":0.5"#,
            r#""price":0.5"#,
            r#""size":1,"price":0.25,"outcome_index":0"#,
        ]),
        &mut ParseNotes::default(),
    )
    .unwrap();
    assert_eq!(page.rows.parsed.len(), 2);
    assert_eq!(page.rows.parsed[1].outcome_index, Some(0));
    let rejected: Vec<_> = page
        .rows
        .rejected
        .iter()
        .map(|rejected| (rejected.index, &rejected.error))
        .collect();
    assert_eq!(rejected.len(), 5, "{rejected:?}");
    assert!(matches!(
        rejected[0],
        (1, RowError::Invalid { field: "price", .. })
    ));
    assert!(matches!(
        rejected[1],
        (2, RowError::Invalid { field: "size", .. })
    ));
    assert!(matches!(
        rejected[2],
        (3, RowError::Invalid { field: "size", .. })
    ));
    assert!(matches!(
        rejected[3],
        (4, RowError::Invalid { field: "size", .. })
    ));
    assert!(matches!(rejected[4], (5, RowError::Shape(_))));

    let side = String::from_utf8(trade_page(&[r#""size":1,"price":0.5"#]))
        .unwrap()
        .replace(r#""BUY""#, r#""MERGE""#);
    let page = parse_trades(side.as_bytes(), &mut ParseNotes::default()).unwrap();
    assert!(matches!(
        page.rows.rejected[0].error,
        RowError::Invalid { field: "side", .. }
    ));
}

#[test]
fn missing_and_empty_fields_are_missing_never_zero() {
    let page = parse_trades(
        &trade_page(&[
            r#""size":1,"price":0.5,"outcome":"","outcome_index":999,"slug":"","title":"""#,
            r#""size":1,"price":0.5"#,
            r#""size":1,"price":0.5,"outcome":null,"outcome_index":null,"slug":null"#,
            r#""size":1,"price":0.5,"slug":"Not A Slug""#,
        ]),
        &mut ParseNotes::default(),
    )
    .unwrap();
    assert!(page.rows.rejected.is_empty(), "{:?}", page.rows.rejected);
    for row in &page.rows.parsed {
        assert_eq!(row.outcome, None);
        assert_eq!(row.outcome_index, None);
        assert_eq!(row.slug, None);
        assert_eq!(row.title, None);
    }

    let positions = br#"{"data":[{"proxy_wallet":"0x3ffda9af081465ed3820681c015cb12e4dd860f1","token_id":"5","condition_id":"0x0000000000000000000000000000000000000000000000000000000000000001","current_size":0,"last_event_at":null,"outcome_index":999,"slug":""}],"pagination":{"limit":1000,"offset":0,"has_more":false,"next_cursor":null}}"#;
    let page = parse_positions(positions, &mut ParseNotes::default()).unwrap();
    let row = &page.rows.parsed[0];
    assert_eq!(row.size.value, Shares::ZERO, "a reported zero stays zero");
    assert_eq!(row.last_event_at, None);
    assert_eq!(row.outcome_index, None);
    assert_eq!(row.slug, None);
}

#[test]
fn malformed_envelopes_fail_the_whole_page() {
    assert!(matches!(
        parse_trades(b"not json", &mut ParseNotes::default()),
        Err(ParseError::Envelope(_))
    ));
    assert!(matches!(
        parse_trades(b"{}", &mut ParseNotes::default()),
        Err(ParseError::Envelope(_))
    ));
    assert!(matches!(
        parse_trades(&[0xff, 0xfe], &mut ParseNotes::default()),
        Err(ParseError::NotUtf8)
    ));
    assert_eq!(
        parse_trades(
            br#"{"data":[],"pagination":{"has_more":true,"next_cursor":null}}"#,
            &mut ParseNotes::default()
        ),
        Err(ParseError::MissingCursor)
    );
    assert_eq!(
        parse_trades(
            br#"{"data":[],"pagination":{"has_more":true,"next_cursor":""}}"#,
            &mut ParseNotes::default()
        ),
        Err(ParseError::MissingCursor)
    );
    // has_more is exact: a cursor beside has_more false leads nowhere.
    let last = parse_trades(
        br#"{"data":[],"pagination":{"has_more":false,"next_cursor":"x"}}"#,
        &mut ParseNotes::default(),
    )
    .unwrap();
    assert_eq!(last.next, None);
    assert!(last.rows.parsed.is_empty());
}

#[tokio::test]
async fn a_wallet_over_1000_open_rows_stops_at_the_page_cap_with_a_resumable_cursor() {
    let p1_next = parse_positions(POSITIONS_P1, &mut ParseNotes::default())
        .unwrap()
        .next
        .unwrap();
    let p2_next = parse_positions(POSITIONS_P2, &mut ParseNotes::default())
        .unwrap()
        .next
        .unwrap();
    let last = br#"{"data":[],"pagination":{"limit":1000,"offset":2000,"has_more":false,"next_cursor":null}}"#;
    let fake = FakeDataApi::spawn().await.unwrap();
    let (first, second) = (p1_next.clone(), p2_next.clone());
    fake.on("/v2/positions", move |request| {
        match param(request, "cursor") {
            None => ok(POSITIONS_P1),
            Some(cursor) if cursor == first.as_str() => ok(POSITIONS_P2),
            Some(cursor) if cursor == second.as_str() => ok(last),
            Some(_) => throttled(400, None),
        }
    });
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(START));
    let budget = budget(Arc::clone(&clock));
    let client = data_client(clock, &fake.origin(), Arc::clone(&budget));
    let wallet: Wallet = MAKER_WALLET.parse().unwrap();
    let query = PositionsQuery::Open(wallet);
    let cap = |pages| NonZeroU32::new(pages).unwrap();

    let walk = client.positions(&query, None, cap(2)).await.unwrap();
    assert_eq!(walk.rows.parsed.len(), 100);
    assert!(walk.rows.rejected.is_empty(), "{:?}", walk.rows.rejected);
    assert!(walk.rows.parsed.iter().all(|row| row.wallet == wallet));
    assert_eq!(walk.next.as_ref(), Some(&p2_next), "stopped by the cap");
    let first_row = &walk.rows.parsed[0];
    assert_eq!(first_row.size.value, shares(1_064_690_000));
    assert_eq!(
        first_row.last_event_at,
        Some(UtcMillis::from_millis(1_795_930_494_000))
    );
    assert_eq!(first_row.outcome_index, Some(0));

    let rest = client
        .positions(&query, walk.next.as_ref(), cap(10))
        .await
        .unwrap();
    assert!(rest.rows.parsed.is_empty());
    assert_eq!(rest.next, None, "the walk ended");

    let one = client.positions(&query, None, cap(1)).await.unwrap();
    assert_eq!(one.rows.parsed.len(), 50);
    assert_eq!(one.next.as_ref(), Some(&p1_next));

    let requests = fake.requests();
    assert_eq!(requests.len(), 4);
    for request in &requests {
        assert_eq!(param(request, "user"), Some(MAKER_WALLET));
        assert_eq!(param(request, "status"), Some("OPEN"));
        assert_eq!(param(request, "filter_amount"), Some("0"));
        assert_eq!(params(request, "limit"), ["1000"]);
        assert_eq!(param(request, "condition"), None);
    }
    let cursors: Vec<_> = requests.iter().map(|r| param(r, "cursor")).collect();
    assert_eq!(
        cursors,
        [None, Some(p1_next.as_str()), Some(p2_next.as_str()), None]
    );
    assert_eq!(budget.spent(&DATA_API_POSITIONS).unwrap(), 4);
    assert_eq!(budget.spent(&DATA_API_TRADES).unwrap(), 0);
    fake.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_condition_lookup_sends_user_and_conditions() {
    let fake = FakeDataApi::spawn().await.unwrap();
    fake.on("/v2/positions", |_| {
        ok(br#"{"data":[],"pagination":{"limit":1000,"offset":0,"has_more":false,"next_cursor":null}}"#)
    });
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(START));
    let client = data_client(Arc::clone(&clock), &fake.origin(), budget(clock));
    let a: ConditionId = format!("0x{}", "0a".repeat(32)).parse().unwrap();
    let b: ConditionId = format!("0x{}", "0b".repeat(32)).parse().unwrap();
    let query = PositionsQuery::InMarkets {
        wallet: MAKER_WALLET.parse().unwrap(),
        conditions: ConditionBatch::new([a, b, a]).unwrap(),
    };

    let walk = client
        .positions(&query, None, NonZeroU32::MIN)
        .await
        .unwrap();

    assert!(walk.rows.parsed.is_empty());
    assert_eq!(walk.next, None);
    let request = &fake.requests()[0];
    assert_eq!(param(request, "user"), Some(MAKER_WALLET));
    assert_eq!(
        param(request, "condition"),
        Some(format!("{a},{b}").as_str())
    );
    assert_eq!(param(request, "status"), Some("OPEN"));
    assert_eq!(param(request, "filter_amount"), Some("0"));
    fake.shutdown().await.unwrap();
}

#[test]
fn sizes_the_api_bounds_cannot_be_exceeded() {
    assert_eq!(PageLimit::new(0), None);
    assert_eq!(PageLimit::new(1).map(PageLimit::get), Some(1));
    assert_eq!(PageLimit::new(1_000), Some(PageLimit::MAX));
    assert_eq!(PageLimit::new(1_001), None);
    assert_eq!(PageLimit::new(u16::MAX), None);
    assert_eq!(GammaLimit::new(0), None);
    assert_eq!(GammaLimit::new(100), Some(GammaLimit::MAX));
    assert_eq!(GammaLimit::new(101), None);

    let token = |n: u8| TokenId::from_be_bytes([n; 32]);
    let fifty = TokenBatch::new((0..50).map(token)).unwrap();
    assert_eq!(fifty.tokens().len(), 50);
    assert_eq!(
        TokenBatch::new((0..51).map(token)),
        Err(BatchError::TooMany { max: 50 })
    );
    let repeated = TokenBatch::new((0..60).map(|n| token(n % 3))).unwrap();
    assert_eq!(repeated.tokens(), [token(0), token(1), token(2)]);
    assert_eq!(TokenBatch::new([]), Err(BatchError::Empty));

    let condition = |n: u8| ConditionId::from_bytes([n; 32]);
    assert!(ConditionBatch::new((0..20).map(condition)).is_ok());
    assert_eq!(
        ConditionBatch::new((0..21).map(condition)),
        Err(BatchError::TooMany { max: 20 })
    );
    assert_eq!(ConditionBatch::new([]), Err(BatchError::Empty));
}

#[test]
fn an_origin_is_only_an_origin() {
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(START));
    let http = HttpClient::new(ClientKind::Polymarket, Arc::clone(&clock)).unwrap();
    for origin in [
        "https://data-api.polymarket.com",
        "https://data-api.polymarket.com/",
        "http://127.0.0.1:18090",
    ] {
        let url = Url::parse(origin).unwrap();
        let budget = budget(Arc::clone(&clock));
        assert!(
            DataApiClient::new(http.clone(), url, budget, Arc::clone(&clock)).is_ok(),
            "{origin}"
        );
    }
    for origin in [
        "ftp://127.0.0.1",
        "http://127.0.0.1/v2",
        "http://127.0.0.1/?a=b",
        "http://user:pw@127.0.0.1",
        "file:///tmp/x",
    ] {
        let url = Url::parse(origin).unwrap();
        let budget = budget(Arc::clone(&clock));
        assert_eq!(
            GammaClient::new(http.clone(), url, budget, Arc::clone(&clock)).err(),
            Some(InvalidOrigin),
            "{origin}"
        );
    }
}

#[tokio::test]
async fn tokens_resolutions_and_status_parse() {
    let combo_id = "1787655744213485273510560157357555405114370074387136171179815713501110861824";
    let tokens = format!(
        r#"{{"data":[{{"token_id":"1","condition_id":"0x{c}","structural_condition_id":"0x{c}","module":"binary","outcome":"Yes","outcome_index":0,"clob_index":0,"title":"Q?","market_slug":"q-market","new_field":{{"x":1}}}},{{"token_id":"2","condition_id":"0x{c}","module":"v1_ctf","outcome":"","outcome_index":999,"market_slug":""}},{{"token_id":"3","condition_id":"0x{c}","module":"quantum"}}]}}"#,
        c = "3c".repeat(32)
    );
    let resolutions = format!(
        r#"{{"data":[{{"question_id":"0x01","condition_id":"0x{c}","status":"posed","price":"69","payouts":[]}},{{"condition_id":"0x{c}","status":"resolved","was_disputed":true,"proposed_price":1,"price":"1","payouts":[1,"0"]}},{{"condition_id":"0x{c}","status":"settling","payouts":null}},{{"condition_id":"0x{c}","status":"proposed","price":{{"x":1}}}}]}}"#,
        c = "5e".repeat(32)
    );
    let status = br#"{"data":{"computed_at":"2026-12-02T03:18:00Z","age_seconds":12,"serving":{"lag_seconds":2.5,"worst":"pnl","mechanisms":[]},"ingestion":{"chain_id":137}}}"#;
    let fake = FakeDataApi::spawn().await.unwrap();
    fake.on("/v2/tokens", move |request| {
        match param(request, "token_id") {
            Some(ids) if ids.starts_with("1787") => ok(TOKENS_COMBO),
            _ => ok(tokens.as_bytes()),
        }
    });
    fake.on("/v2/resolutions", move |_| ok(resolutions.as_bytes()));
    fake.on("/v2/status", move |_| ok(status));
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(START));
    let client = data_client(Arc::clone(&clock), &fake.origin(), budget(clock));

    let combo = TokenBatch::new([combo_id.parse().unwrap()]).unwrap();
    let unknown = client.tokens(&combo).await.unwrap();
    assert!(unknown.parsed.is_empty() && unknown.rejected.is_empty());

    let batch = TokenBatch::new(["1", "2", "3"].map(|id| id.parse().unwrap())).unwrap();
    let rows = client.tokens(&batch).await.unwrap();
    assert_eq!(rows.parsed.len(), 2);
    assert_eq!(rows.parsed[0].module, TokenModule::Binary);
    assert_eq!(rows.parsed[0].module.protocol(), ProtocolVersion::PmV2);
    assert_eq!(rows.parsed[0].outcome_index, Some(0));
    assert_eq!(rows.parsed[0].title.as_deref(), Some("Q?"));
    assert_eq!(rows.parsed[1].module.protocol(), ProtocolVersion::CtfV1);
    assert_eq!(rows.parsed[1].outcome, None);
    assert_eq!(rows.parsed[1].outcome_index, None);
    assert_eq!(rows.parsed[1].slug, None);
    assert_eq!(rows.rejected[0].index, 2);
    assert!(matches!(
        rows.rejected[0].error,
        RowError::Invalid {
            field: "module",
            ..
        }
    ));

    let conditions = ConditionBatch::new([ConditionId::from_bytes([0x5e; 32])]).unwrap();
    let rows = client.resolutions(&conditions).await.unwrap();
    assert_eq!(rows.parsed.len(), 3);
    assert_eq!(rows.parsed[0].status, ResolutionStatus::Posed);
    assert_eq!(
        rows.parsed[0].price.as_ref().map(DecimalText::as_str),
        Some("69")
    );
    assert_eq!(rows.parsed[0].was_disputed, None);
    assert_eq!(rows.parsed[1].status, ResolutionStatus::Resolved);
    assert_eq!(rows.parsed[1].was_disputed, Some(true));
    assert_eq!(
        rows.parsed[1]
            .proposed_price
            .as_ref()
            .map(DecimalText::as_str),
        Some("1")
    );
    let payouts: Vec<_> = rows.parsed[1]
        .payouts
        .iter()
        .map(DecimalText::as_str)
        .collect();
    assert_eq!(payouts, ["1", "0"]);
    assert_eq!(
        rows.parsed[2].status,
        ResolutionStatus::Unrecognized("settling".to_owned())
    );
    assert!(rows.parsed[2].payouts.is_empty());
    assert!(matches!(
        rows.rejected[0].error,
        RowError::Invalid { field: "price", .. }
    ));

    let status = client.status().await.unwrap();
    assert_eq!(status.age, Duration::from_secs(12));
    assert_eq!(status.lag, Duration::from_millis(2_500));

    let requests = fake.requests();
    assert_eq!(param(&requests[0], "token_id"), Some(combo_id));
    assert_eq!(param(&requests[1], "token_id"), Some("1,2,3"));
    assert_eq!(
        param(&requests[2], "condition"),
        Some(format!("0x{}", "5e".repeat(32)).as_str())
    );
    assert!(requests[3].query.is_empty(), "{:?}", requests[3].query);
    fake.shutdown().await.unwrap();
}

#[tokio::test]
async fn throttled_pages_wait_out_retry_after_then_succeed() {
    for status in [429, 503] {
        let fake = FakeDataApi::spawn().await.unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&calls);
        fake.on("/v2/status", move |_| {
            if counted.fetch_add(1, Ordering::SeqCst) == 0 {
                throttled(status, Some("2"))
            } else {
                ok(br#"{"data":{"age_seconds":1,"serving":{"lag_seconds":0}}}"#)
            }
        });
        let clock = RecordingClock::new();
        let shared: Arc<dyn Clock> = Arc::new(clock.clone());
        let budget = budget(Arc::clone(&shared));
        let client = data_client(shared, &fake.origin(), Arc::clone(&budget));
        let task = tokio::spawn(async move { client.status().await });

        let wait = bounded(clock.throttle_waits(1)).await[0];
        assert!(
            (Duration::from_secs(2)..=Duration::from_secs(3)).contains(&wait),
            "{status}: Retry-After 2 plus at most 1 s of jitter, not {wait:?}"
        );
        clock.inner.advance(wait - Duration::from_millis(1));
        yield_a_while().await;
        assert_eq!(fake.requests().len(), 1, "{status}: asked again too early");
        clock.inner.advance(Duration::from_millis(1));

        let read = bounded(task).await.unwrap().unwrap();
        assert_eq!(read.age, Duration::from_secs(1));
        assert_eq!(fake.requests().len(), 2);
        assert_eq!(budget.spent(&DATA_API).unwrap(), 2, "each send is a page");
        fake.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn throttling_that_persists_or_asks_too_long_comes_back_as_an_error() {
    let fake = FakeDataApi::spawn().await.unwrap();
    fake.on("/v2/status", |_| throttled(429, None));
    fake.on("/v2/tokens", |_| throttled(503, Some("120")));
    let clock = RecordingClock::new();
    let shared: Arc<dyn Clock> = Arc::new(clock.clone());
    let client = data_client(Arc::clone(&shared), &fake.origin(), budget(shared));

    // A wait past the longest one a call waits out is returned at once.
    let batch = TokenBatch::new([TokenId::from_be_bytes([1; 32])]).unwrap();
    let refused = client.tokens(&batch).await.unwrap_err();
    assert!(
        matches!(
            refused,
            ApiError::Throttled {
                status: 503,
                retry_after
            } if retry_after == Duration::from_secs(120)
        ),
        "{refused:?}"
    );
    assert_eq!(fake.requests().len(), 1);

    // Without Retry-After a throttled page waits 1 s plus jitter, at most MAX_THROTTLE_RETRIES
    // times.
    let task = tokio::spawn(async move { client.status().await });
    let retries = usize::try_from(MAX_THROTTLE_RETRIES).unwrap();
    for count in 1..=retries {
        let waits = bounded(clock.throttle_waits(count)).await;
        let wait = waits[count - 1];
        assert!(
            (Duration::from_secs(1)..=Duration::from_secs(2)).contains(&wait),
            "{wait:?}"
        );
        clock.inner.advance(wait);
    }
    let failed = bounded(task).await.unwrap().unwrap_err();
    assert!(
        matches!(
            failed,
            ApiError::Throttled {
                status: 429,
                retry_after
            } if retry_after == Duration::from_secs(1)
        ),
        "{failed:?}"
    );
    assert_eq!(fake.requests().len(), 1 + 1 + retries);
    fake.shutdown().await.unwrap();
}

#[tokio::test]
async fn other_statuses_are_errors_with_the_apis_code() {
    let fake = FakeDataApi::spawn().await.unwrap();
    fake.on("/v2/trades", |_| Reply::Body {
        status: 400,
        headers: Vec::new(),
        body: br#"{"error":"limit must be between 0 and 1000","code":"invalid_request","retryable":false}"#.to_vec(),
    });
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(START));
    let client = data_client(Arc::clone(&clock), &fake.origin(), budget(clock));
    let query = TradesQuery {
        feed: TradeFeed::Taker,
        limit: PageLimit::MAX,
        user: None,
        start: None,
    };

    let refused = client.trades(&query, None).await.unwrap_err();
    assert!(
        matches!(&refused, ApiError::Status { status: 400, code: Some(code) } if code == "invalid_request"),
        "{refused:?}"
    );
    // No route: the fake's empty 404.
    let missing = client.status().await.unwrap_err();
    assert!(
        matches!(
            missing,
            ApiError::Status {
                status: 404,
                code: None
            }
        ),
        "{missing:?}"
    );
    fake.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_hung_request_times_out_on_the_clock() {
    let fake = FakeDataApi::spawn().await.unwrap();
    fake.on("/v2/status", |_| Reply::Hang);
    let clock = ManualClock::new(START);
    let shared: Arc<dyn Clock> = Arc::new(clock.clone());
    let client = data_client(Arc::clone(&shared), &fake.origin(), budget(shared));
    let task = tokio::spawn(async move { client.status().await });

    while fake.requests().is_empty() {
        tokio::task::yield_now().await;
    }
    clock.advance(send_total() - Duration::from_millis(1));
    yield_a_while().await;
    assert!(!task.is_finished(), "gave up before its deadline");
    clock.advance(Duration::from_millis(1));

    let failed = task.await.unwrap().unwrap_err();
    assert!(
        matches!(failed, ApiError::Http(HttpError::Timeout(_))),
        "{failed:?}"
    );
    assert_eq!(fake.requests().len(), 1);
    fake.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_reset_before_the_response_is_retried() {
    let fake = FakeDataApi::spawn().await.unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&calls);
    fake.on("/v2/status", move |_| {
        if counted.fetch_add(1, Ordering::SeqCst) == 0 {
            Reply::Reset
        } else {
            ok(br#"{"data":{"age_seconds":3,"serving":{"lag_seconds":1}}}"#)
        }
    });
    let clock = ManualClock::new(START);
    let shared: Arc<dyn Clock> = Arc::new(clock.clone());
    let client = data_client(Arc::clone(&shared), &fake.origin(), budget(shared));

    let status = drive(&clock, client.status()).await.unwrap();

    assert_eq!(status.age, Duration::from_secs(3));
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    fake.shutdown().await.unwrap();
}

#[tokio::test]
async fn gamma_pages_of_both_versions_parse_through_connection_resets() {
    let fake = FakeGamma::spawn().await.unwrap();
    let next = parse_markets(GAMMA_P1, &mut ParseNotes::default())
        .unwrap()
        .next
        .unwrap();
    let expected = next.clone();
    fake.on("/markets/keyset", move |request| {
        match param(request, "after_cursor") {
            None => ok(GAMMA_P1),
            Some(cursor) if cursor == expected.as_str() => ok(GAMMA_P2),
            Some(_) => throttled(422, None),
        }
    });
    let clock = ManualClock::new(START);
    let client = gamma_client(Arc::new(clock.clone()), &fake.origin());
    let listing = GammaListing::Newest(GammaOrder::UpdatedAt);
    let limit = GammaLimit::new(20).unwrap();

    let first = drive(&clock, client.markets(listing, limit, None))
        .await
        .unwrap();
    let second = drive(&clock, client.markets(listing, limit, first.next.as_ref()))
        .await
        .unwrap();

    assert!(
        first.markets.rejected.is_empty(),
        "{:?}",
        first.markets.rejected
    );
    assert!(
        second.markets.rejected.is_empty(),
        "{:?}",
        second.markets.rejected
    );
    assert_eq!(first.markets.parsed.len(), 20);
    assert_eq!(second.markets.parsed.len(), 20);
    assert_eq!(first.next.as_ref(), Some(&next));
    // Market 1 is v1 yet also lists positionIds: its tokens come from clobTokenIds.
    let v1 = &first.markets.parsed[0];
    assert_eq!(v1.protocol, ProtocolVersion::CtfV1);
    assert_eq!(v1.question, "Avalanche vs. Bruins: O/U 5.5");
    let labels: Vec<_> = v1.outcomes.iter().map(|o| o.label.as_str()).collect();
    assert_eq!(labels, ["Over", "Under"]);
    assert_eq!(
        v1.outcomes[0].token,
        "110066774339931573041294571935999700061211033532333394551237695395066853345701"
            .parse::<TokenId>()
            .unwrap()
    );
    assert_eq!(
        v1.updated_at,
        parse_gamma_time("2026-12-02T03:18:40.873709Z").unwrap()
    );
    assert_eq!(
        v1.end_date,
        Some(parse_gamma_time("2026-12-02T01:00:00Z").unwrap())
    );
    assert!(!v1.closed);
    assert_eq!(v1.closed_time, None);
    assert!(v1.tags.is_empty());
    assert_eq!(
        v1.slug.as_ref().map(|slug| slug.as_str()),
        Some("nhl-col-bos-2026-12-01-total-5pt5")
    );
    let v2 = &first.markets.parsed[1];
    assert_eq!(v2.protocol, ProtocolVersion::PmV2);
    assert_eq!(
        v2.outcomes[0].token,
        "556130219181396767843471383967949533632968986643380420020891824418885468160"
            .parse::<TokenId>()
            .unwrap()
    );
    let v2_count = first
        .markets
        .parsed
        .iter()
        .filter(|market| market.protocol == ProtocolVersion::PmV2)
        .count();
    assert_eq!(v2_count, 19);
    assert!(
        second
            .markets
            .parsed
            .iter()
            .all(|market| market.protocol == ProtocolVersion::CtfV1)
    );

    let requests = fake.requests();
    assert_eq!(requests.len(), 2, "only requests past a reset are recorded");
    for request in &requests {
        assert_eq!(request.path, "/markets/keyset");
        assert_eq!(params(request, "version"), ["v1", "v2"]);
        assert_eq!(param(request, "include_tag"), Some("true"));
        assert_eq!(param(request, "limit"), Some("20"));
        assert_eq!(param(request, "order"), Some("updatedAt"));
        assert_eq!(param(request, "ascending"), Some("false"));
        assert_eq!(param(request, "closed"), Some("false"));
        assert!(param(request, "_cb").is_some());
    }
    assert_eq!(param(&requests[1], "after_cursor"), Some(next.as_str()));
    fake.shutdown().await.unwrap();
}

#[tokio::test]
async fn gamma_listings_send_their_filters() {
    let fake = FakeGamma::spawn().await.unwrap();
    fake.set_resets(false);
    fake.on("/markets/keyset", |_| {
        ok(br#"{"markets":[],"next_cursor":null}"#)
    });
    let clock = ManualClock::new(START);
    let client = gamma_client(Arc::new(clock.clone()), &fake.origin());

    for listing in [
        GammaListing::Open,
        GammaListing::Newest(GammaOrder::CreatedAt),
        GammaListing::Newest(GammaOrder::ClosedTime),
    ] {
        let page = client
            .markets(listing, GammaLimit::MAX, None)
            .await
            .unwrap();
        assert!(page.markets.parsed.is_empty());
        assert_eq!(page.next, None);
    }

    let requests = fake.requests();
    let filters: Vec<_> = requests
        .iter()
        .map(|r| {
            (
                param(r, "closed"),
                param(r, "order"),
                param(r, "ascending"),
                param(r, "limit"),
            )
        })
        .collect();
    assert_eq!(
        filters,
        [
            (Some("false"), None, None, Some("100")),
            (Some("false"), Some("createdAt"), Some("false"), Some("100")),
            (Some("true"), Some("closedTime"), Some("false"), Some("100")),
        ]
    );
    for request in &requests {
        assert_eq!(params(request, "version"), ["v1", "v2"]);
        assert_eq!(param(request, "_cb"), Some("1796181499946"));
    }
    fake.shutdown().await.unwrap();
}

/// A one-market keyset page whose market has `fields` after its id and question.
fn gamma_page(fields: &str) -> Vec<u8> {
    format!(r#"{{"markets":[{{"id":"1","question":"Q?",{fields}}}],"next_cursor":""}}"#)
        .into_bytes()
}

#[test]
fn gamma_markets_read_both_timestamp_forms_and_reject_what_cannot_map() {
    let base = |extra: &str| {
        format!(
            r#""conditionId":"0x{c}","version":"v2","closed":true,"updatedAt":"2026-11-30T07:45:27.059086Z","outcomes":"[\"Yes\", \"No\"]","positionIds":["10","11"],{extra}"#,
            c = "01".repeat(32)
        )
    };
    let page = parse_markets(&gamma_page(&base(
        r#""slug":"","closedTime":"2026-11-30 07:45:57.452947+00","createdAt":"2026-11-30T07:00:00Z","endDate":"","tags":[{"id":"1","label":"Sports","slug":"sports"},{"slug":""},{"label":"no slug"}],"unknownField":[1,2]"#,
    )), &mut ParseNotes::default())
    .unwrap();
    assert!(
        page.markets.rejected.is_empty(),
        "{:?}",
        page.markets.rejected
    );
    assert_eq!(page.next, None, "an empty cursor is the last page");
    let market = &page.markets.parsed[0];
    assert_eq!(
        market.closed_time,
        Some(UtcMillis::from_millis(1_796_024_757_452))
    );
    assert_eq!(market.updated_at, UtcMillis::from_millis(1_796_024_727_059));
    assert_eq!(
        market.created_at,
        Some(UtcMillis::from_millis(1_796_022_000_000))
    );
    assert_eq!(market.end_date, None);
    assert_eq!(market.slug, None);
    assert!(market.closed);
    let tags: Vec<_> = market.tags.iter().map(|tag| tag.as_str()).collect();
    assert_eq!(tags, ["sports"]);
    assert_eq!(market.outcomes[1].token, "11".parse::<TokenId>().unwrap());

    for (fields, field) in [
        (base(r#""closedTime":"yesterday""#), "closedTime"),
        (
            base("").replace(r#""positionIds":["10","11"],"#, r#""positionIds":["10"],"#),
            "outcomes",
        ),
        (base("").replace(r#""v2""#, r#""v3""#), "version"),
        (
            base("").replace(r#""positionIds":["10","11"],"#, ""),
            "positionIds",
        ),
        (base("").replace(r#""v2""#, r#""v1""#), "clobTokenIds"),
        (
            base("").replace(r#""[\"Yes\", \"No\"]""#, r#""Yes, No""#),
            "outcomes",
        ),
        (
            base("").replace(
                r#""positionIds":["10","11"],"#,
                r#""positionIds":["10","x"],"#,
            ),
            "token id",
        ),
    ] {
        let fields = fields.trim_end_matches(',');
        let page = parse_markets(&gamma_page(fields), &mut ParseNotes::default()).unwrap();
        assert!(page.markets.parsed.is_empty(), "{fields}");
        assert!(
            matches!(&page.markets.rejected[0].error, RowError::Invalid { field: got, .. } if *got == field),
            "{fields}: {:?}",
            page.markets.rejected
        );
    }
    let page = parse_markets(&gamma_page(r#""version":"v2""#), &mut ParseNotes::default()).unwrap();
    assert!(matches!(page.markets.rejected[0].error, RowError::Shape(_)));
}

#[test]
fn gamma_times_parse_in_either_form() {
    let at = |text| parse_gamma_time(text).unwrap().as_millis();
    assert_eq!(at("2026-11-30T07:45:57.452947Z"), 1_796_024_757_452);
    assert_eq!(at("2026-11-30 07:45:57.452947+00"), 1_796_024_757_452);
    assert_eq!(at("2026-11-30 07:45:57+00"), 1_796_024_757_000);
    assert_eq!(at("2026-11-30 08:45:57.452+01:00"), 1_796_024_757_452);
    assert_eq!(at("2026-11-30T08:45:57+01:00"), 1_796_024_757_000);
    for text in [
        "",
        "2026-11-30",
        "2026-11-30 07:45:57",
        "2026-11-30T07:45:57",
        "now",
    ] {
        assert!(parse_gamma_time(text).is_err(), "{text:?}");
    }
}

/// Sends one GET on a fresh connection and reads until it closes; what came back, or the error.
async fn raw_get(origin: &str) -> std::io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect(origin.trim_start_matches("http://")).await?;
    stream
        .write_all(b"GET /markets/keyset HTTP/1.1\r\nhost: gamma\r\nconnection: close\r\n\r\n")
        .await?;
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await?;
    Ok(answer)
}

#[tokio::test]
async fn the_fake_gamma_resets_one_new_connection_in_two() {
    let fake = FakeGamma::spawn().await.unwrap();
    fake.on("/markets/keyset", |_| ok(br#"{"markets":[]}"#));
    let answered = |answer: &std::io::Result<Vec<u8>>| {
        answer
            .as_ref()
            .is_ok_and(|bytes| bytes.starts_with(b"HTTP/1.1 200 OK"))
    };

    let mut pattern = Vec::new();
    for _ in 0..4 {
        pattern.push(answered(&raw_get(&fake.origin()).await));
    }
    assert_eq!(pattern, [false, true, false, true]);
    assert_eq!(fake.requests().len(), 2);

    fake.set_resets(false);
    for _ in 0..2 {
        assert!(answered(&raw_get(&fake.origin()).await));
    }
    assert_eq!(fake.requests().len(), 4);
    fake.shutdown().await.unwrap();
}

// Review round 1: pagination, decimals, logs, per-page counting, the cap, Retry-After dates.

/// A positions row of token `token` with `extra` fields after the required ones.
fn position_json(token: u32, extra: &str) -> String {
    format!(
        r#"{{"proxy_wallet":"{MAKER_WALLET}","token_id":"{token}","condition_id":"0x{c}","current_size":{token}.5{extra}}}"#,
        c = "0c".repeat(32)
    )
}

/// A positions page of `rows`, continued by `next` when given.
fn positions_page(rows: &[String], next: Option<&str>) -> Vec<u8> {
    let pagination = next.map_or_else(
        || r#"{"limit":1000,"offset":0,"has_more":false,"next_cursor":null}"#.to_owned(),
        |next| format!(r#"{{"limit":1000,"offset":0,"has_more":true,"next_cursor":"{next}"}}"#),
    );
    format!(
        r#"{{"data":[{}],"pagination":{pagination}}}"#,
        rows.join(",")
    )
    .into_bytes()
}

#[test]
fn paged_listings_without_pagination_are_errors_not_finished_walks() {
    for body in [
        br#"{"data":[]}"#.as_slice(),
        br#"{"data":[],"pagination":null}"#.as_slice(),
    ] {
        assert!(
            parse_trades(body, &mut ParseNotes::default()).is_err(),
            "{}",
            String::from_utf8_lossy(body)
        );
        assert!(
            parse_positions(body, &mut ParseNotes::default()).is_err(),
            "{}",
            String::from_utf8_lossy(body)
        );
    }
}

#[test]
fn a_null_data_is_an_empty_miss() {
    let tokens = parse_tokens(br#"{"data":null}"#, &mut ParseNotes::default()).unwrap();
    assert!(tokens.parsed.is_empty() && tokens.rejected.is_empty());
    let resolutions = parse_resolutions(br#"{"data":null}"#, &mut ParseNotes::default()).unwrap();
    assert!(resolutions.parsed.is_empty());
    let trades = parse_trades(
        br#"{"data":null,"pagination":{"has_more":false,"next_cursor":null}}"#,
        &mut ParseNotes::default(),
    )
    .unwrap();
    assert!(trades.rows.parsed.is_empty());
}

#[test]
fn resolution_prices_and_payouts_must_be_decimals() {
    let row = |fields: &str| {
        format!(
            r#"{{"condition_id":"0x{c}","status":"proposed",{fields}}}"#,
            c = "5e".repeat(32)
        )
    };
    let kept = [
        row(r#""price":"69""#),
        row(r#""price":"0.5","proposed_price":1"#),
        row(r#""payouts":[1,"0","0.25",-0.5]"#),
        row(r#""price":"1e18""#),
    ];
    let refused = [
        row(r#""price":"pending""#),
        row(r#""payouts":["unknown"]"#),
        row(r#""proposed_price":"""#),
        row(r#""price":"-""#),
        row(r#""price":"1.""#),
        row(r#""price":".5""#),
        row(r#""price":" 1""#),
        row(r#""price":true"#),
    ];
    let body = format!(r#"{{"data":[{},{}]}}"#, kept.join(","), refused.join(","));
    let rows = parse_resolutions(body.as_bytes(), &mut ParseNotes::default()).unwrap();
    assert_eq!(rows.parsed.len(), kept.len(), "{:?}", rows.rejected);
    let indices: Vec<_> = rows
        .rejected
        .iter()
        .map(|rejected| rejected.index)
        .collect();
    assert_eq!(
        indices,
        (kept.len()..kept.len() + refused.len()).collect::<Vec<_>>()
    );
    assert_eq!(
        rows.parsed[0].price.as_ref().map(|p| p.as_str()),
        Some("69")
    );
}

#[tokio::test]
async fn rejected_rows_are_numbered_across_the_pages_of_a_walk() {
    let bad = r#","outcome_index":"x""#;
    let first = positions_page(&[position_json(1, ""), position_json(2, bad)], Some("c1"));
    let second = positions_page(&[position_json(3, bad), position_json(4, "")], None);
    let fake = FakeDataApi::spawn().await.unwrap();
    fake.on("/v2/positions", move |request| {
        match param(request, "cursor") {
            None => ok(&first),
            Some(_) => ok(&second),
        }
    });
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(START));
    let client = data_client(Arc::clone(&clock), &fake.origin(), budget(clock));

    let walk = client
        .positions(
            &PositionsQuery::Open(MAKER_WALLET.parse().unwrap()),
            None,
            NonZeroU32::new(5).unwrap(),
        )
        .await
        .unwrap();

    let tokens: Vec<_> = walk
        .rows
        .parsed
        .iter()
        .map(|row| row.token.to_string())
        .collect();
    assert_eq!(tokens, ["1", "4"]);
    let indices: Vec<_> = walk
        .rows
        .rejected
        .iter()
        .map(|rejected| rejected.index)
        .collect();
    assert_eq!(indices, [1, 2]);
    assert_eq!(walk.next, None);
    fake.shutdown().await.unwrap();
}

#[tokio::test]
async fn the_cap_returns_exactly_the_rows_of_its_pages_and_resume_continues() {
    let page = |from: u32, count: u32, next: Option<&str>| {
        let rows: Vec<_> = (from..from + count)
            .map(|token| position_json(token, ""))
            .collect();
        positions_page(&rows, next)
    };
    let (first, second, third) = (
        page(0, 1_000, Some("c1")),
        page(1_000, 1_000, Some("c2")),
        page(2_000, 7, None),
    );
    let fake = FakeDataApi::spawn().await.unwrap();
    fake.on("/v2/positions", move |request| {
        match param(request, "cursor") {
            None => ok(&first),
            Some("c1") => ok(&second),
            Some("c2") => ok(&third),
            Some(_) => throttled(400, None),
        }
    });
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(START));
    let client = data_client(Arc::clone(&clock), &fake.origin(), budget(clock));
    let query = PositionsQuery::Open(MAKER_WALLET.parse().unwrap());
    let tokens = |rows: &[polyzing_sources::data_api::types::PositionRow]| -> Vec<String> {
        rows.iter().map(|row| row.token.to_string()).collect()
    };
    let expected =
        |from: u32, to: u32| -> Vec<String> { (from..to).map(|t| t.to_string()).collect() };

    let capped = client
        .positions(&query, None, NonZeroU32::new(2).unwrap())
        .await
        .unwrap();
    assert_eq!(tokens(&capped.rows.parsed), expected(0, 2_000));
    assert_eq!(capped.next.as_ref().map(DataCursor::as_str), Some("c2"));
    assert_eq!(capped.rows.parsed[1_999].size.value, shares(1_999_500_000));

    let rest = client
        .positions(&query, capped.next.as_ref(), NonZeroU32::new(2).unwrap())
        .await
        .unwrap();
    assert_eq!(tokens(&rest.rows.parsed), expected(2_000, 2_007));
    assert_eq!(rest.next, None);
    assert_eq!(fake.requests().len(), 3);
    fake.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_retry_after_date_is_waited_until() {
    let fake = FakeDataApi::spawn().await.unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&calls);
    fake.on("/v2/status", move |_| {
        if counted.fetch_add(1, Ordering::SeqCst) == 0 {
            // START is 2026-12-02T03:18:19.946Z: this is 4.054 s later.
            throttled(429, Some("Wed, 02 Dec 2026 03:18:24 GMT"))
        } else {
            ok(br#"{"data":{"age_seconds":1,"serving":{"lag_seconds":0}}}"#)
        }
    });
    let clock = RecordingClock::new();
    let shared: Arc<dyn Clock> = Arc::new(clock.clone());
    let client = data_client(Arc::clone(&shared), &fake.origin(), budget(shared));
    let task = tokio::spawn(async move { client.status().await });

    let wait = bounded(clock.throttle_waits(1)).await[0];
    assert!(
        (Duration::from_millis(4_054)..=Duration::from_millis(5_054)).contains(&wait),
        "{wait:?}"
    );
    clock.inner.advance(wait);
    bounded(task).await.unwrap().unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    fake.shutdown().await.unwrap();
}

/// Fails the test after 10 real seconds instead of hanging until the harness gives up.
#[cfg(test)]
async fn bounded<T>(work: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(10), work)
        .await
        .expect("the client never reached the expected wait")
}

/// Counters and log lines recorded on this thread while `work` runs on a current-thread runtime.
#[cfg(test)]
fn observed<T>(work: impl Future<Output = T>) -> (T, capture::Seen) {
    capture::keep_callsites_open();
    let seen = capture::Seen::default();
    let recorder = capture::Recorder(seen.clone());
    let subscriber = capture::Logs(seen.clone());
    let done = tracing::subscriber::with_default(subscriber, || {
        metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(work)
        })
    });
    (done, seen)
}

#[test]
fn rejections_are_counted_per_page_and_logged_without_values() {
    let secret = r#","outcome_index":"SECRET-VALUE""#;
    let first = positions_page(
        &[position_json(1, ""), position_json(2, secret)],
        Some("c1"),
    );
    let (result, seen) = observed(async move {
        let fake = FakeDataApi::spawn().await.unwrap();
        fake.on("/v2/positions", move |request| {
            match param(request, "cursor") {
                None => ok(&first),
                Some(_) => throttled(500, None),
            }
        });
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(START));
        let client = data_client(Arc::clone(&clock), &fake.origin(), budget(clock));
        let walk = client
            .positions(
                &PositionsQuery::Open(MAKER_WALLET.parse().unwrap()),
                None,
                NonZeroU32::new(3).unwrap(),
            )
            .await;
        fake.shutdown().await.unwrap();
        walk
    });

    assert!(
        matches!(result, Err(ApiError::Status { status: 500, .. })),
        "{result:?}"
    );
    assert_eq!(
        seen.counter("api_rows_rejected_total", &[("route", "positions")]),
        1,
        "page 1's rejection counts though page 2 failed"
    );
    let logs = seen.logs();
    assert!(
        logs.iter()
            .any(|line| line.contains("route=\"positions\"") && line.contains("index=1")),
        "{logs:?}"
    );
    assert!(
        logs.iter().all(|line| !line.contains("SECRET-VALUE")),
        "{logs:?}"
    );
}

#[cfg(test)]
mod capture {
    //! A metrics recorder and a tracing subscriber that keep what one thread records.

    use std::collections::BTreeMap;
    use std::fmt::{self, Write as _};
    use std::sync::{Arc, Mutex, OnceLock};

    use metrics::{
        Counter, CounterFn, Gauge, Histogram, Key, KeyName, Metadata, SharedString, Unit,
    };
    use tracing::field::{Field, Visit};
    use tracing::span::{Attributes, Id, Record};
    use tracing::subscriber::{Interest, NoSubscriber};
    use tracing::{Dispatch, Event, Subscriber};

    /// Tracing caches each callsite's interest from the dispatchers alive when it registers. Tests
    /// run on many threads: a callsite first reached on a thread without a subscriber, while
    /// another thread installs one, can cache "never" and hide its events from every later
    /// subscriber. A dispatcher that lives for the whole run and answers "sometimes" keeps every
    /// callsite asking the current thread's subscriber.
    pub(super) fn keep_callsites_open() {
        static OPEN: OnceLock<Dispatch> = OnceLock::new();
        OPEN.get_or_init(|| Dispatch::new(Sometimes));
        tracing::callsite::rebuild_interest_cache();
    }

    struct Sometimes;

    impl Subscriber for Sometimes {
        fn register_callsite(&self, _: &'static tracing::Metadata<'static>) -> Interest {
            Interest::sometimes()
        }

        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            NoSubscriber::new().enabled(metadata)
        }

        fn new_span(&self, _: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }

        fn record(&self, _: &Id, _: &Record<'_>) {}

        fn record_follows_from(&self, _: &Id, _: &Id) {}

        fn event(&self, _: &Event<'_>) {}

        fn enter(&self, _: &Id) {}

        fn exit(&self, _: &Id) {}
    }

    #[derive(Clone, Debug, Default)]
    pub(super) struct Seen {
        counters: Arc<Mutex<BTreeMap<String, u64>>>,
        logs: Arc<Mutex<Vec<String>>>,
    }

    impl Seen {
        /// The counter `name` with exactly `labels`, zero when never incremented.
        pub(super) fn counter(&self, name: &str, labels: &[(&str, &str)]) -> u64 {
            let key = render(
                name,
                labels.iter().map(|(k, v)| (k.to_string(), v.to_string())),
            );
            self.counters
                .lock()
                .unwrap()
                .get(&key)
                .copied()
                .unwrap_or(0)
        }

        /// Each counter whose rendered key starts with `prefix`: the rest of its key and its count.
        pub(super) fn counters_with_prefix(&self, prefix: &str) -> Vec<(String, u64)> {
            self.counters
                .lock()
                .unwrap()
                .iter()
                .filter_map(|(key, count)| Some((key.strip_prefix(prefix)?.to_owned(), *count)))
                .collect()
        }

        pub(super) fn logs(&self) -> Vec<String> {
            self.logs.lock().unwrap().clone()
        }
    }

    fn render(name: &str, labels: impl Iterator<Item = (String, String)>) -> String {
        let mut labels: Vec<_> = labels.collect();
        labels.sort();
        format!("{name}{labels:?}")
    }

    pub(super) struct Recorder(pub(super) Seen);

    struct Cell {
        key: String,
        seen: Seen,
    }

    impl CounterFn for Cell {
        fn increment(&self, value: u64) {
            *self
                .seen
                .counters
                .lock()
                .unwrap()
                .entry(self.key.clone())
                .or_default() += value;
        }

        fn absolute(&self, value: u64) {
            self.seen
                .counters
                .lock()
                .unwrap()
                .insert(self.key.clone(), value);
        }
    }

    impl metrics::Recorder for Recorder {
        fn describe_counter(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
        fn describe_gauge(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
        fn describe_histogram(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

        fn register_counter(&self, key: &Key, _: &Metadata<'_>) -> Counter {
            let labels = key
                .labels()
                .map(|label| (label.key().to_owned(), label.value().to_owned()));
            Counter::from_arc(Arc::new(Cell {
                key: render(key.name(), labels),
                seen: self.0.clone(),
            }))
        }

        fn register_gauge(&self, _: &Key, _: &Metadata<'_>) -> Gauge {
            Gauge::noop()
        }

        fn register_histogram(&self, _: &Key, _: &Metadata<'_>) -> Histogram {
            Histogram::noop()
        }
    }

    pub(super) struct Logs(pub(super) Seen);

    struct Line(String);

    impl Visit for Line {
        fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
            let _ = write!(self.0, "{}={value:?} ", field.name());
        }
    }

    impl Subscriber for Logs {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }

        fn record(&self, _: &Id, _: &Record<'_>) {}

        fn record_follows_from(&self, _: &Id, _: &Id) {}

        fn event(&self, event: &Event<'_>) {
            let mut line = Line(String::new());
            event.record(&mut line);
            self.0.logs.lock().unwrap().push(line.0);
        }

        fn enter(&self, _: &Id) {}

        fn exit(&self, _: &Id) {}
    }
}

#[tokio::test]
async fn throttled_waits_carry_up_to_a_second_of_jitter() {
    let fake = FakeDataApi::spawn().await.unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&calls);
    let retries = usize::try_from(MAX_THROTTLE_RETRIES).unwrap();
    fake.on("/v2/status", move |_| {
        if counted.fetch_add(1, Ordering::SeqCst) < retries {
            throttled(429, Some("2"))
        } else {
            ok(br#"{"data":{"age_seconds":1,"serving":{"lag_seconds":0}}}"#)
        }
    });
    let clock = RecordingClock::new();
    let shared: Arc<dyn Clock> = Arc::new(clock.clone());
    let client = data_client(Arc::clone(&shared), &fake.origin(), budget(shared));
    let task = tokio::spawn(async move { client.status().await });

    let mut jitters = Vec::new();
    for count in 1..=retries {
        let wait = bounded(clock.throttle_waits(count)).await[count - 1];
        let jitter = wait.checked_sub(Duration::from_secs(2)).unwrap();
        assert!(jitter <= Duration::from_secs(1), "{wait:?}");
        jitters.push(jitter);
        clock.inner.advance(wait);
    }
    bounded(task).await.unwrap().unwrap();
    // Each jitter is drawn from 1,001 whole milliseconds: all zero is a one-in-a-billion draw.
    assert!(
        jitters.iter().any(|jitter| !jitter.is_zero()),
        "{jitters:?}"
    );
    fake.shutdown().await.unwrap();
}

#[test]
fn every_recorded_fixture_parses_without_unknown_fields_or_rejected_rows() {
    let root =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../polyzing-testkit/fixtures");
    let mut checked = Vec::new();
    let mut unclassified = Vec::new();
    let mut unscanned = Vec::new();
    for dir in ["data_api", "gamma"] {
        let mut paths: Vec<_> = std::fs::read_dir(root.join(dir))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        paths.sort();
        for path in paths {
            let name = path.file_name().unwrap().to_str().unwrap().to_owned();
            let body = std::fs::read(&path).unwrap();
            let mut notes = ParseNotes::default();
            let (rows, rejected) = match name.as_str() {
                // `/v2/positions/combos` is not a route of this client.
                "v2_positions_combos_combo_holder.json" => continue,
                name if name.starts_with("v2_trades_") => (
                    "data",
                    parse_trades(&body, &mut notes).unwrap().rows.rejected,
                ),
                name if name.starts_with("v2_positions_open_") => (
                    "data",
                    parse_positions(&body, &mut notes).unwrap().rows.rejected,
                ),
                name if name.starts_with("v2_tokens_") => {
                    ("data", parse_tokens(&body, &mut notes).unwrap().rejected)
                }
                name if name.starts_with("v2_resolutions_") => (
                    "data",
                    parse_resolutions(&body, &mut notes).unwrap().rejected,
                ),
                name if name.starts_with("v2_status") => {
                    parse_status(&body, &mut notes).unwrap();
                    ("data", Vec::new())
                }
                name if name.starts_with("markets_keyset_") => (
                    "markets",
                    parse_markets(&body, &mut notes).unwrap().markets.rejected,
                ),
                other => {
                    unclassified.push(format!("{dir}/{other}"));
                    continue;
                }
            };
            let unknown: Vec<_> = notes.unknown_fields().collect();
            assert!(
                unknown.is_empty(),
                "{dir}/{name} has fields no parser knows: {unknown:?}"
            );
            assert!(
                rejected.is_empty(),
                "{dir}/{name} has rejected rows: {rejected:?}"
            );
            unscanned.extend(nested_objects(&body, rows).into_iter().filter(|field| {
                !SCANNED_NESTED.contains(&field.as_str())
                    && !UNSCANNED_NESTED.contains(&field.as_str())
            }));
            checked.push(name);
        }
    }
    assert!(
        unclassified.is_empty(),
        "no parser is named for {unclassified:?}"
    );
    assert!(
        unscanned.is_empty(),
        "rows hold objects whose fields nothing checks: {unscanned:?}"
    );
    assert_eq!(checked.len(), 10, "{checked:?}");
}

/// Row fields holding objects whose own fields the parsers scan.
const SCANNED_NESTED: &[&str] = &["tags"];

/// Row fields holding objects the parsers neither read nor scan, so a new field inside them goes
/// unnoticed: Gamma's market `events`, `feeSchedule` and `cryptoMarketConfig`.
const UNSCANNED_NESTED: &[&str] = &["cryptoMarketConfig", "events", "feeSchedule"];

/// The fields of the rows under `rows` that hold an object or an array of objects.
#[cfg(test)]
fn nested_objects(body: &[u8], rows: &str) -> std::collections::BTreeSet<String> {
    let value: serde_json::Value = serde_json::from_slice(body).unwrap();
    let rows = value[rows].as_array().cloned().unwrap_or_default();
    rows.iter()
        .filter_map(serde_json::Value::as_object)
        .flat_map(|row| row.iter())
        .filter(|(_, field)| {
            field.is_object()
                || field
                    .as_array()
                    .is_some_and(|items| items.iter().any(serde_json::Value::is_object))
        })
        .map(|(name, _)| name.clone())
        .collect()
}

#[test]
fn nested_and_rejected_objects_note_their_unknown_fields() {
    let market = |extra: &str| {
        format!(
            r#""conditionId":"0x{c}","version":"v1","closed":false,"updatedAt":"2026-11-30T07:45:27Z","outcomes":"[\"Yes\", \"No\"]","clobTokenIds":"[\"10\", \"11\"]"{extra}"#,
            c = "01".repeat(32)
        )
    };
    // A renamed required field rejects the row, and its new name is still noted.
    let mut notes = ParseNotes::default();
    let renamed = market("").replace("conditionId", "conditionHash");
    let page = parse_markets(&gamma_page(&renamed), &mut notes).unwrap();
    assert_eq!(page.markets.rejected.len(), 1);
    assert_eq!(
        notes.unknown_fields().collect::<Vec<_>>(),
        ["conditionHash"]
    );

    let mut notes = ParseNotes::default();
    let renamed = String::from_utf8(trade_page(&[r#""size":1,"price":0.5"#]))
        .unwrap()
        .replace("proxy_wallet", "proxyWallet");
    let page = parse_trades(renamed.as_bytes(), &mut notes).unwrap();
    assert_eq!(page.rows.rejected.len(), 1);
    assert_eq!(notes.unknown_fields().collect::<Vec<_>>(), ["proxyWallet"]);

    let mut notes = ParseNotes::default();
    let page = parse_markets(
        &gamma_page(&market(
            r#","tags":[{"id":"1","slug":"crypto","brandNewTagField":true}]"#,
        )),
        &mut notes,
    )
    .unwrap();
    assert_eq!(page.markets.parsed[0].tags.len(), 1);
    assert_eq!(
        notes.unknown_fields().collect::<Vec<_>>(),
        ["tags.brandNewTagField"]
    );
}

#[test]
fn unknown_fields_are_noted_by_name_at_every_level() {
    let mut notes = ParseNotes::default();
    let body = format!(
        r#"{{"data":[{}],"pagination":{{"has_more":false,"total":3}},"meta":{{}}}}"#,
        position_json(1, r#","brand_new":"SECRET","x y":1"#)
    );
    let page = parse_positions(body.as_bytes(), &mut notes).unwrap();
    assert_eq!(page.rows.parsed.len(), 1);
    assert_eq!(
        notes.unknown_fields().collect::<Vec<_>>(),
        [
            OTHER_FIELD,
            "brand_new",
            "envelope.meta",
            "pagination.total"
        ]
    );

    let mut notes = ParseNotes::default();
    parse_status(
        br#"{"data":{"age_seconds":1,"serving":{"lag_seconds":0,"block":7},"node":"a"},"v":1}"#,
        &mut notes,
    )
    .unwrap();
    assert_eq!(
        notes.unknown_fields().collect::<Vec<_>>(),
        ["data.node", "data.serving.block", "envelope.v"]
    );

    let mut notes = ParseNotes::default();
    let market = format!(
        r#""conditionId":"0x{c}","version":"v1","closed":false,"updatedAt":"2026-11-30T07:45:27Z","outcomes":"[\"Yes\", \"No\"]","clobTokenIds":"[\"10\", \"11\"]","shinyNewField":true"#,
        c = "01".repeat(32)
    );
    let page = parse_markets(&gamma_page(&market), &mut notes).unwrap();
    assert_eq!(page.markets.parsed.len(), 1, "{:?}", page.markets.rejected);
    assert_eq!(
        notes.unknown_fields().collect::<Vec<_>>(),
        ["shinyNewField"]
    );
}

#[test]
fn one_response_notes_a_bounded_number_of_unknown_names() {
    let extra: String = (0..MAX_UNKNOWN_PER_RESPONSE + 10)
        .map(|n| format!(r#","new_{n:03}":1"#))
        .collect();
    let rows = [position_json(1, &extra), position_json(2, &extra)];
    let mut notes = ParseNotes::default();
    parse_positions(&positions_page(&rows, None), &mut notes).unwrap();
    let noted: Vec<_> = notes.unknown_fields().collect();
    assert_eq!(noted.len(), MAX_UNKNOWN_PER_RESPONSE + 1, "{noted:?}");
    assert_eq!(noted[0], OTHER_FIELD);
    assert_eq!(noted[1], "new_000");
}

#[test]
fn clients_share_one_bound_on_unknown_field_labels() {
    let names_per_call = 30;
    let calls = MAX_SEEN_FIELDS.div_ceil(names_per_call);
    let ((), seen) = observed(async move {
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(START));
        let batch = TokenBatch::new([TokenId::from_be_bytes([1; 32])]).unwrap();
        // Two clients, as when a client is recreated, each sent names the other never sees.
        for prefix in ["a", "b"] {
            let fake = FakeDataApi::spawn().await.unwrap();
            let served = Arc::new(AtomicUsize::new(0));
            fake.on("/v2/tokens", move |_| {
                let call = served.fetch_add(1, Ordering::SeqCst) % calls;
                let fields: String = (call * names_per_call..(call + 1) * names_per_call)
                    .map(|n| format!(r#","{prefix}{n:03}":"SECRET""#))
                    .collect();
                ok(format!(
                    r#"{{"data":[{{"token_id":"1","condition_id":"0x{c}","module":"binary"{fields}}}]}}"#,
                    c = "0c".repeat(32)
                )
                .as_bytes())
            });
            let client = data_client(
                Arc::clone(&clock),
                &fake.origin(),
                budget(Arc::clone(&clock)),
            );
            // Every response once, then the first again.
            for _ in 0..=calls {
                let rows = client.tokens(&batch).await.unwrap();
                assert_eq!(rows.parsed.len(), 1);
            }
            fake.shutdown().await.unwrap();
        }
    });

    // Other tests in this process may hold labels of the shared bound too, so these bound the
    // labels from above rather than name them.
    let counted = seen
        .counters_with_prefix(r#"api_unknown_fields_total[("endpoint", "tokens"), ("field", ""#);
    let total: u64 = counted.iter().map(|(_, count)| count).sum();
    let names = 2 * calls * names_per_call;
    let repeats = 2 * names_per_call;
    assert_eq!(
        total,
        u64::try_from(names + repeats).unwrap(),
        "once per response"
    );
    let labelled: Vec<_> = counted
        .iter()
        .filter(|(label, _)| label.as_str() != format!(r#"{OTHER_FIELD}")]"#))
        .collect();
    assert!(
        labelled.len() <= MAX_SEEN_FIELDS,
        "{} labels between two clients",
        labelled.len()
    );
    assert!(
        labelled
            .iter()
            .filter(|(label, _)| label.starts_with("a00") || label.starts_with("b00"))
            .all(|(_, count)| *count == 2),
        "a labelled name keeps its label on the repeat: {labelled:?}"
    );
    let logs = seen.logs();
    let first_sightings = logs
        .iter()
        .filter(|line| line.contains("does not know"))
        .count();
    assert_eq!(first_sightings, labelled.len() + 1, "{logs:?}");
    assert!(logs.iter().all(|line| !line.contains("SECRET")), "{logs:?}");
}

#[test]
fn invalid_slugs_and_tags_are_counted_as_dropped() {
    let bad_slug = format!(
        r#"{{"data":[{}],"pagination":{{"has_more":false}}}}"#,
        position_json(1, r#","slug":"Not A Slug!""#)
    );
    let ((), seen) = observed(async move {
        let fake = FakeDataApi::spawn().await.unwrap();
        fake.on("/v2/positions", move |_| ok(bad_slug.as_bytes()));
        let gamma = FakeGamma::spawn().await.unwrap();
        gamma.set_resets(false);
        let tagged = gamma_page(&format!(
            r#""conditionId":"0x{c}","version":"v1","closed":false,"updatedAt":"2026-11-30T07:45:27Z","outcomes":"[\"Yes\", \"No\"]","clobTokenIds":"[\"10\", \"11\"]","slug":"","tags":[{{"slug":"crypto"}},{{"slug":""}},{{"id":"7"}}]"#,
            c = "01".repeat(32)
        ));
        gamma.on("/markets/keyset", move |_| ok(&tagged));
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(START));
        let data = data_client(
            Arc::clone(&clock),
            &fake.origin(),
            budget(Arc::clone(&clock)),
        );
        let walk = data
            .positions(
                &PositionsQuery::Open(MAKER_WALLET.parse().unwrap()),
                None,
                NonZeroU32::new(1).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(walk.rows.parsed[0].slug, None);
        let markets = gamma_client(clock, &gamma.origin())
            .markets(GammaListing::Open, GammaLimit::MAX, None)
            .await
            .unwrap();
        assert_eq!(markets.markets.parsed[0].tags.len(), 1);
        assert_eq!(markets.markets.parsed[0].slug, None);
        fake.shutdown().await.unwrap();
        gamma.shutdown().await.unwrap();
    });

    let dropped = |endpoint: &str, field: &str| {
        seen.counter(
            "api_values_dropped_total",
            &[("endpoint", endpoint), ("field", field)],
        )
    };
    assert_eq!(dropped("positions", "slug"), 1);
    assert_eq!(dropped("gamma_markets", "tags.slug"), 2);
    assert_eq!(
        dropped("gamma_markets", "slug"),
        0,
        "an empty slug is missing, not invalid"
    );
}

#[test]
fn a_response_that_fails_to_parse_still_reports_its_unknown_fields() {
    let ((), seen) = observed(async move {
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(START));
        let fake = FakeDataApi::spawn().await.unwrap();
        fake.on("/v2/status", |_| {
            ok(br#"{"data":{"age_seconds":1,"serving":{"lagSeconds":0}}}"#)
        });
        let data = data_client(
            Arc::clone(&clock),
            &fake.origin(),
            budget(Arc::clone(&clock)),
        );
        let failed = data.status().await;
        assert!(matches!(failed, Err(ApiError::Parse(_))), "{failed:?}");
        fake.shutdown().await.unwrap();

        let gamma = FakeGamma::spawn().await.unwrap();
        gamma.set_resets(false);
        gamma.on("/markets/keyset", |_| ok(br#"{"markets":7,"pageInfo":{}}"#));
        let failed = gamma_client(clock, &gamma.origin())
            .markets(GammaListing::Open, GammaLimit::MAX, None)
            .await;
        assert!(matches!(failed, Err(ApiError::Parse(_))), "{failed:?}");
        gamma.shutdown().await.unwrap();
    });

    // The label is the name, or the overflow label when other tests filled the shared bound.
    for (endpoint, name) in [
        ("status", "data.serving.lagSeconds"),
        ("gamma_markets", "envelope.pageInfo"),
    ] {
        let counted = seen.counters_with_prefix(&format!(
            r#"api_unknown_fields_total[("endpoint", "{endpoint}"), ("field", ""#
        ));
        let labels: Vec<_> = counted.iter().map(|(label, _)| label.as_str()).collect();
        assert!(
            labels == [format!(r#"{name}")]"#)] || labels == [format!(r#"{OTHER_FIELD}")]"#)],
            "{endpoint}: {counted:?}"
        );
        assert_eq!(counted[0].1, 1, "{endpoint}");
    }
}

#[test]
fn a_rejected_markets_tags_are_still_scanned() {
    let mut notes = ParseNotes::default();
    let market = format!(
        r#""conditionId":"0x{c}","version":"v9","closed":false,"updatedAt":"2026-11-30T07:45:27Z","tags":[{{"newField":1}}]"#,
        c = "01".repeat(32)
    );
    let page = parse_markets(&gamma_page(&market), &mut notes).unwrap();
    assert!(
        matches!(
            page.markets.rejected[..],
            [RejectedRow {
                error: RowError::Invalid {
                    field: "version",
                    ..
                },
                ..
            }]
        ),
        "{:?}",
        page.markets.rejected
    );
    assert_eq!(
        notes.unknown_fields().collect::<Vec<_>>(),
        ["tags.newField"]
    );
}
