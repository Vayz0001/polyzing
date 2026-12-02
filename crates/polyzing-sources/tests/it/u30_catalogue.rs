//! U30 (milestone 2): the catalogue and the token resolver: restart overlap, the 2 s bound,
//! negative caching, combos, known tokens, no calls without demand.

use std::future::Future;
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::future::BoxFuture;
use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::enrich::EnrichHook;
use polyzing_core::event::connector::{ConnectorEvent, ConnectorEventIn};
use polyzing_core::event::envelope::{Envelope, Finality, SchemaVersion, SourceRef};
use polyzing_core::event::fact::FactKey;
use polyzing_core::event::kinds::{EventKind, MarketLink, MarketRef};
use polyzing_core::ids::{ConditionId, EventId, ProtocolVersion, TokenId};
use polyzing_core::seams::{
    EngineStopped, FactSink, FactsItem, GammaOrder, MarketQuery, MarketSearchError, MarketSlug,
    OutcomeHit, SourceCursor, stop_signal,
};
use polyzing_core::severity::Scope;
use polyzing_net::budget::{Budget, DATA_API, DATA_API_POSITIONS, DATA_API_TRADES, GAMMA_MARKETS};
use polyzing_net::http::{ClientKind, HttpClient};
use polyzing_sources::clob::MarketHint;
use polyzing_sources::data_api::MarketResolver;
use polyzing_sources::data_api::client::DataApiClient;
use polyzing_sources::data_api::tokens::{ResolverStats, TokenResolver};
use polyzing_sources::gamma::catalogue::{Catalogue, CatalogueListener};
use polyzing_sources::gamma::client::GammaClient;
use polyzing_store::batch::{Batch, BatchCommitter, BatchItem, BatchLane};
use polyzing_store::markets::{CatalogueMarket, MarketStore};
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::fake_data_api::{FakeDataApi, Reply, Request};
use polyzing_testkit::fake_gamma::FakeGamma;
use polyzing_testkit::tempdir::TempDir;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::watch;
use url::Url;

const START: UtcMillis = UtcMillis::from_millis(1_796_181_499_946);
const GAMMA_P1: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../polyzing-testkit/fixtures/gamma/markets_keyset_updated_p1.json"
));
const EMPTY_PAGE: &[u8] = br#"{"markets":[],"next_cursor":null}"#;

fn ms(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

fn ok(body: &[u8]) -> Reply {
    Reply::Body {
        status: 200,
        headers: Vec::new(),
        body: body.to_vec(),
    }
}

fn param<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    request
        .query
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

/// A token whose top byte is `module` and whose last byte is `n`: module 1 reads as a V2
/// binary id, 3 as a combo, 0x9a as a CTF id.
fn token(module: u8, n: u8) -> TokenId {
    let mut bytes = [0_u8; 32];
    bytes[0] = module;
    bytes[30] = 0x77;
    bytes[31] = n;
    TokenId::from_be_bytes(bytes)
}

fn condition(n: u8) -> ConditionId {
    ConditionId::from_bytes([n; 32])
}

#[cfg(test)]
fn iso(at: UtcMillis) -> String {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(at.as_millis()) * 1_000_000)
        .unwrap()
        .format(&Rfc3339)
        .unwrap()
}

/// The `/v2/tokens` row of `token`, outcome Yes of market `market`.
fn token_row(token: TokenId, market: u8) -> Value {
    json!({
        "token_id": token.to_string(),
        "condition_id": condition(market).to_string(),
        "module": if token.as_be_bytes()[0] == 1 { "binary" } else { "v1_ctf" },
        "outcome": "Yes",
        "outcome_index": 0,
        "title": format!("Data API market {market}?"),
        "market_slug": format!("data-api-market-{market}"),
    })
}

/// A v1 Gamma market `n`, created and updated at the given times.
fn gamma_market(n: u8, created: UtcMillis, updated: UtcMillis) -> Value {
    let tokens = [
        token(0x9a, n.wrapping_mul(2)),
        token(0x9a, n.wrapping_mul(2).wrapping_add(1)),
    ]
    .map(|token| token.to_string());
    json!({
        "id": n.to_string(),
        "question": format!("Gamma market {n}?"),
        "conditionId": condition(n).to_string(),
        "version": "v1",
        "closed": false,
        "createdAt": iso(created),
        "updatedAt": iso(updated),
        "slug": format!("gamma-market-{n}"),
        "outcomes": "[\"Yes\",\"No\"]",
        "clobTokenIds": serde_json::to_string(&tokens).unwrap_or_default(),
        "tags": [{"id": "2", "slug": "politics", "label": "Politics"}],
    })
}

fn page(markets: Vec<Value>) -> Vec<u8> {
    serde_json::to_vec(&json!({"markets": markets, "next_cursor": null})).unwrap_or_default()
}

/// What a listing request asks for: the `order` parameter, or `open` for the sync walk.
fn listing(request: &Request) -> String {
    param(request, "order").unwrap_or("open").to_owned()
}

/// A facts lane that commits each cursor as the engine would once the facts before it are
/// committed, and keeps every item, in order.
#[derive(Debug)]
struct Lane {
    store: Arc<SqliteStore>,
    items: watch::Sender<Vec<FactsItem>>,
}

impl Lane {
    fn new(store: Arc<SqliteStore>) -> Arc<Self> {
        Arc::new(Self {
            store,
            items: watch::channel(Vec::new()).0,
        })
    }

    fn fact_keys(&self) -> Vec<FactKey> {
        self.items
            .borrow()
            .iter()
            .filter_map(|item| match item {
                FactsItem::Fact(envelope) => Some(envelope.fact_key.clone()),
                _ => None,
            })
            .collect()
    }

    fn watermarks(&self) -> Vec<(GammaOrder, UtcMillis)> {
        self.items
            .borrow()
            .iter()
            .filter_map(|item| match item {
                FactsItem::Cursor(SourceCursor::GammaWatermark { order, newest }) => {
                    Some((*order, *newest))
                }
                _ => None,
            })
            .collect()
    }
}

impl FactSink for Lane {
    fn send(&self, item: FactsItem) -> BoxFuture<'_, Result<(), EngineStopped>> {
        Box::pin(async move {
            if let FactsItem::Cursor(cursor) = &item {
                let batch = Batch {
                    items: vec![BatchItem::SourceCursor(*cursor)],
                    lane: BatchLane::Facts,
                };
                self.store
                    .commit_batch(batch)
                    .await
                    .map_err(|_| EngineStopped)?;
            }
            self.items.send_modify(|items| items.push(item));
            Ok(())
        })
    }
}

/// Lists every market `createdAt` hands it, as lifecycle confirms new markets.
#[derive(Debug, Default)]
struct Listings {
    handed: Mutex<Vec<(GammaOrder, ConditionId)>>,
}

impl CatalogueListener for Listings {
    fn facts<'a>(
        &'a self,
        order: GammaOrder,
        markets: &'a [CatalogueMarket],
    ) -> BoxFuture<'a, Vec<FactsItem>> {
        Box::pin(async move {
            let mut handed = self
                .handed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            handed.extend(markets.iter().map(|market| (order, market.condition_id)));
            if order != GammaOrder::CreatedAt {
                return Vec::new();
            }
            markets
                .iter()
                .map(|market| {
                    FactsItem::Fact(Box::new(Envelope {
                        schema: SchemaVersion::V1,
                        id: EventId::new(START),
                        fact_key: FactKey::market_listed(market.condition_id),
                        revision: 0,
                        scope: Scope::Public,
                        source: SourceRef::Gamma,
                        occurred_at: market.updated_at,
                        observed_at: market.updated_at,
                        finality: Finality::NotApplicable,
                        delayed: false,
                        kind: EventKind::MarketListed(MarketRef {
                            condition_id: market.condition_id,
                            question: market.question.clone(),
                            outcome: None,
                            tags: market.tags.clone(),
                            end_date: market.end_date,
                            protocol: market.protocol,
                        }),
                    }))
                })
                .collect()
        })
    }
}

/// A store, fakes of both APIs and a clock that moves only when told.
struct World {
    clock: ManualClock,
    shared: Arc<dyn Clock>,
    _dir: TempDir,
    path: PathBuf,
    store: Arc<SqliteStore>,
    data: FakeDataApi,
    gamma: FakeGamma,
    budget: Arc<Budget>,
}

#[cfg(test)]
impl World {
    async fn new() -> Self {
        let clock = ManualClock::new(START);
        let shared: Arc<dyn Clock> = Arc::new(clock.clone());
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("polyzing.db");
        let store = Arc::new(SqliteStore::open(&path, Arc::clone(&shared)).await.unwrap());
        let gamma = FakeGamma::spawn().await.unwrap();
        gamma.set_resets(false);
        let families = [DATA_API, DATA_API_TRADES, DATA_API_POSITIONS, GAMMA_MARKETS];
        let budget = Arc::new(Budget::new(Arc::clone(&shared), families).unwrap());
        Self {
            clock,
            shared,
            _dir: dir,
            path,
            store,
            data: FakeDataApi::spawn().await.unwrap(),
            gamma,
            budget,
        }
    }

    /// Closes the store and opens it again, as a restart would.
    async fn restart(&mut self) {
        self.store.close().await.unwrap();
        self.store = Arc::new(
            SqliteStore::open(&self.path, Arc::clone(&self.shared))
                .await
                .unwrap(),
        );
    }

    fn http(&self) -> HttpClient {
        HttpClient::new(ClientKind::Polymarket, Arc::clone(&self.shared)).unwrap()
    }

    fn resolver(&self) -> TokenResolver {
        let api = DataApiClient::new(
            self.http(),
            Url::parse(&self.data.origin()).unwrap(),
            Arc::clone(&self.budget),
            Arc::clone(&self.shared),
        )
        .unwrap();
        TokenResolver::new(api, Arc::clone(&self.store), Arc::clone(&self.shared))
    }

    fn catalogue(&self, tokens: TokenResolver, lane: Arc<Lane>) -> Catalogue {
        let gamma = GammaClient::new(
            self.http(),
            Url::parse(&self.gamma.origin()).unwrap(),
            Arc::clone(&self.budget),
            Arc::clone(&self.shared),
        )
        .unwrap();
        Catalogue::new(gamma, tokens, lane, Arc::clone(&self.shared))
    }

    /// Answers `/v2/tokens` with a row for each asked token among `known`.
    fn data_knows(&self, known: Vec<(TokenId, u8)>) {
        self.data_rows(
            known
                .into_iter()
                .map(|(token, market)| token_row(token, market))
                .collect(),
        );
    }

    /// Answers `/v2/tokens` with each of `rows` whose `token_id` was asked for.
    fn data_rows(&self, rows: Vec<Value>) {
        self.data.on("/v2/tokens", move |request| {
            let asked = param(request, "token_id").unwrap_or_default().to_owned();
            let rows: Vec<&Value> = rows
                .iter()
                .filter(|row| {
                    let id = row["token_id"].as_str().unwrap_or_default();
                    asked.split(',').any(|asked| asked == id)
                })
                .collect();
            ok(&serde_json::to_vec(&json!({"data": rows})).unwrap())
        });
    }

    /// The token ids of every `/v2/tokens` call, per call.
    fn token_calls(&self) -> Vec<Vec<String>> {
        self.data
            .requests()
            .iter()
            .filter(|request| request.path == "/v2/tokens")
            .map(|request| {
                param(request, "token_id")
                    .unwrap_or_default()
                    .split(',')
                    .map(str::to_owned)
                    .collect()
            })
            .collect()
    }

    /// Commits `cursor` as the engine would.
    async fn commit_cursor(&self, cursor: SourceCursor) {
        let batch = Batch {
            items: vec![BatchItem::SourceCursor(cursor)],
            lane: BatchLane::Facts,
        };
        self.store.commit_batch(batch).await.unwrap();
    }

    /// Runs `work` to its end while moving the clock past each batch window.
    async fn resolve<T: Send + 'static>(
        &self,
        sleepers: usize,
        work: impl Future<Output = T> + Send + 'static,
    ) -> T {
        let task = tokio::spawn(work);
        within_a_while(self.clock.wait_for_sleepers(sleepers)).await;
        self.clock.advance(ms(200));
        within_a_while(task).await.unwrap()
    }
}

/// `work`, failing the test when it takes more than 30 s of real time.
#[cfg(test)]
async fn within_a_while<T>(work: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(30), work)
        .await
        .expect("finished within 30 s")
}

async fn yield_a_while() {
    for _ in 0..200 {
        tokio::task::yield_now().await;
    }
}

/// Waits, in real time, until `check` holds.
#[cfg(test)]
async fn eventually<F: Future<Output = bool>>(mut check: impl FnMut() -> F) {
    within_a_while(async {
        while !check().await {
            tokio::task::yield_now().await;
        }
    })
    .await;
}

#[cfg(test)]
fn event(market: Option<Value>) -> ConnectorEvent {
    let mut body = json!({"kind": "app.deploy", "title": "Deployed"});
    if let Some(market) = market {
        body["subject"] = json!({"market": market});
    }
    serde_json::from_value::<ConnectorEventIn>(body)
        .unwrap()
        .parse(EventId::new(START), START)
        .unwrap()
}

fn known(link: &MarketLink) -> Option<&MarketRef> {
    match link {
        MarketLink::Known(market) => Some(market),
        _ => None,
    }
}

#[tokio::test]
async fn known_tokens_answer_at_once_and_unknown_ones_go_out_together_after_200_ms() {
    let world = World::new().await;
    let stored = token(0x9a, 1);
    let (first, second) = (token(1, 2), token(0x9a, 3));
    world.data_knows(vec![(first, 20), (second, 30)]);
    world
        .store
        .put_tokens(vec![polyzing_store::markets::TokenEntry {
            token: stored,
            condition_id: condition(10),
            outcome: Some("No".to_owned()),
            outcome_index: Some(1),
            protocol: ProtocolVersion::CtfV1,
            question: Some("Stored market?".to_owned()),
            slug: None,
        }])
        .await
        .unwrap();
    let resolver = world.resolver();

    let links = resolver.markets(&[stored]).await;
    let market = known(&links[0]).unwrap();
    assert_eq!(
        (
            market.condition_id,
            market.outcome.as_deref(),
            market.question.as_str()
        ),
        (condition(10), Some("No"), "Stored market?")
    );
    assert!(
        world.token_calls().is_empty(),
        "a stored token needs no call"
    );

    let (one, two) = (resolver.clone(), resolver.clone());
    let a = tokio::spawn(async move { one.markets(&[first]).await });
    let b = tokio::spawn(async move { two.markets(&[second, stored, first]).await });
    // The batch's window and each caller's deadline.
    within_a_while(world.clock.wait_for_sleepers(3)).await;
    yield_a_while().await;
    assert!(
        world.token_calls().is_empty(),
        "nothing goes out within the window"
    );
    world.clock.advance(ms(200));
    let (a, b) = within_a_while(async { (a.await.unwrap(), b.await.unwrap()) }).await;
    assert_eq!(known(&a[0]).unwrap().condition_id, condition(20));
    assert_eq!(known(&a[0]).unwrap().protocol, ProtocolVersion::PmV2);
    let conditions: Vec<ConditionId> = b
        .iter()
        .map(|link| known(link).unwrap().condition_id)
        .collect();
    assert_eq!(conditions, [condition(30), condition(10), condition(20)]);
    assert_eq!(known(&b[0]).unwrap().protocol, ProtocolVersion::CtfV1);
    // Each caller reads the store before joining the batch, so either may join first.
    let mut calls = world.token_calls();
    calls.iter_mut().for_each(|ids| ids.sort_unstable());
    let mut both = vec![first.to_string(), second.to_string()];
    both.sort_unstable();
    assert_eq!(calls, [both], "one call for both callers, each token once");
    assert_eq!(
        resolver.stats(),
        ResolverStats {
            lookups: 1,
            unresolved: 0
        }
    );
}

#[tokio::test]
async fn a_slow_lookup_delays_only_its_caller_for_up_to_2_s_then_unknown_and_counted() {
    let world = World::new().await;
    world.data.on("/v2/tokens", |_| Reply::Hang);
    let resolver = world.resolver();
    let stored = token(0x9a, 1);
    world
        .store
        .upsert_markets(
            vec![CatalogueMarket {
                condition_id: condition(10),
                question: "Stored market?".to_owned(),
                slug: None,
                outcomes: vec![OutcomeHit {
                    label: "Yes".to_owned(),
                    token: stored,
                }],
                tags: vec!["politics".parse().unwrap()],
                end_date: None,
                protocol: ProtocolVersion::CtfV1,
                closed: false,
                updated_at: START,
            }],
            START,
        )
        .await
        .unwrap();

    let slow = resolver.clone();
    let task = tokio::spawn(async move { slow.markets(&[token(1, 9)]).await });
    within_a_while(world.clock.wait_for_sleepers(2)).await;
    world.clock.advance(ms(200));
    // The caller's deadline and the hung request's timeout.
    eventually(|| async { world.token_calls().len() == 1 }).await;

    // Meanwhile other facts and connector events pass without waiting.
    let links = within_a_while(resolver.markets(&[stored])).await;
    assert_eq!(
        known(&links[0]).unwrap().tags,
        ["politics".parse().unwrap()]
    );
    let mut unrelated = [event(None)];
    within_a_while(resolver.enrich(&mut unrelated)).await;
    assert_eq!(unrelated[0].market(), &MarketLink::Unknown);

    world.clock.advance(ms(1_700));
    yield_a_while().await;
    assert!(!task.is_finished(), "the caller waits up to 2 s");
    world.clock.advance(ms(100));
    let links = within_a_while(task).await.unwrap();
    assert_eq!(links, [MarketLink::Unknown]);
    assert_eq!(
        resolver.stats(),
        ResolverStats {
            lookups: 1,
            unresolved: 1
        }
    );
}

#[tokio::test]
async fn a_miss_is_not_looked_up_again_within_10_min() {
    let world = World::new().await;
    world.data_knows(Vec::new());
    let resolver = world.resolver();
    let missing = token(1, 5);

    let first = resolver.clone();
    let links = world
        .resolve(2, async move { first.markets(&[missing]).await })
        .await;
    assert_eq!(links, [MarketLink::Unknown]);
    assert_eq!(world.token_calls().len(), 1);

    // A cached miss answers at once: a lookup would wait for a clock that does not move.
    let links = within_a_while(resolver.markets(&[missing, missing])).await;
    assert_eq!(links, [MarketLink::Unknown, MarketLink::Unknown]);
    world.clock.advance(Duration::from_secs(599));
    let links = within_a_while(resolver.markets(&[missing])).await;
    assert_eq!(links, [MarketLink::Unknown]);
    assert_eq!(
        world.token_calls().len(),
        1,
        "a miss is not asked again within 10 min"
    );
    assert_eq!(resolver.stats().unresolved, 3);

    world.clock.advance(Duration::from_secs(1));
    let again = resolver.clone();
    let links = world
        .resolve(2, async move { again.markets(&[missing]).await })
        .await;
    assert_eq!(links, [MarketLink::Unknown]);
    assert_eq!(world.token_calls().len(), 2, "asked again after 10 min");
}

/// A recorded combo id, its combo condition and a second recorded combo id with no condition
/// (fixtures `v2_positions_combos_combo_holder.json`, `v2_trades_combo_holder.json`).
const COMBO: &str = "1787655744213485273510560157357555405114370074387136171179815713501110861824";
const COMBO_CONDITION: &str = "0x03f3c6fcd1469ad0056e36dc42d7965c14000000000000000000000000000000";
const LONE_COMBO: &str =
    "1368479314773042925682593696107009611629961791270948187460261380624146759680";
const LONE_COMBO_CONDITION: &str =
    "0x03068826ea192f40b4f988605c6e985002000000000000000000000000000000";

/// A recorded v1 token whose hashed id happens to start with byte 3, and its market
/// (fixture `v2_positions_open_p2.json`, the opposite outcome of a BTC Up or Down position).
const V1_TOP_BYTE_3: &str =
    "1612071696647799746112221873015073203444399360157877554840203568203831829442";
const V1_TOP_BYTE_3_CONDITION: &str =
    "0x64b33f18d6a30c1fc0928b91b52748992c50b4bd4233c0ab7f77f68421d669d8";

#[tokio::test]
async fn combo_ids_are_never_looked_up() {
    let world = World::new().await;
    world.data_knows(Vec::new());
    let resolver = world.resolver();
    let mut events = [
        event(Some(
            json!({"condition_id": COMBO_CONDITION, "token_id": COMBO}),
        )),
        event(Some(json!({"token_id": LONE_COMBO}))),
    ];
    within_a_while(resolver.enrich(&mut events)).await;
    assert_eq!(
        events[0].market(),
        &MarketLink::Combo {
            condition_id: COMBO_CONDITION.parse().unwrap()
        }
    );
    assert_eq!(
        events[1].market(),
        &MarketLink::Combo {
            condition_id: LONE_COMBO_CONDITION.parse().unwrap()
        }
    );
    assert!(world.token_calls().is_empty());
    assert_eq!(world.clock.pending_sleepers(), 0, "nothing waited");
    assert_eq!(resolver.stats(), ResolverStats::default());
}

#[tokio::test]
async fn a_v1_token_starting_with_byte_3_is_looked_up_and_resolves_to_its_market() {
    let world = World::new().await;
    world.data_rows(vec![json!({
        "token_id": V1_TOP_BYTE_3,
        "condition_id": V1_TOP_BYTE_3_CONDITION,
        "module": "v1_ctf",
        "outcome": "Up",
        "outcome_index": 0,
        "title": "Bitcoin Up or Down - November 2, 5:30AM-5:35AM ET",
        "market_slug": "btc-updown-5m-1793615400",
    })]);
    let resolver = world.resolver();
    let events = world
        .resolve(2, async move {
            let mut events = [
                event(Some(json!({"token_id": V1_TOP_BYTE_3}))),
                event(Some(json!({
                    "condition_id": V1_TOP_BYTE_3_CONDITION,
                    "token_id": V1_TOP_BYTE_3,
                }))),
            ];
            resolver.enrich(&mut events).await;
            events
        })
        .await;
    for event in &events {
        let market = known(event.market()).unwrap();
        assert_eq!(
            market.condition_id,
            V1_TOP_BYTE_3_CONDITION.parse().unwrap()
        );
        assert_eq!(market.protocol, ProtocolVersion::CtfV1);
        assert_eq!(market.outcome.as_deref(), Some("Up"));
    }
    assert_eq!(world.token_calls(), [vec![V1_TOP_BYTE_3.to_owned()]]);
}

#[tokio::test]
async fn a_combo_shaped_id_under_another_condition_is_looked_up() {
    let world = World::new().await;
    world.data_knows(Vec::new());
    let resolver = world.resolver();
    let events = world
        .resolve(2, async move {
            let mut events = [event(Some(json!({
                "condition_id": LONE_COMBO_CONDITION,
                "token_id": COMBO,
            })))];
            resolver.enrich(&mut events).await;
            events
        })
        .await;
    assert_eq!(events[0].market(), &MarketLink::Unknown);
    assert_eq!(world.token_calls(), [vec![COMBO.to_owned()]]);
}

#[tokio::test]
async fn an_unknown_outcome_falls_back_to_its_conditions_catalogue_market() {
    let world = World::new().await;
    world.data_knows(Vec::new());
    world
        .store
        .upsert_markets(vec![rain_market()], START)
        .await
        .unwrap();
    let resolver = world.resolver();
    let unknown = token(0x9a, 99);
    let events = world
        .resolve(2, async move {
            let mut events = [event(Some(json!({
                "condition_id": condition(4).to_string(),
                "token_id": unknown.to_string(),
            })))];
            resolver.enrich(&mut events).await;
            events
        })
        .await;
    let market = known(events[0].market()).unwrap();
    assert_eq!(
        (market.condition_id, market.outcome.as_deref()),
        (condition(4), None)
    );
    assert_eq!(market.tags, ["weather".parse().unwrap()]);
    assert_eq!(world.token_calls(), [vec![unknown.to_string()]]);
}

#[tokio::test]
async fn a_miss_only_a_hint_asked_for_is_asked_again_by_the_next_caller() {
    let world = World::new().await;
    world.data_knows(Vec::new());
    let resolver = world.resolver();
    let listed = token(1, 40);
    resolver.prewarm(&MarketHint::Listed {
        condition_id: condition(40),
        tokens: vec![listed],
        at: START,
    });
    within_a_while(world.clock.wait_for_sleepers(1)).await;
    world.clock.advance(ms(200));
    eventually(|| async { world.token_calls().len() == 1 }).await;
    yield_a_while().await;

    let caller = resolver.clone();
    let links = world
        .resolve(2, async move { caller.markets(&[listed]).await })
        .await;
    assert_eq!(links, [MarketLink::Unknown]);
    assert_eq!(
        world.token_calls().len(),
        2,
        "a market just listed may not be in /v2/tokens yet"
    );
    let links = within_a_while(resolver.markets(&[listed])).await;
    assert_eq!(links, [MarketLink::Unknown]);
    assert_eq!(world.token_calls().len(), 2, "a caller's miss is cached");
}

#[tokio::test]
async fn unknown_tokens_go_out_in_calls_of_at_most_50() {
    let world = World::new().await;
    let tokens: Vec<TokenId> = (0..120).map(|n| token(1, n)).collect();
    world.data_knows(tokens.iter().map(|token| (*token, 1)).collect());
    let resolver = world.resolver();
    let asked = tokens.clone();
    let links = world
        .resolve(2, async move { resolver.markets(&asked).await })
        .await;
    assert!(links.iter().all(|link| known(link).is_some()), "{links:?}");
    let mut sizes: Vec<usize> = world.token_calls().iter().map(Vec::len).collect();
    sizes.sort_unstable();
    assert_eq!(sizes, [20, 50, 50]);
}

#[tokio::test]
async fn resolved_and_prewarmed_tokens_are_kept_across_a_restart() {
    let mut world = World::new().await;
    let (asked, hinted) = (token(1, 1), token(1, 2));
    world.data_knows(vec![(asked, 1), (hinted, 2)]);
    let resolver = world.resolver();
    let first = resolver.clone();
    world
        .resolve(2, async move { first.markets(&[asked]).await })
        .await;
    resolver.prewarm(&MarketHint::Listed {
        condition_id: condition(2),
        tokens: vec![hinted],
        at: START,
    });
    within_a_while(world.clock.wait_for_sleepers(1)).await;
    world.clock.advance(ms(200));
    let store = Arc::clone(&world.store);
    eventually(|| {
        let store = Arc::clone(&store);
        async move { store.tokens(&[asked, hinted]).await.unwrap().len() == 2 }
    })
    .await;
    assert_eq!(world.token_calls().len(), 2);

    world.restart().await;
    let resolver = world.resolver();
    let links = within_a_while(resolver.markets(&[hinted, asked])).await;
    let conditions: Vec<ConditionId> = links
        .iter()
        .map(|link| known(link).unwrap().condition_id)
        .collect();
    assert_eq!(conditions, [condition(2), condition(1)]);
    assert_eq!(world.token_calls().len(), 2, "no call after a restart");
}

/// "Will it rain?", condition 4, outcomes Yes (`token(0x9a, 1)`) and No (`token(0x9a, 2)`).
#[cfg(test)]
fn rain_market() -> CatalogueMarket {
    CatalogueMarket {
        condition_id: condition(4),
        question: "Will it rain?".to_owned(),
        slug: MarketSlug::new("will-it-rain").ok(),
        outcomes: vec![
            OutcomeHit {
                label: "Yes".to_owned(),
                token: token(0x9a, 1),
            },
            OutcomeHit {
                label: "No".to_owned(),
                token: token(0x9a, 2),
            },
        ],
        tags: vec!["weather".parse().unwrap()],
        end_date: Some(START),
        protocol: ProtocolVersion::CtfV1,
        closed: false,
        updated_at: START,
    }
}

#[tokio::test]
async fn connector_markets_resolve_from_the_catalogue() {
    let world = World::new().await;
    world.data_knows(Vec::new());
    let no = token(0x9a, 2);
    world
        .store
        .upsert_markets(vec![rain_market()], START)
        .await
        .unwrap();
    let resolver = world.resolver();
    let mut events = [
        event(Some(json!({"condition_id": condition(4).to_string()}))),
        event(Some(json!({"token_id": no.to_string()}))),
        event(None),
    ];
    within_a_while(resolver.enrich(&mut events)).await;
    let whole = known(events[0].market()).unwrap();
    assert_eq!(
        (whole.outcome.as_deref(), whole.question.as_str()),
        (None, "Will it rain?")
    );
    let outcome = known(events[1].market()).unwrap();
    assert_eq!(outcome.outcome.as_deref(), Some("No"));
    assert_eq!(outcome.tags, ["weather".parse().unwrap()]);
    assert_eq!(outcome.end_date, Some(START));
    assert_eq!(events[2].market(), &MarketLink::Unknown);
    assert!(world.token_calls().is_empty());
}

#[tokio::test]
async fn nothing_calls_gamma_or_the_data_api_while_nothing_needs_them() {
    let world = World::new().await;
    world.gamma.on("/markets/keyset", |_| ok(EMPTY_PAGE));
    let lane = Lane::new(Arc::clone(&world.store));
    let resolver = world.resolver();
    let catalogue = world.catalogue(resolver.clone(), lane);
    let searches = catalogue.searches();
    for _ in 0..360 {
        world.clock.advance(Duration::from_secs(10));
        yield_a_while().await;
    }
    let query = MarketQuery::new("rain").unwrap();
    let found = catalogue.search(&query, NonZeroU32::MIN).await;
    assert_eq!(found, Err(MarketSearchError::Unavailable), "never synced");
    assert!(searches.borrow().is_some(), "a search is demand");
    yield_a_while().await;
    assert!(world.gamma.requests().is_empty());
    assert!(world.data.requests().is_empty());
    assert_eq!(resolver.stats(), ResolverStats::default());
}

#[tokio::test]
async fn the_first_start_syncs_v1_and_v2_markets_and_a_second_start_calls_nothing_for_them() {
    let mut world = World::new().await;
    let mut fixture: Value = serde_json::from_slice(GAMMA_P1).unwrap();
    fixture["next_cursor"] = Value::Null;
    let markets = fixture["markets"].as_array().unwrap().clone();
    let open = serde_json::to_vec(&fixture).unwrap();
    world.gamma.on("/markets/keyset", move |request| {
        match param(request, "order") {
            None | Some("updatedAt") => ok(&open),
            Some(_) => ok(EMPTY_PAGE),
        }
    });
    world.data_knows(Vec::new());
    let ids = |index: usize, field: &str| -> TokenId {
        let field = &markets[index][field];
        let list: Vec<String> = match field {
            Value::String(text) => serde_json::from_str(text).unwrap(),
            other => serde_json::from_value(other.clone()).unwrap(),
        };
        list[0].parse().unwrap()
    };
    let (v1, v2) = (ids(0, "clobTokenIds"), ids(1, "positionIds"));
    let newest = markets
        .iter()
        .map(|market| {
            polyzing_sources::gamma::types::parse_gamma_time(market["updatedAt"].as_str().unwrap())
                .unwrap()
        })
        .max()
        .unwrap();

    let lane = Lane::new(Arc::clone(&world.store));
    let catalogue = world.catalogue(world.resolver(), Arc::clone(&lane));
    let (stop, signal) = stop_signal();
    let running = tokio::spawn({
        let catalogue = catalogue.clone();
        async move { catalogue.run(signal).await }
    });
    eventually(|| async { world.gamma.requests().len() == 5 }).await;
    let mut watermarks = lane.items.subscribe();
    within_a_while(watermarks.wait_for(|items| items.len() == 1))
        .await
        .unwrap();
    stop.stop();
    within_a_while(running).await.unwrap();
    let asked: Vec<String> = world.gamma.requests().iter().map(listing).collect();
    assert_eq!(
        asked,
        ["updatedAt", "open", "updatedAt", "createdAt", "closedTime"]
    );
    assert_eq!(lane.watermarks(), [(GammaOrder::UpdatedAt, newest)]);

    let query = MarketQuery::new("eth up or down").unwrap();
    assert!(catalogue.search(&query, NonZeroU32::MIN).await.is_ok());
    let slug = MarketSlug::new(markets[1]["slug"].as_str().unwrap()).unwrap();
    let hit = catalogue.by_slug(&slug).await.unwrap().unwrap();
    assert_eq!(hit.outcomes[0].token, v2);

    world.restart().await;
    let resolver = world.resolver();
    let links = within_a_while(resolver.markets(&[v1, v2])).await;
    let protocols: Vec<ProtocolVersion> = links
        .iter()
        .map(|link| known(link).unwrap().protocol)
        .collect();
    assert_eq!(protocols, [ProtocolVersion::CtfV1, ProtocolVersion::PmV2]);
    assert_eq!(
        known(&links[0]).unwrap().question,
        markets[0]["question"].as_str().unwrap()
    );

    let lane = Lane::new(Arc::clone(&world.store));
    let catalogue = world.catalogue(resolver.clone(), Arc::clone(&lane));
    let (stop, signal) = stop_signal();
    let running = tokio::spawn(async move { catalogue.run(signal).await });
    eventually(|| async { world.gamma.requests().len() == 8 }).await;
    stop.stop();
    within_a_while(running).await.unwrap();
    let asked: Vec<String> = world.gamma.requests().iter().skip(5).map(listing).collect();
    assert_eq!(
        asked,
        ["updatedAt", "createdAt", "closedTime"],
        "no second sync"
    );
    assert!(
        world.data.requests().is_empty(),
        "the catalogue knew every token"
    );
    assert_eq!(resolver.stats(), ResolverStats::default());
}

#[tokio::test]
async fn gamma_overlap_after_a_restart_re_emits_nothing_new() {
    let mut world = World::new().await;
    let at = |seconds: i64| UtcMillis::from_millis(START.as_millis() + seconds * 1_000);
    let mark = at(0);
    world
        .commit_cursor(SourceCursor::GammaWatermark {
            order: GammaOrder::UpdatedAt,
            newest: mark,
        })
        .await;
    world
        .commit_cursor(SourceCursor::GammaWatermark {
            order: GammaOrder::CreatedAt,
            newest: mark,
        })
        .await;
    // Newest first: market 0 is older than the 30 s overlap and ends the read.
    let created = Arc::new(Mutex::new(page(vec![
        gamma_market(3, at(20), at(20)),
        gamma_market(2, at(5), at(5)),
        gamma_market(1, at(-10), at(-10)),
        gamma_market(0, at(-40), at(-40)),
    ])));
    let serving = Arc::clone(&created);
    world.gamma.on("/markets/keyset", move |request| {
        match param(request, "order") {
            Some("createdAt") => ok(&serving
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)),
            _ => ok(EMPTY_PAGE),
        }
    });
    let listings = Arc::new(Listings::default());

    let lane = Lane::new(Arc::clone(&world.store));
    let catalogue = world.catalogue(world.resolver(), Arc::clone(&lane));
    catalogue.set_listener(Arc::clone(&listings) as Arc<dyn CatalogueListener>);
    let (stop, signal) = stop_signal();
    let running = tokio::spawn(async move { catalogue.run(signal).await });
    let mut items = lane.items.subscribe();
    within_a_while(
        items.wait_for(|items| {
            !items.is_empty() && matches!(items.last(), Some(FactsItem::Cursor(_)))
        }),
    )
    .await
    .unwrap();
    eventually(|| async { world.gamma.requests().len() == 3 }).await;
    stop.stop();
    within_a_while(running).await.unwrap();
    let before = lane.fact_keys();
    let listed = |markets: &[u8]| -> Vec<FactKey> {
        markets
            .iter()
            .map(|n| FactKey::market_listed(condition(*n)))
            .collect()
    };
    assert_eq!(before, listed(&[3, 2, 1]));
    assert_eq!(lane.watermarks(), [(GammaOrder::CreatedAt, at(20))]);

    world.restart().await;
    *created
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = page(vec![
        gamma_market(4, at(50), at(50)),
        gamma_market(3, at(20), at(20)),
        gamma_market(2, at(5), at(5)),
        gamma_market(1, at(-10), at(-10)),
        gamma_market(0, at(-40), at(-40)),
    ]);
    let requests = world.gamma.requests().len();
    let lane = Lane::new(Arc::clone(&world.store));
    let catalogue = world.catalogue(world.resolver(), Arc::clone(&lane));
    catalogue.set_listener(Arc::clone(&listings) as Arc<dyn CatalogueListener>);
    let (stop, signal) = stop_signal();
    let running = tokio::spawn(async move { catalogue.run(signal).await });
    let mut items = lane.items.subscribe();
    within_a_while(items.wait_for(|items| matches!(items.last(), Some(FactsItem::Cursor(_)))))
        .await
        .unwrap();
    eventually(|| async { world.gamma.requests().len() == requests + 3 }).await;
    let after = lane.fact_keys();
    let new: Vec<&FactKey> = after.iter().filter(|key| !before.contains(key)).collect();
    assert_eq!(
        new,
        [&FactKey::market_listed(condition(4))],
        "only the new market is new"
    );
    assert!(
        !after.contains(&FactKey::market_listed(condition(0))),
        "nothing before the overlap"
    );
    assert_eq!(lane.watermarks(), [(GammaOrder::CreatedAt, at(50))]);

    // The next poll of the same run hands the listener nothing it already had.
    world.clock.advance(Duration::from_secs(10));
    eventually(|| async { world.gamma.requests().len() == requests + 6 }).await;
    yield_a_while().await;
    stop.stop();
    within_a_while(running).await.unwrap();
    assert_eq!(lane.fact_keys(), after);
    assert_eq!(lane.watermarks(), [(GammaOrder::CreatedAt, at(50))]);
}
