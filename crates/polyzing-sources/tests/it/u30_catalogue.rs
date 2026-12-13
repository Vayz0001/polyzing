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
    FactsItem, GammaOrder, MarketQuery, MarketSearchError, MarketSlug, OutcomeHit, SourceCursor,
    stop_signal,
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
use url::Url;

use crate::common::Lane;
use polyzing_sources::gamma::catalogue::{FRESH_FOR, POLL_EVERY as CATALOGUE_EVERY, Rounds};
use std::collections::BTreeSet;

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
    eventually(|| async { world.gamma.requests().len() == 4 }).await;
    let mut watermarks = lane.items.subscribe();
    within_a_while(watermarks.wait_for(|items| items.len() == 1))
        .await
        .unwrap();
    stop.stop();
    within_a_while(running).await.unwrap();
    let asked: Vec<String> = world.gamma.requests().iter().map(listing).collect();
    assert_eq!(asked, ["updatedAt", "open", "createdAt", "closedTime"]);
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
    eventually(|| async { world.gamma.requests().len() == 6 }).await;
    stop.stop();
    within_a_while(running).await.unwrap();
    let asked: Vec<String> = world.gamma.requests().iter().skip(4).map(listing).collect();
    assert_eq!(asked, ["createdAt", "closedTime"], "no second sync");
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
    eventually(|| async { world.gamma.requests().len() == 2 }).await;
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
    eventually(|| async { world.gamma.requests().len() == requests + 2 }).await;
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
    eventually(|| async { world.gamma.requests().len() == requests + 4 }).await;
    yield_a_while().await;
    stop.stop();
    within_a_while(running).await.unwrap();
    assert_eq!(lane.fact_keys(), after);
    assert_eq!(lane.watermarks(), [(GammaOrder::CreatedAt, at(50))]);
}

/// The Gamma fake of the bandwidth tests: `open` markets created before [`START`], one new
/// market every [`NEW_EVERY`] and one closure every [`CLOSED_EVERY`] since, plus
/// [`CLOSED_BEFORE`] closures before it. Every market's `updatedAt` is the clock's current
/// second, as live Gamma bumps it on active markets all the time. Pages follow `limit` and
/// `after_cursor` (an offset), and `condition_ids` reads by condition.
const NEW_EVERY: u64 = 5;
const CLOSED_EVERY: u64 = 3;
const CLOSED_BEFORE: u32 = 100;
const OLD: u8 = 0x11;
const NEW: u8 = 0x12;
const CLOSED: u8 = 0x13;

/// The condition of busy market `n` of `kind`.
fn busy_condition(kind: u8, n: u32) -> ConditionId {
    let mut bytes = [0_u8; 32];
    bytes[0] = kind;
    bytes[28..].copy_from_slice(&n.to_be_bytes());
    ConditionId::from_bytes(bytes)
}

/// The Yes and No tokens of busy market `condition`.
fn busy_tokens(condition: ConditionId) -> [TokenId; 2] {
    let mut yes = *condition.as_bytes();
    yes[0] = 0x9a;
    let mut no = yes;
    no[1] = 0xff;
    [TokenId::from_be_bytes(yes), TokenId::from_be_bytes(no)]
}

/// Old busy market `n` as a sync stores it.
fn busy_catalogue_market(n: u32) -> CatalogueMarket {
    let condition = busy_condition(OLD, n);
    let [yes, no] = busy_tokens(condition);
    CatalogueMarket {
        condition_id: condition,
        question: format!("Busy market {OLD} {n}?"),
        slug: None,
        outcomes: vec![
            OutcomeHit {
                label: "Yes".to_owned(),
                token: yes,
            },
            OutcomeHit {
                label: "No".to_owned(),
                token: no,
            },
        ],
        tags: Vec::new(),
        end_date: None,
        protocol: ProtocolVersion::CtfV1,
        closed: false,
        updated_at: START,
    }
}

/// The busy market `n` of `kind` as Gamma lists it at `now`, with `open` old markets.
#[cfg(test)]
fn busy_market(kind: u8, n: u32, open: u32, now: UtcMillis) -> Value {
    let second = |seconds: i64| UtcMillis::from_millis(START.as_millis() + seconds * 1_000);
    let (created, closed) = match kind {
        OLD => (second(i64::from(n) - i64::from(open)), None),
        NEW => (second(i64::from(n) * 5), None),
        _ if n < CLOSED_BEFORE => {
            let at = second(i64::from(n) - i64::from(CLOSED_BEFORE));
            (second(-100_000), Some(at))
        }
        _ => {
            let at = second(i64::from(n - CLOSED_BEFORE + 1) * 3);
            (second(-100_000), Some(at))
        }
    };
    let condition = busy_condition(kind, n);
    let tokens = busy_tokens(condition).map(|token| token.to_string());
    let updated = UtcMillis::from_millis(now.as_millis() - now.as_millis() % 1_000);
    let mut market = json!({
        "id": format!("{kind}-{n}"),
        "question": format!("Busy market {kind} {n}?"),
        "conditionId": condition.to_string(),
        "version": "v1",
        "closed": closed.is_some(),
        "createdAt": iso(created),
        "updatedAt": iso(updated.max(created)),
        "outcomes": "[\"Yes\",\"No\"]",
        "clobTokenIds": serde_json::to_string(&tokens).unwrap(),
        "tags": [{"id": "2", "slug": "politics", "label": "Politics"}],
    });
    if let Some(closed) = closed {
        market["closedTime"] = json!(iso(closed));
    }
    market
}

/// What the busy fake lists at `now` for a listing, as (kind, n), in its order; nothing for
/// an ordering it does not know.
#[cfg(test)]
fn busy_listing(order: Option<&str>, open: u32, now: UtcMillis) -> Vec<(u8, u32)> {
    let since = u64::try_from(now.as_millis() - START.as_millis()).unwrap() / 1_000;
    let new = u32::try_from(since / NEW_EVERY).unwrap();
    let closed = CLOSED_BEFORE + u32::try_from(since / CLOSED_EVERY).unwrap();
    match order {
        None | Some("updatedAt") => (0..open)
            .map(|n| (OLD, n))
            .chain((1..=new).map(|n| (NEW, n)))
            .collect(),
        Some("createdAt") => (1..=new)
            .rev()
            .map(|n| (NEW, n))
            .chain((0..open).rev().map(|n| (OLD, n)))
            .collect(),
        Some("closedTime") => (0..closed).rev().map(|n| (CLOSED, n)).collect(),
        Some(_) => Vec::new(),
    }
}

#[cfg(test)]
impl World {
    /// Serves the busy fake with `open` old markets; returns the markets each answer listed,
    /// in request order.
    fn busy_gamma(
        &self,
        open: u32,
        failing_at: Arc<Mutex<Option<usize>>>,
    ) -> Arc<Mutex<Vec<usize>>> {
        let served = Arc::new(Mutex::new(Vec::new()));
        let counting = Arc::clone(&served);
        let clock = self.clock.clone();
        self.gamma.on("/markets/keyset", move |request| {
            let now = clock.now();
            let limit: usize = param(request, "limit").unwrap().parse().unwrap();
            let offset: usize = param(request, "after_cursor").map_or(0, |at| at.parse().unwrap());
            let order = param(request, "order");
            let fail = *failing_at.lock().unwrap();
            if order.is_none() && fail == Some(offset) {
                counting.lock().unwrap().push(0);
                return Reply::Body {
                    status: 500,
                    headers: Vec::new(),
                    body: b"{}".to_vec(),
                };
            }
            let asked: Vec<ConditionId> = request
                .query
                .iter()
                .filter(|(key, _)| key == "condition_ids")
                .map(|(_, id)| id.parse().unwrap())
                .collect();
            let (rows, next) = if asked.is_empty() {
                let listed = busy_listing(order, open, now);
                let end = offset.saturating_add(limit).min(listed.len());
                let next = (end < listed.len()).then(|| end.to_string());
                (listed[offset.min(end)..end].to_vec(), next)
            } else {
                let rows = asked
                    .iter()
                    .map(|condition| {
                        let bytes = condition.as_bytes();
                        let n = u32::from_be_bytes(bytes[28..].try_into().unwrap());
                        (bytes[0], n)
                    })
                    .collect();
                (rows, None)
            };
            counting.lock().unwrap().push(rows.len());
            let markets: Vec<Value> = rows
                .into_iter()
                .map(|(kind, n)| busy_market(kind, n, open, now))
                .collect();
            ok(&serde_json::to_vec(&json!({"markets": markets, "next_cursor": next})).unwrap())
        });
        served
    }

    /// Moves the clock to the catalogue's next round and waits for it to complete.
    async fn round(&self, rounds: &mut tokio::sync::watch::Receiver<Rounds>) {
        within_a_while(self.clock.wait_for_sleepers(1)).await;
        self.clock.advance(CATALOGUE_EVERY);
        let now = self.clock.now();
        within_a_while(rounds.wait_for(|rounds| rounds.last_complete == Some(now)))
            .await
            .unwrap();
    }
}

/// What a request listed: its `order`, `byid` for a read by condition, `open` for the sync.
fn kind_of(request: &Request) -> String {
    if request.query.iter().any(|(key, _)| key == "condition_ids") {
        return "byid".to_owned();
    }
    listing(request)
}

/// The most pages one round may read while fewer than 20 markets are new: one per ordering,
/// whose page reaches 30 s below the watermark at this fake's rates, and in the first rounds two
/// more, as the fake's markets before the sync are one a second.
const MAX_PAGES_PER_ROUND: usize = 4;

/// The most pages one hour of rounds may read after the first sync: two per 10 s round, as long
/// as fewer than 20 markets are new between rounds, for the 360 rounds of the hour and the one
/// right after the sync, and seven more in the first rounds. Measured: 729 pages, 14,580 rows.
/// The `updatedAt` walk this replaced read all 200 pages of this catalogue every 10 s: 72,000
/// pages, 7.2 million rows, an hour. Rows and bytes are the bandwidth measure (orchestrator
/// ruling), not pages: a page here is 20 markets and a sync page 100, so the test bounds the
/// markets read too. An hour reads fewer than one sync of this 20,000-market catalogue (73%);
/// against the live catalogue's ~50,000 open markets it is about 29% of a sync.
const MAX_PAGES_PER_HOUR: usize = 729;

#[tokio::test]
async fn an_hour_against_a_gamma_that_bumps_every_market_each_second_reads_a_bounded_number_of_pages()
 {
    const OPEN: u32 = 20_000;
    let world = World::new().await;
    // A completed first sync of every open market: 200 pages of 100.
    let open: Vec<CatalogueMarket> = (0..OPEN).map(busy_catalogue_market).collect();
    for chunk in open.chunks(1_000) {
        world
            .store
            .upsert_markets(chunk.to_vec(), START)
            .await
            .unwrap();
    }
    world
        .commit_cursor(SourceCursor::GammaWatermark {
            order: GammaOrder::UpdatedAt,
            newest: START,
        })
        .await;
    let served = world.busy_gamma(OPEN, Arc::new(Mutex::new(None)));
    let lane = Lane::new(Arc::clone(&world.store));
    let listings = Arc::new(Listings::default());
    let catalogue = world.catalogue(world.resolver(), Arc::clone(&lane));
    catalogue.set_listener(Arc::clone(&listings) as Arc<dyn CatalogueListener>);
    let rounds = catalogue.rounds();
    let (stop, signal) = stop_signal();
    let running = tokio::spawn({
        let catalogue = catalogue.clone();
        async move { catalogue.run(signal).await }
    });
    let pages = || world.gamma.requests().len();
    // Waits for the round at `now` to complete, or to read more pages than a round may.
    let round_ends = |from: usize, now: UtcMillis| {
        let rounds = rounds.clone();
        async move {
            eventually(|| async {
                rounds.borrow().last_complete == Some(now) || pages() - from > MAX_PAGES_PER_ROUND
            })
            .await;
            assert!(
                pages() - from <= MAX_PAGES_PER_ROUND,
                "{} pages in one round",
                pages() - from
            );
        }
    };
    round_ends(0, START).await;
    for _ in 0..3_600 / CATALOGUE_EVERY.as_secs() {
        let from = pages();
        within_a_while(world.clock.wait_for_sleepers(1)).await;
        world.clock.advance(CATALOGUE_EVERY);
        round_ends(from, world.clock.now()).await;
    }
    let end = world.clock.now();
    stop.stop();
    within_a_while(running).await.unwrap();

    let after: Vec<String> = world.gamma.requests().iter().map(kind_of).collect();
    assert!(
        after
            .iter()
            .all(|kind| kind == "createdAt" || kind == "closedTime"),
        "{after:?}"
    );
    assert!(
        after.len() <= MAX_PAGES_PER_HOUR,
        "{} pages in an hour",
        after.len()
    );
    let hour_markets: usize = served.lock().unwrap().iter().sum();
    let sync_markets = usize::try_from(OPEN).unwrap();
    assert!(
        hour_markets < sync_markets,
        "{hour_markets} markets read in an hour, {sync_markets} in one sync"
    );

    // Nothing was missed or handed twice: each new market and closure once. Those up to the
    // first round are its baseline.
    let handed = listings.handed.lock().unwrap().clone();
    let of = |order: GammaOrder| -> Vec<ConditionId> {
        let mut conditions: Vec<ConditionId> = handed
            .iter()
            .filter(|(got, _)| *got == order)
            .map(|(_, condition)| *condition)
            .collect();
        conditions.sort_unstable();
        conditions
    };
    let to = u32::try_from((end.as_millis() - START.as_millis()) / 1_000).unwrap();
    let every = |period: u64| u32::try_from(period).unwrap();
    let mut new: Vec<ConditionId> = (1..=to / every(NEW_EVERY))
        .map(|n| busy_condition(NEW, n))
        .collect();
    new.sort_unstable();
    assert_eq!(new.len(), 720);
    assert_eq!(of(GammaOrder::CreatedAt), new);
    let mut closed: Vec<ConditionId> = (CLOSED_BEFORE..CLOSED_BEFORE + to / every(CLOSED_EVERY))
        .map(|n| busy_condition(CLOSED, n))
        .collect();
    closed.sort_unstable();
    assert_eq!(closed.len(), 1_200);
    assert_eq!(of(GammaOrder::ClosedTime), closed);
}

#[tokio::test]
async fn a_sync_cut_short_starts_over_and_a_restart_after_a_complete_one_never_syncs_again() {
    const OPEN: u32 = 1_000;
    let mut world = World::new().await;
    let failing_at = Arc::new(Mutex::new(Some(500)));
    let _served = world.busy_gamma(OPEN, Arc::clone(&failing_at));
    let run = |world: &World, listings: &Arc<Listings>| {
        let lane = Lane::new(Arc::clone(&world.store));
        let catalogue = world.catalogue(world.resolver(), lane);
        catalogue.set_listener(Arc::clone(listings) as Arc<dyn CatalogueListener>);
        let rounds = catalogue.rounds();
        let (stop, signal) = stop_signal();
        let task = tokio::spawn(async move { catalogue.run(signal).await });
        (rounds, stop, task)
    };
    let synced_mark = |world: &World| {
        let store = Arc::clone(&world.store);
        async move {
            let key = [polyzing_core::seams::CursorKey::GammaWatermark(
                GammaOrder::UpdatedAt,
            )];
            use polyzing_store::markets::SourceCursors as _;
            store.source_cursors(&key).await.unwrap()
        }
    };

    // The first sync fails half way through its walk: no mark of a completed sync.
    let listings = Arc::new(Listings::default());
    let (mut rounds, stop, task) = run(&world, &listings);
    within_a_while(rounds.wait_for(|rounds| rounds.failed_in_a_row > 0))
        .await
        .unwrap();
    stop.stop();
    within_a_while(task).await.unwrap();
    assert!(synced_mark(&world).await.is_empty());
    let cut_short = world.gamma.requests().len();

    // The next start syncs again from the first page, and completes.
    world.restart().await;
    *failing_at.lock().unwrap() = None;
    let (mut rounds, stop, task) = run(&world, &listings);
    within_a_while(rounds.wait_for(|rounds| rounds.last_complete.is_some()))
        .await
        .unwrap();
    stop.stop();
    within_a_while(task).await.unwrap();
    let second = &world.gamma.requests()[cut_short..];
    let walk: Vec<&Request> = second.iter().filter(|r| kind_of(r) == "open").collect();
    assert!(
        param(walk[0], "after_cursor").is_none(),
        "from the first page"
    );
    assert_eq!(walk.len(), 10);
    assert_eq!(synced_mark(&world).await.len(), 1);
    let complete = world.gamma.requests().len();

    // Ten minutes down, then a restart: no sync, and the downtime's new markets are found.
    world.restart().await;
    world.clock.advance(Duration::from_secs(600));
    let (mut rounds, stop, task) = run(&world, &listings);
    within_a_while(rounds.wait_for(|rounds| rounds.last_complete.is_some()))
        .await
        .unwrap();
    for _ in 0..3 {
        world.round(&mut rounds).await;
    }
    stop.stop();
    within_a_while(task).await.unwrap();
    let third: Vec<String> = world.gamma.requests()[complete..]
        .iter()
        .map(kind_of)
        .collect();
    assert!(
        third
            .iter()
            .all(|kind| kind == "createdAt" || kind == "closedTime"),
        "no sync and no updatedAt read after a restart: {third:?}"
    );
    let handed: BTreeSet<ConditionId> = listings
        .handed
        .lock()
        .unwrap()
        .iter()
        .filter(|(order, _)| *order == GammaOrder::CreatedAt)
        .map(|(_, condition)| *condition)
        .collect();
    let downtime = 600 / NEW_EVERY;
    for n in 1..=u32::try_from(downtime).unwrap() {
        assert!(handed.contains(&busy_condition(NEW, n)), "new market {n}");
    }
}

#[tokio::test]
async fn markets_in_use_are_read_by_condition_in_batches_and_at_most_hourly() {
    const OPEN: u32 = 300;
    let world = World::new().await;
    world.data_knows(Vec::new());
    let _served = world.busy_gamma(OPEN, Arc::new(Mutex::new(None)));
    let lane = Lane::new(Arc::clone(&world.store));
    let resolver = world.resolver();
    let catalogue = world.catalogue(resolver.clone(), lane);
    // Watched by a resolution rule: a closed market the sync of open ones never stores.
    let watched = busy_condition(CLOSED, 5);
    let interest = polyzing_core::rules::interest::SourceInterest {
        markets: [(watched, 1)].into_iter().collect(),
        ..polyzing_core::rules::interest::SourceInterest::default()
    };
    let (_interest, receiver) = tokio::sync::watch::channel(Arc::new(interest));
    catalogue.watch_markets(receiver);
    // Looked up by lifecycle, and linked by the token resolver to a trade.
    let looked_up: Vec<ConditionId> = (0..150).map(|n| busy_condition(OLD, n)).collect();
    within_a_while(catalogue.markets(&looked_up)).await.unwrap();
    // Below the newest 20, which the first `createdAt` read already makes fresh.
    let traded = busy_condition(OLD, 200);
    let token = token(0x9a, 0x55);
    world
        .store
        .put_tokens(vec![polyzing_store::markets::TokenEntry {
            token,
            condition_id: traded,
            outcome: Some("Yes".to_owned()),
            outcome_index: Some(0),
            protocol: ProtocolVersion::CtfV1,
            question: None,
            slug: None,
        }])
        .await
        .unwrap();
    within_a_while(resolver.markets(&[token])).await;

    let mut rounds = catalogue.rounds();
    let (stop, signal) = stop_signal();
    let running = tokio::spawn({
        let catalogue = catalogue.clone();
        async move { catalogue.run(signal).await }
    });
    within_a_while(rounds.wait_for(|rounds| rounds.last_complete.is_some()))
        .await
        .unwrap();
    let by_id = |from: usize| -> Vec<Request> {
        world.gamma.requests()[from..]
            .iter()
            .filter(|request| kind_of(request) == "byid")
            .cloned()
            .collect()
    };
    let first = by_id(0);
    let sizes: Vec<usize> = first
        .iter()
        .map(|request| {
            request
                .query
                .iter()
                .filter(|(key, _)| key == "condition_ids")
                .count()
        })
        .collect();
    assert_eq!(
        sizes,
        [44, 44, 44, 20],
        "152 markets in batches of at most 44"
    );
    assert!(first.iter().all(|request| url_bytes(request) <= 4_096));
    assert!(
        first
            .iter()
            .all(|request| param(request, "closed") == Some("any"))
    );
    let stored = within_a_while(catalogue.markets(&[watched, traded]))
        .await
        .unwrap();
    assert_eq!(stored.len(), 2, "both read by id and stored");

    // Fresh for an hour: asked again, nothing is read; then only the watched market is.
    let mark = world.gamma.requests().len();
    within_a_while(catalogue.markets(&looked_up)).await.unwrap();
    let rounds_per_hour = FRESH_FOR.as_secs() / CATALOGUE_EVERY.as_secs();
    for _ in 0..rounds_per_hour - 1 {
        world.round(&mut rounds).await;
    }
    assert!(by_id(mark).is_empty(), "nothing read by id within the hour");
    world.round(&mut rounds).await;
    let again = by_id(mark);
    assert_eq!(again.len(), 1);
    let asked: Vec<&str> = again[0]
        .query
        .iter()
        .filter(|(key, _)| key == "condition_ids")
        .map(|(_, id)| id.as_str())
        .collect();
    assert_eq!(asked, [watched.to_string()]);
    stop.stop();
    within_a_while(running).await.unwrap();
}

/// Answers a listing request with `markets` a page at a time, by `limit` and an offset cursor.
#[cfg(test)]
fn paged(request: &Request, markets: &[Value]) -> Reply {
    let limit: usize = param(request, "limit").unwrap().parse().unwrap();
    let offset: usize = param(request, "after_cursor").map_or(0, |at| at.parse().unwrap());
    let end = offset.saturating_add(limit).min(markets.len());
    let next = (end < markets.len()).then(|| end.to_string());
    let body = json!({"markets": markets[offset.min(end)..end], "next_cursor": next});
    ok(&serde_json::to_vec(&body).unwrap())
}

/// Market `n` closed at `closed`.
#[cfg(test)]
fn gamma_closed(n: u8, closed: UtcMillis) -> Value {
    let mut market = gamma_market(n, START, closed);
    market["closed"] = json!(true);
    market["closedTime"] = json!(iso(closed));
    market
}

/// The watermarks of a synced store whose orderings were all read up to `mark`.
#[cfg(test)]
async fn synced_at(world: &World, mark: UtcMillis) {
    for order in [
        GammaOrder::UpdatedAt,
        GammaOrder::CreatedAt,
        GammaOrder::ClosedTime,
    ] {
        world
            .commit_cursor(SourceCursor::GammaWatermark {
                order,
                newest: mark,
            })
            .await;
    }
}

#[tokio::test]
async fn a_failed_read_by_id_leaves_rounds_healthy_while_listings_and_closures_go_on() {
    let world = World::new().await;
    synced_at(&world, START).await;
    let later = UtcMillis::from_millis(START.as_millis() + 20_000);
    let created = page(vec![gamma_market(3, later, later)]);
    world.gamma.on("/markets/keyset", move |request| {
        if request.query.iter().any(|(key, _)| key == "condition_ids") {
            return Reply::Body {
                status: 500,
                headers: Vec::new(),
                body: b"{}".to_vec(),
            };
        }
        match param(request, "order") {
            Some("createdAt") => ok(&created),
            _ => ok(EMPTY_PAGE),
        }
    });
    let lane = Lane::new(Arc::clone(&world.store));
    let listings = Arc::new(Listings::default());
    let catalogue = world.catalogue(world.resolver(), Arc::clone(&lane));
    catalogue.set_listener(Arc::clone(&listings) as Arc<dyn CatalogueListener>);
    within_a_while(catalogue.markets(&[condition(9)]))
        .await
        .unwrap();
    let mut rounds = catalogue.rounds();
    let (stop, signal) = stop_signal();
    let running = tokio::spawn({
        let catalogue = catalogue.clone();
        async move { catalogue.run(signal).await }
    });
    within_a_while(
        rounds.wait_for(|rounds| rounds.last_complete.is_some() || rounds.failed_in_a_row > 0),
    )
    .await
    .unwrap();
    assert_eq!(
        *rounds.borrow(),
        Rounds {
            run: 1,
            last_complete: Some(START),
            failed_in_a_row: 0,
        },
        "the ordered reads alone decide a round's health"
    );
    let asked: Vec<String> = world.gamma.requests().iter().map(kind_of).collect();
    assert_eq!(asked, ["byid", "createdAt", "closedTime"]);
    assert_eq!(lane.watermarks(), [(GammaOrder::CreatedAt, later)]);
    assert_eq!(
        *listings.handed.lock().unwrap(),
        [(GammaOrder::CreatedAt, condition(3))]
    );

    // 11 minutes of a failing read by id: longer than health waits for a complete round
    // (10 minutes), and far more than the 3 failed rounds that make it call the catalogue stale.
    // Every round completes, and every round asks again.
    const ROUNDS: usize = 66;
    for _ in 0..ROUNDS {
        world.round(&mut rounds).await;
        assert_eq!(rounds.borrow().failed_in_a_row, 0);
    }
    let asked: Vec<String> = world.gamma.requests().iter().skip(3).map(kind_of).collect();
    assert_eq!(
        asked,
        ["byid", "createdAt", "closedTime"].repeat(ROUNDS),
        "still read every round"
    );
    stop.stop();
    within_a_while(running).await.unwrap();
}

/// The longest path and query Gamma's CDN (CloudFront) takes: it answers a longer one with 414
/// and an HTML body, as it did live to reads by id of 100 conditions.
#[cfg(test)]
const CDN_URL_LIMIT: usize = 8_192;

/// The bytes of `request`'s path and query, as sent.
#[cfg(test)]
fn url_bytes(request: &Request) -> usize {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(&request.query)
        .finish();
    request.path.len() + "?".len() + query.len()
}

#[tokio::test]
async fn reads_by_id_of_100_markets_fit_the_urls_gammas_cdn_takes() {
    let world = World::new().await;
    synced_at(&world, START).await;
    world.gamma.on("/markets/keyset", |request| {
        if url_bytes(request) > CDN_URL_LIMIT {
            return Reply::Body {
                status: 414,
                headers: vec![("content-type".to_owned(), "text/html".to_owned())],
                body: b"ERROR".to_vec(),
            };
        }
        let asked: Vec<Value> = request
            .query
            .iter()
            .filter(|(key, _)| key == "condition_ids")
            .map(|(_, id)| {
                let condition: ConditionId = id.parse().unwrap();
                gamma_market(condition.as_bytes()[0], START, START)
            })
            .collect();
        ok(&page(asked))
    });
    let catalogue = world.catalogue(world.resolver(), Lane::new(Arc::clone(&world.store)));
    let used: Vec<ConditionId> = (1..=100).map(condition).collect();
    within_a_while(catalogue.markets(&used)).await.unwrap();
    let mut rounds = catalogue.rounds();
    let (stop, signal) = stop_signal();
    let running = tokio::spawn({
        let catalogue = catalogue.clone();
        async move { catalogue.run(signal).await }
    });
    within_a_while(
        rounds.wait_for(|rounds| rounds.last_complete.is_some() || rounds.failed_in_a_row > 0),
    )
    .await
    .unwrap();
    let too_long: Vec<usize> = world
        .gamma
        .requests()
        .iter()
        .map(url_bytes)
        .filter(|bytes| *bytes > CDN_URL_LIMIT)
        .collect();
    assert!(
        too_long.is_empty(),
        "URLs the CDN refuses: {too_long:?} bytes"
    );
    let stored = within_a_while(catalogue.markets(&used)).await.unwrap();
    assert_eq!(stored.len(), used.len(), "every market in use read by id");
    stop.stop();
    within_a_while(running).await.unwrap();
}

#[tokio::test]
async fn markets_that_close_while_the_first_sync_walks_are_stored_closed_without_a_burst() {
    let world = World::new().await;
    // The sync samples `updatedAt` 7 minutes before its walk ends; 60 markets close 10 s
    // apart back from now, 43 of them since the sample.
    let sampled = UtcMillis::from_millis(START.as_millis() - 420_000);
    let closed_at = |k: u8| UtcMillis::from_millis(START.as_millis() - i64::from(k) * 10_000);
    let open: Vec<Value> = (1..=60)
        .map(|n| gamma_market(n, sampled, sampled))
        .collect();
    let closures: Vec<Value> = (0..60).map(|k| gamma_closed(k + 1, closed_at(k))).collect();
    let sample = page(vec![gamma_market(1, sampled, sampled)]);
    let walk = page(open);
    world.gamma.on("/markets/keyset", move |request| {
        match param(request, "order") {
            Some("updatedAt") => ok(&sample),
            None => ok(&walk),
            Some("closedTime") => paged(request, &closures),
            Some(_) => ok(EMPTY_PAGE),
        }
    });
    let lane = Lane::new(Arc::clone(&world.store));
    let listings = Arc::new(Listings::default());
    let catalogue = world.catalogue(world.resolver(), Arc::clone(&lane));
    catalogue.set_listener(Arc::clone(&listings) as Arc<dyn CatalogueListener>);
    let mut rounds = catalogue.rounds();
    let (stop, signal) = stop_signal();
    let running = tokio::spawn({
        let catalogue = catalogue.clone();
        async move { catalogue.run(signal).await }
    });
    within_a_while(rounds.wait_for(|rounds| rounds.last_complete.is_some()))
        .await
        .unwrap();
    stop.stop();
    within_a_while(running).await.unwrap();

    let since_sample: Vec<ConditionId> = (1..=43).map(condition).collect();
    let stored = catalogue.markets(&since_sample).await.unwrap();
    assert_eq!(stored.len(), 43);
    let open: Vec<ConditionId> = stored
        .iter()
        .filter(|market| !market.closed)
        .map(|market| market.condition_id)
        .collect();
    assert!(
        open.is_empty(),
        "closed while the sync walked, stored open: {open:?}"
    );
    let pages = world
        .gamma
        .requests()
        .iter()
        .filter(|request| kind_of(request) == "closedTime")
        .count();
    assert_eq!(pages, 3, "back to the sample, and no further");
    assert!(lane.fact_keys().is_empty(), "a baseline, not a burst");
    assert!(listings.handed.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_sync_whose_sample_does_not_parse_still_completes_and_is_not_repeated() {
    let mut world = World::new().await;
    // The newest open market was never deployed: no condition and no token ids.
    let mut undeployed = gamma_market(1, START, START);
    undeployed["conditionId"] = json!("");
    if let Some(fields) = undeployed.as_object_mut() {
        fields.remove("clobTokenIds");
    }
    let sample = page(vec![undeployed]);
    let walk = page(vec![
        gamma_market(2, START, START),
        gamma_market(3, START, START),
    ]);
    world.gamma.on("/markets/keyset", move |request| {
        match param(request, "order") {
            Some("updatedAt") => ok(&sample),
            None => ok(&walk),
            Some(_) => ok(EMPTY_PAGE),
        }
    });
    let lane = Lane::new(Arc::clone(&world.store));
    let catalogue = world.catalogue(world.resolver(), Arc::clone(&lane));
    let mut rounds = catalogue.rounds();
    let (stop, signal) = stop_signal();
    let running = tokio::spawn(async move { catalogue.run(signal).await });
    within_a_while(rounds.wait_for(|rounds| rounds.last_complete.is_some()))
        .await
        .unwrap();
    stop.stop();
    within_a_while(running).await.unwrap();
    assert_eq!(lane.watermarks(), [(GammaOrder::UpdatedAt, START)]);

    world.restart().await;
    let asked = world.gamma.requests().len();
    let lane = Lane::new(Arc::clone(&world.store));
    let catalogue = world.catalogue(world.resolver(), lane);
    let mut rounds = catalogue.rounds();
    let (stop, signal) = stop_signal();
    let running = tokio::spawn(async move { catalogue.run(signal).await });
    within_a_while(rounds.wait_for(|rounds| rounds.last_complete.is_some()))
        .await
        .unwrap();
    stop.stop();
    within_a_while(running).await.unwrap();
    let again: Vec<String> = world
        .gamma
        .requests()
        .iter()
        .skip(asked)
        .map(kind_of)
        .collect();
    assert_eq!(again, ["createdAt", "closedTime"], "no second sync");
}

#[tokio::test]
async fn a_late_market_tied_with_the_watermark_on_the_next_page_is_found() {
    let world = World::new().await;
    let mark = START;
    synced_at(&world, mark).await;
    let second = |seconds: i64| UtcMillis::from_millis(mark.as_millis() + seconds * 1_000);
    // Page one: 19 new markets and market 1 at the watermark; page two starts with market 2,
    // shown late at the watermark too.
    let mut created: Vec<Value> = (0..19)
        .map(|k| gamma_market(30 - k, second(i64::from(30 - k)), second(i64::from(30 - k))))
        .collect();
    created.push(gamma_market(1, mark, mark));
    created.push(gamma_market(2, mark, mark));
    created.push(gamma_market(3, second(-100), second(-100)));
    world.gamma.on("/markets/keyset", move |request| {
        match param(request, "order") {
            Some("createdAt") => paged(request, &created),
            _ => ok(EMPTY_PAGE),
        }
    });
    let lane = Lane::new(Arc::clone(&world.store));
    let listings = Arc::new(Listings::default());
    let catalogue = world.catalogue(world.resolver(), Arc::clone(&lane));
    catalogue.set_listener(Arc::clone(&listings) as Arc<dyn CatalogueListener>);
    let mut rounds = catalogue.rounds();
    let (stop, signal) = stop_signal();
    let running = tokio::spawn(async move { catalogue.run(signal).await });
    within_a_while(rounds.wait_for(|rounds| rounds.last_complete.is_some()))
        .await
        .unwrap();
    stop.stop();
    within_a_while(running).await.unwrap();
    let handed: Vec<ConditionId> = listings
        .handed
        .lock()
        .unwrap()
        .iter()
        .map(|(_, condition)| *condition)
        .collect();
    assert!(handed.contains(&condition(2)), "{handed:?}");
    assert!(!handed.contains(&condition(3)), "past the overlap");
}

#[tokio::test]
async fn a_late_market_25_s_below_the_watermark_is_found_after_a_burst_of_19() {
    let world = World::new().await;
    let mark = START;
    synced_at(&world, mark).await;
    let second = |seconds: i64| UtcMillis::from_millis(mark.as_millis() + seconds * 1_000);
    // 19 new markets, then known ones below the watermark from 1 s down, then market 2, shown
    // late 25 s below the watermark, on the second page.
    let mut created: Vec<Value> = (0..19)
        .map(|k| gamma_market(40 - k, second(i64::from(40 - k)), second(i64::from(40 - k))))
        .collect();
    for (n, below) in [(10, -1), (11, -5), (12, -10), (13, -15), (14, -20)] {
        created.push(gamma_market(n, second(below), second(below)));
    }
    created.push(gamma_market(2, second(-25), second(-25)));
    created.push(gamma_market(3, second(-100), second(-100)));
    world.gamma.on("/markets/keyset", move |request| {
        match param(request, "order") {
            Some("createdAt") => paged(request, &created),
            _ => ok(EMPTY_PAGE),
        }
    });
    let lane = Lane::new(Arc::clone(&world.store));
    let listings = Arc::new(Listings::default());
    let catalogue = world.catalogue(world.resolver(), Arc::clone(&lane));
    catalogue.set_listener(Arc::clone(&listings) as Arc<dyn CatalogueListener>);
    let mut rounds = catalogue.rounds();
    let (stop, signal) = stop_signal();
    let running = tokio::spawn(async move { catalogue.run(signal).await });
    within_a_while(rounds.wait_for(|rounds| rounds.last_complete.is_some()))
        .await
        .unwrap();
    stop.stop();
    within_a_while(running).await.unwrap();
    let handed: Vec<ConditionId> = listings
        .handed
        .lock()
        .unwrap()
        .iter()
        .map(|(_, condition)| *condition)
        .collect();
    assert!(handed.contains(&condition(2)), "{handed:?}");
    assert!(!handed.contains(&condition(3)), "past the overlap");
}

#[tokio::test]
async fn closures_in_a_burst_before_the_sample_are_all_baseline_and_none_comes_later() {
    let world = World::new().await;
    // Synced with a sample a minute after 21 markets closed together, then none closed.
    let sampled = UtcMillis::from_millis(START.as_millis() - 60_000);
    let closed_at = UtcMillis::from_millis(START.as_millis() - 120_000);
    world
        .commit_cursor(SourceCursor::GammaWatermark {
            order: GammaOrder::UpdatedAt,
            newest: sampled,
        })
        .await;
    let closures: Vec<Value> = (1..=21).map(|n| gamma_closed(n, closed_at)).collect();
    world.gamma.on("/markets/keyset", move |request| {
        match param(request, "order") {
            Some("closedTime") => paged(request, &closures),
            _ => ok(EMPTY_PAGE),
        }
    });
    let lane = Lane::new(Arc::clone(&world.store));
    let listings = Arc::new(Listings::default());
    let catalogue = world.catalogue(world.resolver(), Arc::clone(&lane));
    catalogue.set_listener(Arc::clone(&listings) as Arc<dyn CatalogueListener>);
    let mut rounds = catalogue.rounds();
    let (stop, signal) = stop_signal();
    let running = tokio::spawn({
        let catalogue = catalogue.clone();
        async move { catalogue.run(signal).await }
    });
    within_a_while(rounds.wait_for(|rounds| rounds.last_complete.is_some()))
        .await
        .unwrap();
    world.round(&mut rounds).await;
    stop.stop();
    within_a_while(running).await.unwrap();
    assert!(
        listings.handed.lock().unwrap().is_empty(),
        "{:?}",
        listings.handed.lock().unwrap()
    );
}

#[tokio::test]
async fn a_closures_baseline_cut_short_goes_on_next_round_before_its_watermark() {
    let world = World::new().await;
    // 1,010 markets closed since the sync's sample, 3 s apart: more than one round's pages.
    world
        .commit_cursor(SourceCursor::GammaWatermark {
            order: GammaOrder::UpdatedAt,
            newest: START,
        })
        .await;
    let numbers = CLOSED_BEFORE..CLOSED_BEFORE + 1_010;
    let closures: Vec<Value> = numbers
        .clone()
        .rev()
        .map(|n| busy_market(CLOSED, n, 0, START))
        .collect();
    let newest = UtcMillis::from_millis(START.as_millis() + 1_010 * 3_000);
    world.gamma.on("/markets/keyset", move |request| {
        match param(request, "order") {
            Some("closedTime") => paged(request, &closures),
            _ => ok(EMPTY_PAGE),
        }
    });
    let lane = Lane::new(Arc::clone(&world.store));
    let listings = Arc::new(Listings::default());
    let catalogue = world.catalogue(world.resolver(), Arc::clone(&lane));
    catalogue.set_listener(Arc::clone(&listings) as Arc<dyn CatalogueListener>);
    let mut rounds = catalogue.rounds();
    let (stop, signal) = stop_signal();
    let running = tokio::spawn({
        let catalogue = catalogue.clone();
        async move { catalogue.run(signal).await }
    });
    within_a_while(rounds.wait_for(|rounds| rounds.last_complete.is_some()))
        .await
        .unwrap();
    assert_eq!(lane.watermarks(), [], "withheld while the baseline goes on");
    world.round(&mut rounds).await;
    assert_eq!(lane.watermarks(), [(GammaOrder::ClosedTime, newest)]);
    stop.stop();
    within_a_while(running).await.unwrap();

    let conditions: Vec<ConditionId> = numbers.map(|n| busy_condition(CLOSED, n)).collect();
    let stored = world.store.markets(&conditions).await.unwrap();
    assert_eq!(stored.len(), 1_010);
    assert!(stored.iter().all(|market| market.closed));
    assert!(
        listings.handed.lock().unwrap().is_empty(),
        "a baseline, not a burst"
    );
}

#[tokio::test]
async fn a_read_whose_second_page_failed_advances_its_watermark_when_retried_quietly() {
    let world = World::new().await;
    synced_at(&world, START).await;
    let second = |seconds: i64| UtcMillis::from_millis(START.as_millis() + seconds * 1_000);
    // A full first page of 20 new markets, then older ones; the second page fails once.
    let created: Vec<Value> = (1..=20)
        .rev()
        .map(|n| gamma_market(n, second(i64::from(n)), second(i64::from(n))))
        .chain((21..=40).map(|n| gamma_market(n, second(-100), second(-100))))
        .collect();
    let failing = Arc::new(Mutex::new(true));
    let fails = Arc::clone(&failing);
    world.gamma.on("/markets/keyset", move |request| {
        match param(request, "order") {
            Some("createdAt") => {
                let mut fail = fails.lock().unwrap();
                if param(request, "after_cursor").is_some() && *fail {
                    *fail = false;
                    return Reply::Body {
                        status: 500,
                        headers: Vec::new(),
                        body: b"{}".to_vec(),
                    };
                }
                paged(request, &created)
            }
            _ => ok(EMPTY_PAGE),
        }
    });
    let lane = Lane::new(Arc::clone(&world.store));
    let listings = Arc::new(Listings::default());
    let catalogue = world.catalogue(world.resolver(), Arc::clone(&lane));
    catalogue.set_listener(Arc::clone(&listings) as Arc<dyn CatalogueListener>);
    let mut rounds = catalogue.rounds();
    let (stop, signal) = stop_signal();
    let running = tokio::spawn({
        let catalogue = catalogue.clone();
        async move { catalogue.run(signal).await }
    });
    within_a_while(rounds.wait_for(|rounds| rounds.failed_in_a_row == 1))
        .await
        .unwrap();
    assert!(!*failing.lock().unwrap());
    assert_eq!(lane.watermarks(), []);
    world.round(&mut rounds).await;
    assert_eq!(lane.watermarks(), [(GammaOrder::CreatedAt, second(20))]);
    stop.stop();
    within_a_while(running).await.unwrap();
    let handed: Vec<ConditionId> = listings
        .handed
        .lock()
        .unwrap()
        .iter()
        .map(|(_, condition)| *condition)
        .collect();
    let new: Vec<ConditionId> = (1..=20).rev().map(condition).collect();
    assert_eq!(handed, new, "each once");
}

#[tokio::test]
async fn closures_read_before_a_late_sample_are_baseline_down_to_the_newest_closures_overlap() {
    let world = World::new().await;
    // An empty store: the sync samples `updatedAt` at 100 s, and 25 markets closed from 60 s
    // down to 36 s, before it.
    let second = |seconds: i64| UtcMillis::from_millis(START.as_millis() + seconds * 1_000);
    let sampled = second(100);
    let closures: Vec<Value> = (1..=25)
        .map(|n| gamma_closed(n, second(61 - i64::from(n))))
        .collect();
    let sample = page(vec![gamma_market(30, sampled, sampled)]);
    let walk = page(vec![gamma_market(30, sampled, sampled)]);
    world.gamma.on("/markets/keyset", move |request| {
        match param(request, "order") {
            Some("updatedAt") => ok(&sample),
            None => ok(&walk),
            Some("closedTime") => paged(request, &closures),
            Some(_) => ok(EMPTY_PAGE),
        }
    });
    let lane = Lane::new(Arc::clone(&world.store));
    let listings = Arc::new(Listings::default());
    let catalogue = world.catalogue(world.resolver(), Arc::clone(&lane));
    catalogue.set_listener(Arc::clone(&listings) as Arc<dyn CatalogueListener>);
    let mut rounds = catalogue.rounds();
    let (stop, signal) = stop_signal();
    let running = tokio::spawn({
        let catalogue = catalogue.clone();
        async move { catalogue.run(signal).await }
    });
    within_a_while(rounds.wait_for(|rounds| rounds.last_complete.is_some()))
        .await
        .unwrap();
    world.round(&mut rounds).await;
    stop.stop();
    within_a_while(running).await.unwrap();
    assert!(
        listings.handed.lock().unwrap().is_empty(),
        "historical closures sent: {:?}",
        listings.handed.lock().unwrap()
    );
}

#[tokio::test]
async fn a_market_with_no_created_at_is_skipped_and_the_read_walks_on() {
    let world = World::new().await;
    synced_at(&world, START).await;
    let second = |seconds: i64| UtcMillis::from_millis(START.as_millis() + seconds * 1_000);
    // A burst of 25 new markets; market 10, on the first page, has no `createdAt`.
    let created: Vec<Value> = (1..=25)
        .map(|n| {
            let at = second(200 - i64::from(n) * 6);
            let mut market = gamma_market(n, at, at);
            if n == 10
                && let Some(fields) = market.as_object_mut()
            {
                fields.remove("createdAt");
            }
            market
        })
        .collect();
    world.gamma.on("/markets/keyset", move |request| {
        match param(request, "order") {
            Some("createdAt") => paged(request, &created),
            _ => ok(EMPTY_PAGE),
        }
    });
    let lane = Lane::new(Arc::clone(&world.store));
    let listings = Arc::new(Listings::default());
    let catalogue = world.catalogue(world.resolver(), Arc::clone(&lane));
    catalogue.set_listener(Arc::clone(&listings) as Arc<dyn CatalogueListener>);
    let mut rounds = catalogue.rounds();
    let (stop, signal) = stop_signal();
    let running = tokio::spawn({
        let catalogue = catalogue.clone();
        async move { catalogue.run(signal).await }
    });
    within_a_while(rounds.wait_for(|rounds| rounds.last_complete.is_some()))
        .await
        .unwrap();
    stop.stop();
    within_a_while(running).await.unwrap();
    let handed: Vec<ConditionId> = listings
        .handed
        .lock()
        .unwrap()
        .iter()
        .map(|(_, condition)| *condition)
        .collect();
    let listed: Vec<ConditionId> = (1..=25).filter(|n| *n != 10).map(condition).collect();
    assert_eq!(handed, listed);
}

#[tokio::test]
async fn a_capped_closures_baseline_keeps_the_next_round_from_taking_markets_it_has_not_reached() {
    let world = World::new().await;
    world
        .commit_cursor(SourceCursor::GammaWatermark {
            order: GammaOrder::UpdatedAt,
            newest: START,
        })
        .await;
    // 1,001 markets closed in the same millisecond since the sync's sample: one more than a
    // round's baseline pages.
    let tied = UtcMillis::from_millis(START.as_millis() + 60_000);
    let numbers = CLOSED_BEFORE..CLOSED_BEFORE + 1_001;
    let closures: Vec<Value> = numbers
        .clone()
        .map(|n| {
            let mut market = busy_market(CLOSED, n, 0, START);
            market["closedTime"] = json!(iso(tied));
            market
        })
        .collect();
    world.gamma.on("/markets/keyset", move |request| {
        match param(request, "order") {
            Some("closedTime") => paged(request, &closures),
            _ => ok(EMPTY_PAGE),
        }
    });
    let lane = Lane::new(Arc::clone(&world.store));
    let listings = Arc::new(Listings::default());
    let catalogue = world.catalogue(world.resolver(), Arc::clone(&lane));
    catalogue.set_listener(Arc::clone(&listings) as Arc<dyn CatalogueListener>);
    let mut rounds = catalogue.rounds();
    let (stop, signal) = stop_signal();
    let running = tokio::spawn({
        let catalogue = catalogue.clone();
        async move { catalogue.run(signal).await }
    });
    within_a_while(rounds.wait_for(|rounds| rounds.last_complete.is_some()))
        .await
        .unwrap();
    assert_eq!(lane.watermarks(), []);
    world.round(&mut rounds).await;
    assert_eq!(lane.watermarks(), [(GammaOrder::ClosedTime, tied)]);
    stop.stop();
    within_a_while(running).await.unwrap();
    assert!(
        listings.handed.lock().unwrap().is_empty(),
        "taken as news: {:?}",
        listings.handed.lock().unwrap()
    );
    let conditions: Vec<ConditionId> = numbers.map(|n| busy_condition(CLOSED, n)).collect();
    let stored = world.store.markets(&conditions).await.unwrap();
    assert_eq!(stored.len(), 1_001);
    assert!(stored.iter().all(|market| market.closed));
}

#[tokio::test]
async fn a_closures_baseline_stops_by_its_first_timed_market_not_an_untimed_one_before_it() {
    let world = World::new().await;
    // The probe of the closures baseline, with a closed market Gamma gives no `closedTime`
    // listed first.
    let second = |seconds: i64| UtcMillis::from_millis(START.as_millis() + seconds * 1_000);
    let sampled = second(100);
    let mut untimed = gamma_closed(26, second(99));
    if let Some(fields) = untimed.as_object_mut() {
        fields.remove("closedTime");
    }
    let closures: Vec<Value> = std::iter::once(untimed)
        .chain((1..=25).map(|n| gamma_closed(n, second(61 - i64::from(n)))))
        .collect();
    let sample = page(vec![gamma_market(30, sampled, sampled)]);
    let walk = page(vec![gamma_market(30, sampled, sampled)]);
    world.gamma.on("/markets/keyset", move |request| {
        match param(request, "order") {
            Some("updatedAt") => ok(&sample),
            None => ok(&walk),
            Some("closedTime") => paged(request, &closures),
            Some(_) => ok(EMPTY_PAGE),
        }
    });
    let lane = Lane::new(Arc::clone(&world.store));
    let listings = Arc::new(Listings::default());
    let catalogue = world.catalogue(world.resolver(), Arc::clone(&lane));
    catalogue.set_listener(Arc::clone(&listings) as Arc<dyn CatalogueListener>);
    let mut rounds = catalogue.rounds();
    let (stop, signal) = stop_signal();
    let running = tokio::spawn({
        let catalogue = catalogue.clone();
        async move { catalogue.run(signal).await }
    });
    within_a_while(rounds.wait_for(|rounds| rounds.last_complete.is_some()))
        .await
        .unwrap();
    world.round(&mut rounds).await;
    stop.stop();
    within_a_while(running).await.unwrap();
    assert!(
        listings.handed.lock().unwrap().is_empty(),
        "historical closures sent: {:?}",
        listings.handed.lock().unwrap()
    );
}

#[tokio::test]
async fn a_first_created_at_read_walks_past_a_page_of_rejected_markets() {
    let world = World::new().await;
    world
        .commit_cursor(SourceCursor::GammaWatermark {
            order: GammaOrder::UpdatedAt,
            newest: START,
        })
        .await;
    let second = |seconds: i64| UtcMillis::from_millis(START.as_millis() + seconds * 1_000);
    // A full first page of rows that do not parse, then one that does.
    let mut created: Vec<Value> = (1..=20)
        .map(|n| {
            let mut market = gamma_market(n, second(50), second(50));
            market["conditionId"] = json!("not a condition");
            market
        })
        .collect();
    created.push(gamma_market(21, second(40), second(40)));
    let served = Arc::new(Mutex::new(created));
    let serving = Arc::clone(&served);
    world.gamma.on("/markets/keyset", move |request| {
        match param(request, "order") {
            Some("createdAt") => paged(request, &serving.lock().unwrap()),
            _ => ok(EMPTY_PAGE),
        }
    });
    let lane = Lane::new(Arc::clone(&world.store));
    let listings = Arc::new(Listings::default());
    let catalogue = world.catalogue(world.resolver(), Arc::clone(&lane));
    catalogue.set_listener(Arc::clone(&listings) as Arc<dyn CatalogueListener>);
    let mut rounds = catalogue.rounds();
    let (stop, signal) = stop_signal();
    let running = tokio::spawn({
        let catalogue = catalogue.clone();
        async move { catalogue.run(signal).await }
    });
    within_a_while(rounds.wait_for(|rounds| rounds.last_complete.is_some()))
        .await
        .unwrap();
    assert_eq!(lane.watermarks(), [(GammaOrder::CreatedAt, second(40))]);

    // A new market next round is news.
    served
        .lock()
        .unwrap()
        .insert(0, gamma_market(22, second(60), second(60)));
    world.round(&mut rounds).await;
    stop.stop();
    within_a_while(running).await.unwrap();
    assert_eq!(
        *listings.handed.lock().unwrap(),
        [(GammaOrder::CreatedAt, condition(22))]
    );
}

/// U67: the live-like Gamma fake of the bandwidth test at live rates, its rows newest first. New markets come one
/// every 4 s and 40 more in a burst at 8 s past each hour, as hourly series list; one in 10 of
/// the steady ones is shown late, 8 s after its `createdAt`, behind newer markets, as live
/// Gamma shows about one in ten by up to 6 s. Closures come one every 3 s and 60 more at every
/// quarter hour, as short crypto markets close, and are never late (none was in the live
/// recording). [`LIVE_HISTORY`] of each come before [`START`].
const LIVE_HISTORY: i64 = 300;
const LIVE_CREATED: u8 = 0x21;
const LIVE_CLOSED: u8 = 0x22;
const LIVE_HOUR: Duration = Duration::from_secs(3_600);

/// One market of the live-like fake: its time in its ordering, when Gamma starts listing it,
/// and its condition.
#[derive(Clone, Copy, Debug)]
struct LiveRow {
    at: UtcMillis,
    shown: UtcMillis,
    condition: ConditionId,
}

/// The rows of `kind` over [`LIVE_HOUR`]: one every `every_ms`, and `burst` more `spaced_ms`
/// apart from `burst_at_ms` into every `burst_every_ms`; every `late_every`th steady one (if
/// any) is shown 8 s late. No two share a time.
#[cfg(test)]
fn live_rows(
    kind: u8,
    every_ms: i64,
    late_every: Option<i64>,
    (burst, burst_every_ms, burst_at_ms, spaced_ms): (i64, i64, i64, i64),
) -> Vec<LiveRow> {
    let span = i64::try_from(LIVE_HOUR.as_millis()).unwrap();
    let millis = |offset: i64| UtcMillis::from_millis(START.as_millis() + offset);
    let mut n = 0_u32;
    let mut next = || {
        n += 1;
        busy_condition(kind, n)
    };
    let mut rows = Vec::new();
    for k in -LIVE_HISTORY..=span / every_ms {
        let at = millis(k * every_ms + every_ms / 8);
        let late = late_every.is_some_and(|late| k > 0 && k % late == 0);
        let shown = if late {
            at.saturating_add(Duration::from_secs(8))
        } else {
            at
        };
        rows.push(LiveRow {
            at,
            shown,
            condition: next(),
        });
    }
    for period in 0..span / burst_every_ms {
        for i in 0..burst {
            let at = millis(period * burst_every_ms + burst_at_ms + i * spaced_ms);
            rows.push(LiveRow {
                at,
                shown: at,
                condition: next(),
            });
        }
    }
    rows.sort_unstable_by_key(|row| std::cmp::Reverse(row.at));
    rows
}

/// The live-like fake's page of `rows` at `now`: `limit` listed rows from `offset`, and the
/// next page's offset.
#[cfg(test)]
fn live_page(
    rows: &[LiveRow],
    now: UtcMillis,
    limit: usize,
    offset: usize,
) -> (Vec<LiveRow>, Option<String>) {
    let from = rows.partition_point(|row| row.at > now);
    let mut listed = rows[from..]
        .iter()
        .filter(|row| row.shown <= now)
        .skip(offset);
    let page: Vec<LiveRow> = listed.by_ref().take(limit).copied().collect();
    let next = listed
        .next()
        .map(|_| offset.saturating_add(page.len()).to_string());
    (page, next)
}

/// A live-like row as Gamma lists it, open or closed.
#[cfg(test)]
fn live_market(row: &LiveRow, closed: bool) -> Value {
    let tokens = busy_tokens(row.condition).map(|token| token.to_string());
    let created = if closed {
        UtcMillis::from_millis(START.as_millis() - 100_000_000)
    } else {
        row.at
    };
    let mut market = json!({
        "id": row.condition.to_string(),
        "question": "Live market?",
        "conditionId": row.condition.to_string(),
        "version": "v1",
        "closed": closed,
        "createdAt": iso(created),
        "updatedAt": iso(row.at),
        "outcomes": "[\"Yes\",\"No\"]",
        "clobTokenIds": serde_json::to_string(&tokens).unwrap(),
        "tags": [{"id": "2", "slug": "politics", "label": "Politics"}],
    });
    if closed {
        market["closedTime"] = json!(iso(row.at));
    }
    market
}

/// What the live-like fake served: requests, markets and body bytes.
#[derive(Clone, Copy, Debug, Default)]
struct Served {
    requests: usize,
    markets: usize,
    bytes: usize,
}

/// Records each market an incremental read hands on, with the clock's time.
#[derive(Debug)]
struct Timed {
    clock: ManualClock,
    handed: Mutex<Vec<(GammaOrder, ConditionId, UtcMillis)>>,
}

impl CatalogueListener for Timed {
    fn facts<'a>(
        &'a self,
        order: GammaOrder,
        markets: &'a [CatalogueMarket],
    ) -> BoxFuture<'a, Vec<FactsItem>> {
        let now = self.clock.now();
        self.handed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend(
                markets
                    .iter()
                    .map(|market| (order, market.condition_id, now)),
            );
        Box::pin(async { Vec::new() })
    }
}

/// The most markets an hour of incremental reads may read from the live-like fake. Measured
/// (U67): 7,433 markets in 778 pages. The reads before U67, which read the whole 30 s overlap,
/// at least 20 markets, every 10 s per ordering, read 15,580 markets in 779 pages.
const LIVE_HOUR_MAX_MARKETS: usize = 9_000;

/// The most body bytes the same hour may download from the fake, whose markets are about 590
/// bytes (live ones about 8.5 KB). Measured (U67): 4.37 MB; before U67, 9.12 MB.
const LIVE_HOUR_MAX_BYTES: usize = 5_300_000;

/// The most pages the same hour may read: no more than the reads before U67 did (779).
const LIVE_HOUR_MAX_PAGES: usize = 800;

#[tokio::test]
async fn an_hour_at_live_rates_reads_a_bounded_number_of_markets_and_finds_each_new_one_once() {
    let world = World::new().await;
    synced_at(&world, START).await;
    let created = Arc::new(live_rows(
        LIVE_CREATED,
        4_000,
        Some(10),
        (40, 3_600_000, 8_050, 100),
    ));
    let closed = Arc::new(live_rows(LIVE_CLOSED, 3_000, None, (60, 900_000, 125, 50)));
    let served = Arc::new(Mutex::new(Served::default()));
    {
        let (created, closed, served) = (
            Arc::clone(&created),
            Arc::clone(&closed),
            Arc::clone(&served),
        );
        let clock = world.clock.clone();
        world.gamma.on("/markets/keyset", move |request| {
            let limit: usize = param(request, "limit").unwrap().parse().unwrap();
            let offset: usize = param(request, "after_cursor").map_or(0, |at| at.parse().unwrap());
            let (rows, is_closed) = match param(request, "order") {
                Some("createdAt") => (created.as_slice(), false),
                Some("closedTime") => (closed.as_slice(), true),
                _ => (&[][..], false),
            };
            let (page, next) = live_page(rows, clock.now(), limit, offset);
            let markets: Vec<Value> = page.iter().map(|row| live_market(row, is_closed)).collect();
            let body =
                serde_json::to_vec(&json!({"markets": markets, "next_cursor": next})).unwrap();
            let mut served = served.lock().unwrap();
            served.requests += 1;
            served.markets += page.len();
            served.bytes += body.len();
            drop(served);
            ok(&body)
        });
    }
    let timed = Arc::new(Timed {
        clock: world.clock.clone(),
        handed: Mutex::new(Vec::new()),
    });
    let lane = Lane::new(Arc::clone(&world.store));
    let catalogue = world.catalogue(world.resolver(), lane);
    catalogue.set_listener(Arc::clone(&timed) as Arc<dyn CatalogueListener>);
    let mut rounds = catalogue.rounds();
    let (stop, signal) = stop_signal();
    let running = tokio::spawn({
        let catalogue = catalogue.clone();
        async move { catalogue.run(signal).await }
    });
    within_a_while(rounds.wait_for(|rounds| rounds.last_complete == Some(START)))
        .await
        .unwrap();
    for _ in 0..LIVE_HOUR.as_secs() / CATALOGUE_EVERY.as_secs() {
        world.round(&mut rounds).await;
        let so_far = *served.lock().unwrap();
        assert!(
            so_far.markets <= LIVE_HOUR_MAX_MARKETS
                && so_far.bytes <= LIVE_HOUR_MAX_BYTES
                && so_far.requests <= LIVE_HOUR_MAX_PAGES,
            "{so_far:?} by {} s",
            (world.clock.now().as_millis() - START.as_millis()) / 1_000
        );
    }
    let end = world.clock.now();
    stop.stop();
    within_a_while(running).await.unwrap();

    // Each market listed or closed since 30 s before the start is handed once: those in time
    // within one round of Gamma listing them, the late ones by the next overlap read.
    let handed = timed.handed.lock().unwrap().clone();
    let from = START.saturating_sub(Duration::from_secs(30));
    for (order, rows) in [
        (GammaOrder::CreatedAt, &created),
        (GammaOrder::ClosedTime, &closed),
    ] {
        let mut got: Vec<(ConditionId, UtcMillis)> = handed
            .iter()
            .filter(|(of, _, _)| *of == order)
            .map(|(_, condition, at)| (*condition, *at))
            .collect();
        got.sort_unstable();
        let mut want: Vec<&LiveRow> = rows
            .iter()
            .filter(|row| row.at >= from && row.shown <= end)
            .collect();
        want.sort_unstable_by_key(|row| row.condition);
        assert_eq!(
            got.iter()
                .map(|(condition, _)| *condition)
                .collect::<Vec<_>>(),
            want.iter().map(|row| row.condition).collect::<Vec<_>>(),
            "{order:?}: each once"
        );
        for ((_, at), row) in got.iter().zip(&want) {
            let waited = at.as_millis() - row.shown.max(START).as_millis();
            let late = row.shown > row.at;
            let most = if late { 70_000 } else { 10_000 };
            assert!(
                waited <= most,
                "{order:?} {row:?} handed {waited} ms after it was listed"
            );
        }
    }
}
