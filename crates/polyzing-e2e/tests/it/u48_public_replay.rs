//! U48: the wired app reads stored public rows only through the tenant's own records. A dry run
//! of a public trigger replays the legs the tenant's alerts named and reports partial coverage,
//! never another leg, and decides them in the order the engine committed them; and a shadow book rule's crossing, with its book shard on the fake CLOB,
//! shows on the editor's shadow panel as counted but not shown, with no alert and no delivery.

#![cfg(test)]

use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use polyzing_app::config::core::{BIND, DATA_DIR, DATABASE_FILE};
use polyzing_app::config::sources::{
    CLOB_URL, CLOB_WS_URL, DATA_API_URL, GAMMA_URL, RPC_HTTPS, RPC_WSS, SOURCES,
};
use polyzing_core::clock::{Clock, SystemClock, UtcMillis};
use polyzing_core::event::alert::{AlertTransition, TransitionKind, alert_id, transition_id};
use polyzing_core::event::envelope::{Envelope, Finality, SchemaVersion, SourceRef};
use polyzing_core::event::fact::{ChainId, ContentHash};
use polyzing_core::event::json::event_v1;
use polyzing_core::event::kinds::{EventKind, MarketLink, Role, TradeLeg};
use polyzing_core::ids::{
    BlockNumber, EventId, ProtocolVersion, RuleId, RuleVersion, TenantId, TokenId, TxHash, Wallet,
};
use polyzing_core::money::{Price, Shares, Side, Usdc};
use polyzing_core::rules::firing::Suppression;
use polyzing_core::severity::{Scope, Severity};
use polyzing_core::time::parse_rfc3339;
use polyzing_e2e::app::{Auth, Client, InProcess, Method, Session};
use polyzing_e2e::scenario::{PASSWORD, wait_for};
use polyzing_store::alerts::{AlertOrigin, NewAlert};
use polyzing_store::batch::{Batch, BatchCommitter, BatchItem, BatchLane};
use polyzing_store::events::{EventOrigin, NewEvent};
use polyzing_store::rules::RuleStateStore;
use polyzing_store::tenancy::TenantStore;
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::fake_clob::FakeClob;
use polyzing_testkit::fake_data_api::FakeDataApi;
use polyzing_testkit::fake_gamma::FakeGamma;
use polyzing_testkit::fake_rpc::FakeRpc;
use polyzing_testkit::tempdir::TempDir;
use serde_json::{Map, Value, json};

const SCHEMA: &str = "polyzing.rule/v1";

/// The longest a part may take to start, in real time.
const PATIENCE: Duration = Duration::from_secs(30);

fn wallet(n: u8) -> Wallet {
    Wallet::from_bytes([n; 20])
}

/// A public taker buy of 900 USDC by wallet `n`, `at`, as the chain source stores it.
fn leg(n: u8, at: UtcMillis) -> Envelope {
    let mut token = [0; 32];
    token[31] = n;
    let leg = TradeLeg {
        protocol: ProtocolVersion::PmV2,
        exchange: Wallet::from_bytes([0xe0; 20]),
        tx: TxHash::from_bytes([n; 32]),
        block: BlockNumber::new(u64::from(n)),
        block_hash: None,
        wallet: wallet(n),
        role: Role::Taker,
        side: Side::Buy,
        token: TokenId::from_be_bytes(token),
        shares: Shares::from_micros(1_800_000_000).unwrap(),
        notional: Usdc::from_micros(900_000_000).unwrap(),
        price: Price::from_micros(500_000).unwrap(),
        fills: 1,
        market: MarketLink::Unknown,
    };
    Envelope {
        schema: SchemaVersion::V1,
        id: EventId::new(at),
        fact_key: leg.fact_key(ChainId::POLYGON),
        revision: 0,
        scope: Scope::Public,
        source: SourceRef::Chain {
            provider: "test".to_owned(),
        },
        occurred_at: at,
        observed_at: at,
        finality: Finality::Pending,
        delayed: false,
        kind: EventKind::TradeLeg(leg),
    }
}

fn row(event: &Envelope) -> BatchItem {
    let payload = event_v1(event).unwrap();
    BatchItem::Event(NewEvent {
        id: event.id,
        origin: EventOrigin::Public,
        fact_key: event.fact_key.clone(),
        revision: event.revision,
        kind: event.kind.type_name().to_owned(),
        occurred_at: event.occurred_at,
        observed_at: event.observed_at,
        content_hash: ContentHash::of_json(&payload["payload"]),
        payload,
    })
}

/// The alert a rule of the only tenant raised on `event`, its fired transition naming the row.
fn alert(tenant: TenantId, event: &Envelope) -> BatchItem {
    let rule = RuleId::new(event.observed_at);
    let id = alert_id(tenant, rule, &event.fact_key);
    BatchItem::Alert(NewAlert {
        tenant,
        fact_key: event.fact_key.clone(),
        fact_revision: 0,
        content_hash: ContentHash::of_json(&event_v1(event).unwrap()["payload"]),
        finality: event.finality,
        origin: AlertOrigin::Rule,
        fired: AlertTransition {
            alert_id: id,
            id: transition_id(id, NonZeroU32::MIN),
            n: NonZeroU32::MIN,
            kind: TransitionKind::Fired,
            at: event.observed_at,
            rule_id: rule,
            rule_version: RuleVersion::FIRST,
            severity: Severity::Info,
            facts: Map::new(),
            corrects: None,
        },
        event: Some(event.id),
        deliveries: Vec::new(),
    })
}

fn rule(name: &str, trigger: &Value) -> Value {
    let mut rule = json!({"schema": SCHEMA, "name": name, "trigger": trigger, "routes": []});
    if trigger["kind"] == "trade" {
        rule["where"] = json!({"field": "trade.notional_usd", "op": "gt", "value": "10"});
    }
    rule
}

async fn logged_in(app: &InProcess) -> (Client, Session) {
    let client = Client::new(app.addr()).unwrap();
    let session = client.login(PASSWORD).await.unwrap();
    (client, session)
}

/// The app over a fresh data dir with its setup done and the rows `rows` makes for its tenant
/// committed while it was stopped, started again; its clock stands at noon on 2026-01-05.
async fn with_rows(rows: impl FnOnce(TenantId) -> Vec<BatchItem>) -> (TempDir, InProcess) {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let clock = ManualClock::new(parse_rfc3339("2026-01-05T12:00:00Z").unwrap());
    let env = vec![
        (DATA_DIR, data.to_str().unwrap().to_owned()),
        (BIND, "127.0.0.1:0".to_owned()),
        (SOURCES, "none".to_owned()),
    ];
    let app = InProcess::start(env.clone(), Arc::new(clock.clone()))
        .await
        .unwrap();
    let client = Client::new(app.addr()).unwrap();
    let token = std::fs::read_to_string(data.join("setup-token")).unwrap();
    client.setup(token.trim_end(), PASSWORD).await.unwrap();
    app.stop().await.unwrap().unwrap();

    // Public rows land only through the single writer, so they go in while the app is stopped.
    let store = SqliteStore::open(&data.join(DATABASE_FILE), Arc::new(clock.clone()))
        .await
        .unwrap();
    let tenant = store.tenants().await.unwrap()[0].id;
    store
        .commit_batch(Batch {
            items: rows(tenant),
            lane: BatchLane::Facts,
        })
        .await
        .unwrap();
    store.close().await.unwrap();

    let app = InProcess::start(env, Arc::new(clock.clone()))
        .await
        .unwrap();
    (dir, app)
}

/// A dry run of `rule` posted with `session`.
async fn post_dry_run(client: &Client, session: &Session, rule: &Value) -> Value {
    let body = json!({"rule": rule});
    let answer = client
        .send(
            Method::POST,
            "/v1/rules/dry-run",
            Auth::Session(session),
            Some(&body),
        )
        .await
        .unwrap();
    assert_eq!(answer.status, 200, "{}", answer.text());
    answer.json()
}

#[tokio::test]
async fn a_dry_run_replays_only_the_legs_the_tenants_alerts_named() {
    let now = parse_rfc3339("2026-01-05T12:00:00Z").unwrap();
    let alerted = leg(1, now.saturating_sub(Duration::from_secs(3_600)));
    let unnamed = leg(2, now.saturating_sub(Duration::from_secs(1_800)));
    let (_dir, app) =
        with_rows(|tenant| vec![row(&alerted), row(&unnamed), alert(tenant, &alerted)]).await;
    let (client, session) = logged_in(&app).await;
    let dry_run =
        async |trigger: Value| post_dry_run(&client, &session, &rule("Tuning", &trigger)).await;

    let trades = dry_run(json!({"kind": "trade", "markets": "any"})).await;
    assert_eq!(trades["coverage"], "partial", "{trades}");
    assert_eq!(trades["scanned"], 1, "{trades}");
    assert_eq!(trades["matches"], 1, "{trades}");
    assert_eq!(trades["results"][0]["event_id"], alerted.id.to_string());
    assert!(!trades.to_string().contains(&unnamed.id.to_string()));
    // Partial coverage still points at shadow, the way to test a new public rule.
    assert_eq!(trades["suggest_shadow"], true, "{trades}");
    assert!(
        trades["hint"]
            .as_str()
            .is_some_and(|hint| hint.contains("your rules already recorded")),
        "{trades}"
    );

    // Nothing stored covers resolutions: the answer stays none, with the shadow hint.
    let resolutions = dry_run(json!({"kind": "market.resolution", "markets": "any"})).await;
    assert_eq!(resolutions["coverage"], "none", "{resolutions}");
    assert_eq!(resolutions["matches"], 0, "{resolutions}");
    assert_eq!(resolutions["suggest_shadow"], true, "{resolutions}");

    app.stop().await.unwrap().unwrap();
}

#[tokio::test]
async fn a_dry_run_decides_public_rows_in_the_order_the_engine_committed_them() {
    let now = parse_rfc3339("2026-01-05T12:00:00Z").unwrap();
    let ago = |minutes: u64| now.saturating_sub(Duration::from_secs(minutes * 60));
    let observed = |mut event: Envelope, at: UtcMillis| {
        event.observed_at = at;
        event
    };
    // The newer block was observed first; the older one later, and then two legs observed
    // together, committed in this order, the first with the larger id.
    let newer_block = observed(leg(1, ago(20)), ago(15));
    let older_block = observed(leg(2, ago(30)), ago(10));
    let mut ids = [EventId::new(ago(5)), EventId::new(ago(5))];
    ids.sort_unstable();
    let mut tie_first = observed(leg(3, ago(6)), ago(5));
    tie_first.id = ids[1];
    let mut tie_second = observed(leg(4, ago(7)), ago(5));
    tie_second.id = ids[0];
    let order = [&newer_block, &older_block, &tie_first, &tie_second];
    let (_dir, app) = with_rows(|tenant| {
        let mut items: Vec<BatchItem> = order.iter().map(|event| row(event)).collect();
        items.extend(order.iter().map(|event| alert(tenant, event)));
        items
    })
    .await;
    let (client, session) = logged_in(&app).await;
    let mut once = rule("Once", &json!({"kind": "trade", "markets": "any"}));
    once["frequency"] = json!({"mode": "once"});
    let answer = post_dry_run(&client, &session, &once).await;
    let decided: Vec<(&str, &str)> = answer["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|result| {
            (
                result["event_id"].as_str().unwrap(),
                result["trace"]["decision"].as_str().unwrap(),
            )
        })
        .collect();
    let ids: Vec<String> = order.iter().map(|event| event.id.to_string()).collect();
    assert_eq!(
        decided,
        [
            (ids[0].as_str(), "fires"),
            (ids[1].as_str(), "suppressed"),
            (ids[2].as_str(), "suppressed"),
            (ids[3].as_str(), "suppressed"),
        ],
        "{answer}"
    );
    app.stop().await.unwrap().unwrap();
}

// --- A shadow book rule on the fake CLOB ----------------------------------------------------------

/// The token the book rule watches, and the market its frames name.
const BOOK_TOKEN: &str = "12345";
const BOOK_MARKET: &str = "0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

/// `BOOK_TOKEN`'s book at `at` with a best bid of 0.60, then that bid gone: the best bid falls
/// to 0.50 within the minute.
fn falling_bid(at: UtcMillis) -> [String; 2] {
    let stamp = at.as_millis().to_string();
    [
        json!({
            "event_type": "book", "market": BOOK_MARKET, "asset_id": BOOK_TOKEN,
            "timestamp": stamp, "hash": "0",
            "bids": [{"price": "0.50", "size": "100"}, {"price": "0.60", "size": "100"}],
            "asks": [{"price": "0.70", "size": "100"}],
            "tick_size": "0.01", "last_trade_price": "0.6",
        })
        .to_string(),
        json!({
            "event_type": "price_change", "market": BOOK_MARKET, "timestamp": stamp,
            "price_changes": [{
                "asset_id": BOOK_TOKEN, "price": "0.60", "size": "0", "side": "BUY", "hash": "0",
                "best_bid": "0.50", "best_ask": "0.70",
            }],
        })
        .to_string(),
    ]
}

/// Whether a CLOB socket's messages so far leave `BOOK_TOKEN` subscribed.
fn watches_the_token(messages: &[Value]) -> bool {
    let mut subscribed = false;
    for message in messages {
        let names = message["assets_ids"]
            .as_array()
            .is_some_and(|ids| ids.iter().any(|id| id.as_str() == Some(BOOK_TOKEN)));
        if names {
            subscribed = message["operation"] != "unsubscribe";
        }
    }
    subscribed
}

async fn real_pause(duration: Duration) {
    SystemClock
        .sleep_until(SystemClock.now().saturating_add(duration))
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_shadow_book_rules_crossing_shows_on_its_panel_as_counted_but_not_shown() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let manual = ManualClock::new(UtcMillis::from_millis(1_796_181_499_946));
    let clock: Arc<dyn Clock> = Arc::new(manual.clone());
    let gamma = FakeGamma::spawn().await.unwrap();
    let clob = FakeClob::spawn(Arc::clone(&clock)).await.unwrap();
    let rpc = FakeRpc::spawn(Arc::clone(&clock)).await.unwrap();
    let data_api = FakeDataApi::spawn().await.unwrap();
    let env = vec![
        (DATA_DIR, data.to_str().unwrap().to_owned()),
        (BIND, "127.0.0.1:0".to_owned()),
        (DATA_API_URL, data_api.origin()),
        (GAMMA_URL, gamma.origin()),
        (CLOB_URL, clob.rest_origin()),
        (CLOB_WS_URL, clob.ws_url()),
        (RPC_WSS, rpc.ws_url()),
        (RPC_HTTPS, rpc.http_url()),
    ];
    let app = InProcess::start(env, Arc::clone(&clock)).await.unwrap();
    let client = Client::new(app.addr()).unwrap();
    let token = std::fs::read_to_string(data.join("setup-token")).unwrap();
    client.setup(token.trim_end(), PASSWORD).await.unwrap();
    let session = client.login(PASSWORD).await.unwrap();
    let call = async |method: Method, path: &str, body: Option<&Value>| {
        let reply = client
            .send(method, path, Auth::Session(&session), body)
            .await
            .unwrap();
        assert!(reply.status < 300, "{path}: {}", reply.text());
        reply
    };
    let body = json!({
        "schema": SCHEMA,
        "name": "Bid falling",
        "enabled": false,
        "trigger": {
            "kind": "book.price_move", "tokens": {"ids": [BOOK_TOKEN]}, "price": "best_bid",
            "direction": "down", "delta": "0.05", "window": "1m",
        },
        "routes": [],
    });
    let rule = call(Method::POST, "/v1/rules", Some(&body)).await.json()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let status = json!({"status": "shadow"});
    call(
        Method::POST,
        &format!("/v1/rules/{rule}/status"),
        Some(&status),
    )
    .await;

    // The shadow rule starts its book shard: one socket subscribes the token.
    wait_for(PATIENCE, "the token's subscription", async || {
        let open = clob.send(watches_the_token, "PONG");
        Ok(if open == 1 {
            Ok(())
        } else {
            Err(format!("{open} sockets"))
        })
    })
    .await
    .unwrap();
    for frame in falling_bid(manual.now()) {
        assert_eq!(clob.send(watches_the_token, &frame), 1);
    }

    // The engine records the crossing as a shadow suppression; the panel counts it, and says
    // why it cannot show it rather than leaving it out.
    let edit = format!("/rules/{rule}/edit");
    let page = wait_for(PATIENCE, "the shadow match on the panel", async || {
        manual.advance(Duration::from_secs(1));
        real_pause(Duration::from_millis(100)).await;
        let page = call(Method::GET, &edit, None).await.text();
        Ok(if page.contains("It matched 1 times in the last hour") {
            Ok(page)
        } else {
            Err("not yet".to_owned())
        })
    })
    .await
    .unwrap();
    assert!(
        page.contains(
            "1 of the first matches are public events that are counted but cannot be shown"
        ),
        "{page}"
    );
    assert!(!page.contains("<pre>"), "{page}");
    let alerts = call(Method::GET, "/v1/alerts", None).await.json();
    assert_eq!(alerts["alerts"], json!([]), "{alerts}");
    app.stop().await.unwrap().unwrap();

    let store = SqliteStore::open(&data.join(DATABASE_FILE), clock)
        .await
        .unwrap();
    let tenant = store.tenants().await.unwrap()[0].id;
    let suppressions = store
        .suppressions(
            tenant,
            rule.parse().unwrap(),
            NonZeroU32::MIN.saturating_add(9),
        )
        .await
        .unwrap();
    store.close().await.unwrap();
    assert_eq!(
        suppressions
            .iter()
            .map(|row| row.reason)
            .collect::<Vec<_>>(),
        [Suppression::Shadow]
    );
}
