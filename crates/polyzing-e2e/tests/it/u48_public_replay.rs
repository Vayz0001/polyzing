//! U48: the wired app replays stored public rows through the tenant's own follows, so a dry run
//! of a public trigger reports partial coverage instead of none.

#![cfg(test)]

use std::sync::Arc;
use std::time::Duration;

use polyzing_app::config::core::{BIND, DATA_DIR, DATABASE_FILE};
use polyzing_app::config::sources::SOURCES;
use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::event::envelope::{Envelope, Finality, SchemaVersion, SourceRef};
use polyzing_core::event::fact::{ChainId, ContentHash};
use polyzing_core::event::json::event_v1;
use polyzing_core::event::kinds::{EventKind, MarketLink, Role, TradeLeg};
use polyzing_core::ids::{BlockNumber, EventId, ProtocolVersion, TokenId, TxHash, Wallet};
use polyzing_core::money::{Price, Shares, Side, Usdc};
use polyzing_core::severity::Scope;
use polyzing_core::time::parse_rfc3339;
use polyzing_e2e::app::{Auth, Client, InProcess, Method};
use polyzing_e2e::scenario::PASSWORD;
use polyzing_store::batch::{Batch, BatchCommitter, BatchItem, BatchLane};
use polyzing_store::events::{EventOrigin, NewEvent};
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::tempdir::TempDir;
use serde_json::{Value, json};

const SCHEMA: &str = "polyzing.rule/v1";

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

fn row(event: &Envelope) -> NewEvent {
    let payload = event_v1(event).unwrap();
    NewEvent {
        id: event.id,
        origin: EventOrigin::Public,
        fact_key: event.fact_key.clone(),
        revision: event.revision,
        kind: event.kind.type_name().to_owned(),
        occurred_at: event.occurred_at,
        observed_at: event.observed_at,
        content_hash: ContentHash::of_json(&payload["payload"]),
        payload,
    }
}

fn rule(name: &str, trigger: &Value) -> Value {
    let mut rule = json!({"schema": SCHEMA, "name": name, "trigger": trigger, "routes": []});
    if trigger["kind"] == "trade" {
        rule["where"] = json!({"field": "trade.notional_usd", "op": "gt", "value": "10"});
    }
    rule
}

#[tokio::test]
async fn a_dry_run_replays_stored_legs_of_followed_wallets_only() {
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
    let session = client.login(PASSWORD).await.unwrap();
    let list = client
        .send(
            Method::POST,
            "/v1/lists",
            Auth::Session(&session),
            Some(&json!({"name": "Whales", "kind": "wallets"})),
        )
        .await
        .unwrap();
    assert_eq!(list.status, 201, "{}", list.text());
    let members = format!("/v1/lists/{}/members", list.json()["id"].as_str().unwrap());
    let added = client
        .send(
            Method::POST,
            &members,
            Auth::Session(&session),
            Some(&json!({"members": [{"item": {"wallet": wallet(1).to_string()}}]})),
        )
        .await
        .unwrap();
    assert!(added.status < 300, "{}", added.text());
    app.stop().await.unwrap().unwrap();

    // Public rows land only through the single writer, so they go in while the app is stopped.
    let now = clock.now();
    let followed = leg(1, now.saturating_sub(Duration::from_secs(3_600)));
    let unfollowed = leg(2, now.saturating_sub(Duration::from_secs(1_800)));
    let store = SqliteStore::open(&data.join(DATABASE_FILE), Arc::new(clock.clone()))
        .await
        .unwrap();
    store
        .commit_batch(Batch {
            items: vec![
                BatchItem::Event(row(&followed)),
                BatchItem::Event(row(&unfollowed)),
            ],
            lane: BatchLane::Facts,
        })
        .await
        .unwrap();
    store.close().await.unwrap();

    let app = InProcess::start(env, Arc::new(clock.clone()))
        .await
        .unwrap();
    let client = Client::new(app.addr()).unwrap();
    let session = client.login(PASSWORD).await.unwrap();
    let dry_run = async |trigger: Value| {
        let body = json!({"rule": rule("Tuning", &trigger)});
        let answer = client
            .send(
                Method::POST,
                "/v1/rules/dry-run",
                Auth::Session(&session),
                Some(&body),
            )
            .await
            .unwrap();
        assert_eq!(answer.status, 200, "{}", answer.text());
        answer.json()
    };

    let trades = dry_run(json!({"kind": "trade", "markets": "any"})).await;
    assert_eq!(trades["coverage"], "partial", "{trades}");
    assert_eq!(trades["scanned"], 1, "{trades}");
    assert_eq!(trades["matches"], 1, "{trades}");
    assert_eq!(trades["results"][0]["event_id"], followed.id.to_string());
    assert!(!trades.to_string().contains(&unfollowed.id.to_string()));
    assert_eq!(trades["suggest_shadow"], false, "{trades}");

    // Nothing stored covers resolutions: the honest answer stays none, with the shadow hint.
    let resolutions = dry_run(json!({"kind": "market.resolution", "markets": "any"})).await;
    assert_eq!(resolutions["coverage"], "none", "{resolutions}");
    // The followed leg is read and skipped: scanned counts rows read, matches what fit the rule.
    assert_eq!(resolutions["scanned"], 1, "{resolutions}");
    assert_eq!(resolutions["matches"], 0, "{resolutions}");
    assert_eq!(resolutions["suggest_shadow"], true, "{resolutions}");

    app.stop().await.unwrap().unwrap();
}
