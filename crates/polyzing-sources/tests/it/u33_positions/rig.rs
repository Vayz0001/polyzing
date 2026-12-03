//! The tracker inside the chain task (U31): balances read through `eth_call`, rows committed with
//! the finality steps, and a kill and restart between trades.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use polyzing_core::clock::Clock;
use polyzing_core::event::fact::FactKey;
use polyzing_core::ids::{TokenId, TxHash, Wallet};
use polyzing_core::seams::PositionState;
use polyzing_net::budget::{Budget, DATA_API, DATA_API_POSITIONS, DATA_API_TRADES, GAMMA_MARKETS};
use polyzing_net::http::{ClientKind, HttpClient};
use polyzing_sources::chain::contracts::ContractRegistry;
use polyzing_sources::data_api::client::DataApiClient;
use polyzing_sources::positions::tracker::PositionTracker;
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_testkit::fake_data_api::{FakeDataApi, Reply};
use polyzing_testkit::fake_rpc::RpcReply;
use serde_json::{Value, json};
use url::Url;

use crate::u31_pipeline::{Rig, Seam, Spec, following, wallet};

/// Balances by wallet and token, by the block that set them.
type Balances = Arc<Mutex<BTreeMap<(Wallet, TokenId), BTreeMap<u64, u64>>>>;

const TOKEN: u64 = 7;

fn token_id(token: u64) -> TokenId {
    let mut bytes = [0_u8; 32];
    bytes[24..].copy_from_slice(&token.to_be_bytes());
    TokenId::from_be_bytes(bytes)
}

fn bytes(text: &str) -> Vec<u8> {
    let digits = text.trim_start_matches("0x").as_bytes();
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn usize_at(data: &[u8], at: usize) -> usize {
    usize::try_from(u64::from_be_bytes(
        data[at + 24..at + 32].try_into().unwrap(),
    ))
    .unwrap()
}

/// Both fakes answer `balanceOfBatch` from `balances`, at a number or at the head.
fn answer_balances(rig: &Rig, balances: &Balances) {
    for fake in [&rig.hot, &rig.standby] {
        let (balances, model) = (Arc::clone(balances), Arc::clone(&rig.model));
        fake.on("eth_call", move |params| {
            let data = bytes(params[0]["data"].as_str().unwrap());
            let args = &data[4..];
            let (accounts, ids) = (usize_at(args, 0), usize_at(args, 32));
            let count = usize_at(args, accounts);
            let model = model.lock().unwrap_or_else(PoisonError::into_inner);
            let at = match (params[1].get("blockHash"), params[1].as_str()) {
                // Read at a hash (EIP-1898): the block the model has under it.
                (Some(hash), _) => (0..=model.head)
                    .rev()
                    .find(|n| Value::String(model.hash_of(*n)) == *hash)
                    .unwrap(),
                (None, Some("latest" | "finalized")) => model.head,
                (None, number) => {
                    u64::from_str_radix(number.unwrap().trim_start_matches("0x"), 16).unwrap()
                }
            };
            drop(model);
            let balances = balances.lock().unwrap_or_else(PoisonError::into_inner);
            let mut out: Vec<u8> = Vec::new();
            for word in [32_u64, u64::try_from(count).unwrap()] {
                out.extend([0_u8; 24]);
                out.extend(word.to_be_bytes());
            }
            for index in 0..count {
                let account = &args[accounts + 32 * (index + 1) + 12..accounts + 32 * (index + 2)];
                let id = &args[ids + 32 * (index + 1)..ids + 32 * (index + 2)];
                let key = (
                    Wallet::from_bytes(account.try_into().unwrap()),
                    TokenId::from_be_bytes(id.try_into().unwrap()),
                );
                let balance = balances
                    .get(&key)
                    .and_then(|history| history.range(..=at).next_back())
                    .map_or(0, |(_, balance)| *balance);
                out.extend([0_u8; 24]);
                out.extend(balance.to_be_bytes());
            }
            let digits: String = out.iter().map(|byte| format!("{byte:02x}")).collect();
            RpcReply::Result(Value::String(format!("0x{digits}")))
        });
    }
}

fn credit(balances: &Balances, wallet: Wallet, block: u64, delta: i64) {
    let mut balances = balances.lock().unwrap_or_else(PoisonError::into_inner);
    let history = balances.entry((wallet, token_id(TOKEN))).or_default();
    let before = history
        .range(..=block)
        .next_back()
        .map_or(0, |(_, balance)| *balance);
    history.insert(block, before.checked_add_signed(delta).unwrap());
}

fn tracker(rig: &Rig, api: &FakeDataApi) -> Box<PositionTracker<SqliteStore>> {
    let clock: Arc<dyn Clock> = Arc::new(rig.clock.clone());
    let families = [DATA_API, DATA_API_TRADES, DATA_API_POSITIONS, GAMMA_MARKETS];
    let budget = Arc::new(Budget::new(Arc::clone(&clock), families).unwrap());
    let http = HttpClient::new(ClientKind::Polymarket, Arc::clone(&clock)).unwrap();
    let client =
        DataApiClient::new(http, Url::parse(&api.origin()).unwrap(), budget, clock).unwrap();
    Box::new(PositionTracker::new(
        ContractRegistry::polygon(),
        Arc::clone(&rig.store),
        client,
    ))
}

fn tx_hash(tx: u64) -> TxHash {
    format!("0x{tx:064x}").parse().unwrap()
}

/// A chain task following `followed` with the tracker as its ledger, subscribed, over a Data API
/// with no OPEN positions and the balances the returned map holds.
async fn started(followed: Wallet) -> (Rig, FakeDataApi, Balances) {
    let mut rig = Rig::new(following(&[followed])).await;
    let api = FakeDataApi::spawn().await.unwrap();
    api.on("/v2/positions", |_| Reply::Body {
        status: 200,
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        body: serde_json::to_vec(&json!({
            "data": [],
            "pagination": {"has_more": false, "limit": 1000, "offset": 0, "next_cursor": null},
        }))
        .unwrap(),
    });
    let balances: Balances = Arc::default();
    answer_balances(&rig, &balances);
    let ledger = tracker(&rig, &api);
    rig.start_with_ledger(None, ledger, Seam::default()).await;
    rig.until("the chain task subscribes", 20, Rig::subscribed_logs)
        .await;
    (rig, api, balances)
}

#[tokio::test]
async fn the_chain_task_keeps_exact_sizes_through_open_add_reduce_close_and_a_kill() {
    let followed = wallet(0x11);
    let other = wallet(0x99);
    let (mut rig, api, balances) = started(followed).await;
    for _ in 0..3 {
        rig.block(Vec::new()).await;
    }
    let steps: [(u64, bool, u64); 4] = [
        (1, true, 5_000_000),
        (2, true, 2_000_000),
        (3, false, 4_000_000),
        (4, false, 3_000_000),
    ];
    let mut last = 0;
    for (tx, buys, amount) in steps {
        let spec = if buys {
            Spec::transfer(tx, other, followed, TOKEN, amount)
        } else {
            Spec::transfer(tx, followed, other, TOKEN, amount)
        };
        let next = rig.model().head + 1;
        let delta = i64::try_from(amount).unwrap();
        credit(&balances, followed, next, if buys { delta } else { -delta });
        last = rig.block(vec![spec]).await;
        assert_eq!(last, next);
        if tx == 2 {
            rig.until("the opening trade is final", 40, |rig| rig.cursor() >= last)
                .await;
            rig.kill().await;
            let ledger = tracker(&rig, &api);
            rig.start_with_ledger(None, ledger, Seam::default()).await;
            rig.until("the chain task subscribes again", 20, Rig::subscribed_logs)
                .await;
        }
    }
    let key = (followed, token_id(TOKEN));
    rig.until("the closing trade is final", 60, |rig| {
        rig.book()
            .positions
            .get(&key)
            .is_some_and(|row| row.applied_through.get() >= last)
    })
    .await;
    let row = rig.book().positions.get(&key).cloned().unwrap();
    assert_eq!(row.size.as_micros(), 0);
    assert_eq!(row.state, PositionState::Known);
    for tx in 1..=4 {
        let fact = FactKey::position_change(followed, token_id(TOKEN), tx_hash(tx));
        assert!(
            rig.alerts(&fact) >= 1,
            "transaction {tx} made a position fact"
        );
    }
}

#[tokio::test]
async fn the_engine_takes_a_trades_position_change_once_with_its_fill() {
    let followed = wallet(0x11);
    let (mut rig, _api, balances) = started(followed).await;
    for _ in 0..3 {
        rig.block(Vec::new()).await;
    }
    let next = rig.model().head + 1;
    credit(&balances, followed, next, 2_000_000);
    let n = rig
        .block(vec![
            Spec::transfer(1, wallet(0x99), followed, TOKEN, 2_000_000),
            Spec::fill(1, followed, None, TOKEN, 2_000_000),
        ])
        .await;
    rig.until("the trade is final", 40, |rig| rig.cursor() >= n)
        .await;
    let fact = FactKey::position_change(followed, token_id(TOKEN), tx_hash(1));
    assert_eq!(rig.alerts(&fact), 1);
    // One revision: none that adds only the fill, which the engine could not tell apart.
    assert_eq!(rig.book().revisions.get(&fact), Some(&0));
}
