//! The tracker inside the chain task (U31): balances read through `eth_call`, rows committed with
//! the finality steps, and a kill and restart between trades.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use polyzing_core::clock::Clock;
use polyzing_core::event::fact::FactKey;
use polyzing_core::ids::{TokenId, TxHash, Wallet};
use polyzing_core::seams::{FinalizedPosition, PositionState};
use polyzing_net::budget::{Budget, DATA_API, DATA_API_POSITIONS, DATA_API_TRADES, GAMMA_MARKETS};
use polyzing_net::http::{ClientKind, HttpClient};
use polyzing_sources::chain::contracts::ContractRegistry;
use polyzing_sources::data_api::client::DataApiClient;
use polyzing_sources::positions::tracker::PositionTracker;
use polyzing_store::chain::ChainStore as _;
use polyzing_store::positions::PositionStore as _;
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_testkit::fake_data_api::FakeDataApi;
use polyzing_testkit::fake_rpc::RpcReply;
use serde_json::Value;
use url::Url;

use super::harness::{OpenRow, serve_open};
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
    credit_token(balances, wallet, TOKEN, block, delta);
}

fn credit_token(balances: &Balances, wallet: Wallet, token: u64, block: u64, delta: i64) {
    let mut balances = balances.lock().unwrap_or_else(PoisonError::into_inner);
    let history = balances.entry((wallet, token_id(token))).or_default();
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
    started_with(followed, Vec::new(), Arc::default()).await
}

/// A chain task following `followed` with the tracker as its ledger, subscribed, over a Data API
/// listing `open` and `balances`.
async fn started_with(
    followed: Wallet,
    open: Vec<OpenRow>,
    balances: Balances,
) -> (Rig, FakeDataApi, Balances) {
    let mut rig = Rig::new(following(&[followed])).await;
    let api = FakeDataApi::spawn().await.unwrap();
    serve_open(&api, &Arc::new(Mutex::new(open)));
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

/// Mines `followed` buying `amount` micro-shares of the token from wallet 0x99 in transaction
/// `tx`, with its fill; returns the block.
async fn buy(rig: &mut Rig, balances: &Balances, followed: Wallet, tx: u64, amount: u64) -> u64 {
    let next = rig.model().head + 1;
    credit(balances, followed, next, i64::try_from(amount).unwrap());
    rig.block(vec![
        Spec::transfer(tx, wallet(0x99), followed, TOKEN, amount),
        Spec::fill(tx, followed, None, TOKEN, amount),
    ])
    .await
}

async fn restart(rig: &mut Rig, api: &FakeDataApi) {
    let ledger = tracker(rig, api);
    rig.start_with_ledger(None, ledger, Seam::default()).await;
    rig.until("the chain task subscribes again", 20, Rig::subscribed_logs)
        .await;
}

/// The rows of `wallets` and the cursor SQLite holds on disk, read with no chain task running.
async fn on_disk(rig: &Rig, wallets: &[Wallet]) -> (Vec<FinalizedPosition>, Option<u64>) {
    let mut rows = rig.store.finalized_positions(wallets).await.unwrap();
    rows.sort_by_key(|row| (row.wallet, row.token));
    let cursor = rig.store.chain_cursor().await.unwrap();
    (rows, cursor.map(|cursor| cursor.number.get()))
}

/// The rows the finality steps committed, by wallet and token.
fn committed(rig: &Rig) -> Vec<FinalizedPosition> {
    rig.book().positions.values().cloned().collect()
}

fn size_of(rig: &Rig, holder: Wallet) -> Option<(i64, PositionState)> {
    rig.book()
        .positions
        .get(&(holder, token_id(TOKEN)))
        .map(|row| (row.size.as_micros(), row.state))
}

#[tokio::test]
async fn a_kill_between_a_release_and_its_step_keeps_the_committed_rows_and_cursor_on_disk() {
    let followed = wallet(0x11);
    let (mut rig, api, balances) = started(followed).await;
    for _ in 0..3 {
        rig.block(Vec::new()).await;
    }
    let first = buy(&mut rig, &balances, followed, 1, 5_000_000).await;
    rig.until("the first buy is final", 40, |rig| rig.cursor() >= first)
        .await;
    let second = buy(&mut rig, &balances, followed, 2, 2_000_000).await;
    rig.block(Vec::new()).await;
    let fact = FactKey::position_change(followed, token_id(TOKEN), tx_hash(2));
    assert_eq!(rig.alerts(&fact), 1, "released and sent");
    assert!(rig.cursor() < second, "no step has passed it");
    let before = committed(&rig);
    rig.kill().await;

    let (rows, cursor) = on_disk(&rig, &[followed]).await;
    assert_eq!(rows, before);
    assert_eq!(
        rows.iter()
            .map(|row| (row.size.as_micros(), row.state))
            .collect::<Vec<_>>(),
        vec![(5_000_000, PositionState::Known)]
    );
    assert_eq!(cursor, Some(rig.cursor()));
    assert!(cursor.is_some_and(|cursor| cursor >= first && cursor < second));

    restart(&mut rig, &api).await;
    rig.until("the replayed buy is final", 60, |rig| {
        rig.cursor() >= second
    })
    .await;
    assert_eq!(
        size_of(&rig, followed),
        Some((7_000_000, PositionState::Known))
    );
    assert_eq!(rig.alerts(&fact), 1, "the replay sends nothing new");
}

#[tokio::test]
async fn a_kill_inside_a_new_wallets_backfill_keeps_no_row_of_it_and_the_rest_on_disk() {
    let kept = wallet(0x11);
    let added = wallet(0x12);
    let (mut rig, api, balances) = started(kept).await;
    for _ in 0..3 {
        rig.block(Vec::new()).await;
    }
    let first = buy(&mut rig, &balances, kept, 1, 5_000_000).await;
    rig.until("kept's buy is final", 40, |rig| rig.cursor() >= first)
        .await;
    rig.model().fail_backfill_of = Some(added);
    rig.set_interest(following(&[kept, added]));
    rig.until("the new wallet is covered", 10, |rig| {
        rig.stats().subscriptions == 3
    })
    .await;
    let mut received = 0;
    for tx in 10..14 {
        buy(&mut rig, &balances, added, tx, 1_000_000).await;
        received += 1_000_000;
    }
    let before = committed(&rig);
    rig.kill().await;

    let (rows, cursor) = on_disk(&rig, &[kept, added]).await;
    assert_eq!(rows, before);
    assert!(!rows.is_empty() && rows.iter().all(|row| row.wallet == kept));
    assert_eq!(cursor, Some(rig.cursor()));

    rig.model().fail_backfill_of = None;
    restart(&mut rig, &api).await;
    let last = rig.model().head;
    rig.until("finality passes the new wallet's blocks", 60, |rig| {
        rig.cursor() >= last
    })
    .await;
    assert_eq!(size_of(&rig, added), Some((received, PositionState::Known)));
    assert_eq!(size_of(&rig, kept), Some((5_000_000, PositionState::Known)));
}

#[tokio::test]
async fn ten_thousand_open_tokens_are_read_in_fifty_balance_calls_under_an_advancing_head() {
    let followed = wallet(0x11);
    let balances: Balances = Arc::default();
    let open: Vec<OpenRow> = (1..=10_000_u64)
        .map(|n| {
            credit_token(&balances, followed, n, 1, i64::try_from(n).unwrap() * 1_000);
            let size = i64::try_from(n).unwrap() * 1_000;
            OpenRow::ctf(followed, token_id(n), size)
        })
        .collect();
    let (mut rig, _api, _) = started_with(followed, open, balances).await;
    let mut steps = 0;
    while rig
        .book()
        .positions
        .keys()
        .filter(|(wallet, _)| *wallet == followed)
        .count()
        < 10_000
    {
        rig.block(Vec::new()).await;
        steps += 1;
        assert!(steps < 60, "the seed is committed");
    }
    let calls = [&rig.hot, &rig.standby]
        .iter()
        .map(|fake| {
            fake.calls()
                .iter()
                .filter(|call| call.method == "eth_call")
                .count()
        })
        .sum::<usize>();
    assert_eq!(calls, 50);
    let book = rig.book();
    for n in 1..=10_000_u64 {
        let row = &book.positions[&(followed, token_id(n))];
        assert_eq!(row.size.as_micros(), i64::try_from(n).unwrap() * 1_000);
        assert_eq!(row.state, PositionState::Known);
    }
}
