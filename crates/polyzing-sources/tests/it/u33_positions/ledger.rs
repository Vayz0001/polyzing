//! Baselines, durability, ordering, classification, audits and `Unknown` reasons, driven through
//! the tracker's seam.

use std::collections::BTreeMap;
use std::time::Duration;

use polyzing_core::event::fact::FactKey;
use polyzing_core::event::kinds::PositionChangeKind::{
    Add, Close, Merge, Open, Redeem, Reduce, TransferIn, TransferOut,
};
use polyzing_core::ids::{BlockNumber, ProtocolVersion, TokenId, Wallet};
use polyzing_core::money::Side;
use polyzing_core::seams::{FinalizedPosition, PositionState, UnknownReason};
use polyzing_sources::chain::ProviderState;
use polyzing_sources::chain::contracts::{ContractRegistry, ContractRole};
use polyzing_sources::chain::decode::DecodedLog;
use polyzing_sources::chain::pipeline::{
    DecodedReceipt, LedgerRequest, PositionFact, RecordedPosition, WalletLedger,
};
use polyzing_sources::chain::rpc::{BlockTag, TxOutcome};
use polyzing_sources::chain::sequencer::{HeldPair, Release, SequencedLog, Stream, Subscription};
use polyzing_sources::positions::audit::AUDIT_EVERY;
use polyzing_sources::positions::classify::{Class, classify};
use polyzing_sources::positions::tracker::{FILL_WAIT, MAX_TRIES};

use super::harness::{
    CTF_EXCHANGE, Counted, Harness, Move, OpenRow, SEED, address, block_hash, fixture_receipt,
    held, hot, row, shares, token, transfers, tx, unknown, wallet,
};

const KNOWN: PositionState = PositionState::Known;

/// A wallet that resumes from a stored row of `size` shares of token 1.
async fn resumed(size: i64) -> (Harness, Wallet) {
    let mut harness = Harness::new().await;
    let followed = wallet(0x11);
    harness
        .rows
        .commit(&[row(followed, token(1), shares(size), SEED + 5)]);
    harness.chain.credit(followed, token(1), SEED, shares(size));
    harness.chain.head = SEED + 5;
    harness.follow(followed).await;
    (harness, followed)
}

#[tokio::test]
async fn a_new_wallet_is_seeded_at_the_block_before_its_coverage_from_its_open_tokens() {
    let mut harness = Harness::new().await;
    let followed = wallet(0x11);
    harness.chain.credit(followed, token(1), 900, shares(7));
    harness.chain.credit(followed, token(2), 950, shares(3));
    // OPEN is read later: token 2 was sold since, token 1 grew.
    harness
        .chain
        .credit(followed, token(1), SEED + 2, shares(1));
    harness
        .chain
        .credit(followed, token(2), SEED + 2, -shares(3));
    harness.chain.head = SEED + 2;
    harness
        .open
        .lock()
        .unwrap()
        .push(OpenRow::ctf(followed, token(1), shares(8)));
    harness.answering = false;
    harness
        .tracker
        .covered(followed, BlockNumber::new(SEED + 1));
    harness
        .until("the seed is asked", |harness| !harness.requests.is_empty())
        .await;
    let asked: Vec<_> = harness
        .requests
        .iter()
        .map(|(_, request)| request.clone())
        .collect();
    assert_eq!(
        asked,
        vec![LedgerRequest::Balances {
            ledger: ProtocolVersion::CtfV1,
            holdings: vec![(followed, token(1))],
            at: BlockTag::Number(BlockNumber::new(SEED)),
        }]
    );
    assert_eq!(
        harness.tracker.held_from(),
        Some(BlockNumber::new(SEED + 1))
    );
    // Token 2 moves before the seed settles: it is read at the seed's block too.
    let sold = harness.mine(
        SEED + 2,
        1,
        &[Move::trade(followed, wallet(0x99), token(2), shares(3))],
    );
    harness.release(&sold);
    // No row is written while the seed is out, and finality stays below the coverage.
    assert!(harness.finalize(SEED + 2).is_empty());
    assert_eq!(harness.through, SEED);
    harness.answering = true;
    harness.answer();
    assert_eq!(harness.tracker.held_from(), None);
    harness.finalize(SEED + 2);
    assert_eq!(harness.stored(followed, token(1)), Some((shares(7), KNOWN)));
    assert_eq!(harness.stored(followed, token(2)), Some((0, KNOWN)));
    assert_eq!(harness.changes(followed, token(2)), vec![(Close, 3, 0)]);
}

#[tokio::test]
async fn ten_thousand_open_tokens_are_seeded_by_one_balance_request_of_fifty_calls() {
    let mut harness = Harness::new().await;
    let followed = wallet(0x11);
    let many: Vec<OpenRow> = (0..10_000_u16)
        .map(|n| OpenRow::ctf(followed, token(n), shares(1)))
        .collect();
    *harness.open.lock().unwrap() = many;
    harness.answering = false;
    harness
        .tracker
        .covered(followed, BlockNumber::new(SEED + 1));
    harness
        .until("the seed is asked", |harness| !harness.requests.is_empty())
        .await;
    assert_eq!(harness.requests.len(), 1, "one request for the whole seed");
    let (holdings, at) = match &harness.requests[0].1 {
        LedgerRequest::Balances { holdings, at, .. } => Some((holdings, at)),
        LedgerRequest::Receipt { .. } => None,
    }
    .unwrap();
    assert_eq!(*at, BlockTag::Number(BlockNumber::new(SEED)));
    assert_eq!(holdings.len(), 10_000);
    // The chain task reads 200 positions per balanceOfBatch call.
    assert_eq!(holdings.len().div_ceil(200), 50);
    let pages = harness
        .api
        .requests()
        .iter()
        .filter(|request| request.path == "/v2/positions")
        .count();
    assert_eq!(pages, 10);
}

#[tokio::test]
async fn a_seed_reads_every_open_page_past_the_ten_an_audit_reads() {
    let mut harness = Harness::new().await;
    let followed = wallet(0x11);
    let many: Vec<OpenRow> = (0..=10_000_u16)
        .map(|n| OpenRow::ctf(followed, token(n), shares(1)))
        .collect();
    *harness.open.lock().unwrap() = many;
    harness.answering = false;
    harness
        .tracker
        .covered(followed, BlockNumber::new(SEED + 1));
    harness
        .until("the seed is asked", |harness| !harness.requests.is_empty())
        .await;
    let holdings = match &harness.requests[0].1 {
        LedgerRequest::Balances { holdings, .. } => Some(holdings.len()),
        LedgerRequest::Receipt { .. } => None,
    };
    assert_eq!(holdings, Some(10_001));
    let pages = harness
        .api
        .requests()
        .iter()
        .filter(|request| request.path == "/v2/positions")
        .count();
    assert_eq!(pages, 11);
}

#[tokio::test]
async fn a_first_seen_token_is_read_just_before_its_change_while_finality_waits_there() {
    let (mut harness, followed) = resumed(4).await;
    harness.chain.credit(followed, token(2), 900, shares(2));
    harness.answering = false;
    let bought = harness.mine(
        SEED + 10,
        1,
        &[Move::trade(wallet(0x99), followed, token(2), shares(5))],
    );
    harness.release(&bought);
    assert_eq!(
        harness.requests[0].1,
        LedgerRequest::Balances {
            ledger: ProtocolVersion::CtfV1,
            holdings: vec![(followed, token(2))],
            at: BlockTag::Number(BlockNumber::new(SEED + 9)),
        }
    );
    assert_eq!(
        harness.tracker.held_from(),
        Some(BlockNumber::new(SEED + 10))
    );
    assert!(harness.drafts(followed, token(2)).is_empty());
    harness.answering = true;
    harness.answer();
    assert_eq!(harness.tracker.held_from(), None);
    // A trade without its fill is drafted by the step's bound at the latest.
    harness.finalize(SEED + 10);
    assert_eq!(harness.changes(followed, token(2)), vec![(Add, 2, 7)]);
    assert_eq!(harness.stored(followed, token(2)), Some((shares(7), KNOWN)));
}

#[tokio::test]
async fn a_first_seen_token_older_than_the_state_window_gets_an_exact_baseline_from_its_logs() {
    let (mut harness, followed) = resumed(4).await;
    harness.chain.credit(followed, token(2), 900, shares(2));
    let bought = harness.mine(
        SEED + 10,
        1,
        &[Move::trade(wallet(0x99), followed, token(2), shares(5))],
    );
    let sold = harness.mine(
        SEED + 60,
        2,
        &[Move::trade(followed, wallet(0x98), token(2), shares(1))],
    );
    // A backfill delivers them long after: block 1009 is past the provider's state window.
    harness.chain.head = SEED + 300;
    harness.late(&[bought[0].clone(), sold[0].clone()]);
    assert_eq!(
        harness.tracker.held_from(),
        None,
        "a head read holds nothing"
    );
    assert!(
        harness.drafts(followed, token(2)).is_empty(),
        "waits until the logs through the read are in"
    );
    harness.finalize(SEED + 300);
    assert_eq!(
        harness.changes(followed, token(2)),
        vec![(Add, 2, 7), (Reduce, 7, 6)]
    );
    harness.finalize(SEED + 301);
    assert_eq!(harness.stored(followed, token(2)), Some((shares(6), KNOWN)));
}

/// Opens, adds, reduces and closes token 2 over eight blocks, finalizing after each, killing the
/// tracker after step `kill`: the rows end the same.
async fn trades_with_a_kill_after(
    kill: Option<usize>,
) -> (BTreeMap<TokenId, (i64, PositionState)>, Harness) {
    let mut harness = Harness::new().await;
    let followed = wallet(0x11);
    harness.chain.credit(followed, token(1), 900, shares(3));
    harness
        .open
        .lock()
        .unwrap()
        .push(OpenRow::ctf(followed, token(1), shares(3)));
    harness.follow(followed).await;
    let steps: Vec<(u64, Move)> = vec![
        (
            SEED + 2,
            Move::trade(wallet(0x99), followed, token(2), shares(5)),
        ),
        (
            SEED + 3,
            Move::trade(wallet(0x99), followed, token(2), shares(2)),
        ),
        (
            SEED + 4,
            Move::trade(followed, wallet(0x99), token(1), shares(3)),
        ),
        (
            SEED + 5,
            Move::trade(followed, wallet(0x99), token(2), shares(4)),
        ),
        (
            SEED + 6,
            Move::trade(followed, wallet(0x99), token(2), shares(3)),
        ),
        (
            SEED + 7,
            Move::trade(wallet(0x99), followed, token(1), shares(9)),
        ),
    ];
    let mut mined: Vec<DecodedLog> = Vec::new();
    for (index, (block, moved)) in steps.iter().enumerate() {
        let logs = harness.mine(*block, index as u64 + 1, &[*moved]);
        mined.extend(logs.iter().cloned());
        harness.release(&logs);
        harness.finalize(*block);
        if kill == Some(index) {
            // Killed: a new process resumes from the rows and replays what is past the cursor.
            harness.restart();
            harness.follow(followed).await;
            let cursor = harness.through;
            let replay: Vec<DecodedLog> = mined
                .iter()
                .filter(|log| log.block.get() > cursor)
                .cloned()
                .collect();
            harness.late(&replay);
        }
    }
    harness.finalize(SEED + 8);
    let rows = [token(1), token(2)]
        .into_iter()
        .filter_map(|token| {
            harness
                .stored(followed, token)
                .map(|stored| (token, stored))
        })
        .collect();
    (rows, harness)
}

#[tokio::test]
async fn kill_and_restart_during_open_add_reduce_and_close_end_with_the_same_sizes() {
    let (whole, harness) = trades_with_a_kill_after(None).await;
    assert_eq!(whole.get(&token(1)), Some(&(shares(9), KNOWN)));
    assert_eq!(whole.get(&token(2)), Some(&(0, KNOWN)));
    assert_eq!(
        harness.changes(wallet(0x11), token(2)),
        vec![(Open, 0, 5), (Add, 5, 7), (Reduce, 7, 3), (Close, 3, 0)]
    );
    for kill in 0..6 {
        let (killed, _) = trades_with_a_kill_after(Some(kill)).await;
        assert_eq!(killed, whole, "killed after step {kill}");
    }
}

#[tokio::test]
async fn a_crash_between_seed_batches_writes_no_row_and_seeds_again() {
    let mut harness = Harness::new().await;
    let followed = wallet(0x11);
    harness.chain.credit(followed, token(1), 900, shares(3));
    let mut v2 = OpenRow::ctf(followed, TokenId::from_be_bytes([1; 32]), shares(2));
    v2.condition = {
        let mut condition = [1_u8; 32];
        condition[31] = 0;
        condition
    };
    harness.chain.credit(followed, v2.token, 900, shares(2));
    harness
        .open
        .lock()
        .unwrap()
        .extend([OpenRow::ctf(followed, token(1), shares(3)), v2.clone()]);
    harness.answering = false;
    harness
        .tracker
        .covered(followed, BlockNumber::new(SEED + 1));
    harness
        .until("both ledgers' seeds are asked", |harness| {
            harness.requests.len() == 2
        })
        .await;
    // The CTF batch answers, then the process dies before the V2 one does.
    let ctf = harness
        .requests
        .iter()
        .position(|(_, request)| {
            matches!(
                request,
                LedgerRequest::Balances {
                    ledger: ProtocolVersion::CtfV1,
                    ..
                }
            )
        })
        .unwrap();
    let answered = harness.requests.remove(ctf);
    harness.requests = vec![answered];
    harness.answer();
    harness.answering = true;
    assert!(
        harness.finalize(SEED + 1).is_empty(),
        "no row before the whole seed"
    );
    assert_eq!(harness.stored(followed, token(1)), None);
    harness.restart();
    harness.follow(followed).await;
    harness.finalize(SEED + 1);
    assert_eq!(harness.stored(followed, token(1)), Some((shares(3), KNOWN)));
    assert_eq!(harness.stored(followed, v2.token), Some((shares(2), KNOWN)));
}

/// Logs of three blocks of two wallets, with a fill after its transfer in one of them.
fn interleavings(harness: &mut Harness) -> Vec<DecodedLog> {
    let (a, b) = (wallet(0x11), wallet(0x22));
    let mut logs = harness.mine(
        SEED + 2,
        1,
        &[Move::trade(wallet(0x99), a, token(2), shares(4))],
    );
    logs.push(harness.fill(SEED + 2, 1, a, Side::Buy, token(2), shares(4)));
    logs.extend(harness.mine(SEED + 3, 2, &[Move::trade(a, b, token(2), shares(1))]));
    logs.extend(harness.mine(
        SEED + 4,
        3,
        &[Move::trade(b, wallet(0x99), token(2), shares(1))],
    ));
    logs
}

async fn delivered(
    order: &[usize],
    late_from: usize,
) -> (Vec<Option<(i64, PositionState)>>, Vec<PositionFact>) {
    let mut harness = Harness::new().await;
    let (a, b) = (wallet(0x11), wallet(0x22));
    harness.follow(a).await;
    harness.follow(b).await;
    let logs = interleavings(&mut harness);
    let ordered: Vec<DecodedLog> = order.iter().map(|index| logs[*index].clone()).collect();
    harness.release(&ordered[..late_from]);
    harness.late(&ordered[late_from..]);
    harness.finalize(SEED + 4);
    let rows = vec![harness.stored(a, token(2)), harness.stored(b, token(2))];
    let mut drafts: Vec<PositionFact> = harness
        .facts
        .into_iter()
        .filter(|fact| matches!(fact, PositionFact::Changed(_)))
        .collect();
    drafts.sort_by_key(|fact| format!("{fact:?}"));
    (rows, drafts)
}

#[tokio::test]
async fn delivery_order_across_wallets_and_an_interleaved_backfill_give_the_same_result() {
    let (rows, drafts) = delivered(&[0, 1, 2, 3], 4).await;
    assert_eq!(rows, vec![Some((shares(3), KNOWN)), Some((0, KNOWN))]);
    // The fill after its transfer, wallet b's log before a's, and a backfill of the last block.
    for (order, late_from) in [([1, 0, 2, 3], 4), ([0, 1, 3, 2], 2), ([0, 2, 1, 3], 1)] {
        let (other_rows, other_drafts) = delivered(&order, late_from).await;
        assert_eq!(other_rows, rows, "{order:?}");
        let final_content = |drafts: &[PositionFact]| -> Vec<String> {
            let mut latest: BTreeMap<FactKey, String> = BTreeMap::new();
            for fact in drafts {
                if let PositionFact::Changed(draft) = fact {
                    latest.insert(draft.change.fact_key(), format!("{:?}", draft.change));
                }
            }
            latest.into_values().collect()
        };
        assert_eq!(
            final_content(&other_drafts),
            final_content(&drafts),
            "{order:?}"
        );
    }
}

#[tokio::test]
async fn a_bought_position_carries_its_fill_and_cost() {
    let mut harness = Harness::new().await;
    let followed = wallet(0x11);
    harness.follow(followed).await;
    let mut logs = harness.mine(
        SEED + 2,
        1,
        &[Move::trade(wallet(0x99), followed, token(2), shares(4))],
    );
    logs.push(harness.fill(SEED + 2, 1, followed, Side::Buy, token(2), shares(4)));
    harness.release(&logs);
    let drafts = harness.drafts(followed, token(2));
    let last = drafts.last().unwrap();
    assert_eq!(last.change, Open);
    assert_eq!(last.fill.unwrap().side, Side::Buy);
    assert_eq!(last.fill.unwrap().amounts.notional.as_micros(), 2_000_000);
    assert_eq!(last.cost_before.unwrap().as_micros(), 0);
    assert_eq!(last.cost_after.unwrap().as_micros(), 2_000_000);
}

#[tokio::test]
async fn a_trade_waits_for_its_fill_released_after_it_and_is_drafted_once_with_it() {
    let (mut harness, followed) = resumed(4).await;
    let sold = harness.mine(
        SEED + 10,
        1,
        &[Move::trade(followed, wallet(0x99), token(1), shares(1))],
    );
    let fill = harness.fill(SEED + 10, 1, followed, Side::Sell, token(1), shares(1));
    harness.release(&sold);
    assert!(
        harness.drafts(followed, token(1)).is_empty(),
        "the trade waits for its fill"
    );
    harness.release(&[fill]);
    let drafts = harness.drafts(followed, token(1));
    assert_eq!(drafts.len(), 1, "{drafts:?}");
    assert_eq!(drafts[0].fill.map(|fill| fill.side), Some(Side::Sell));
}

#[tokio::test]
async fn a_trade_whose_fill_does_not_come_is_drafted_once_its_block_is_out_or_its_wait_ends() {
    let (mut harness, followed) = resumed(4).await;
    let sell = |harness: &mut Harness, block: u64, tx_n: u64| {
        let sold = harness.mine(
            block,
            tx_n,
            &[Move::trade(followed, wallet(0x99), token(1), shares(1))],
        );
        harness.release(&sold);
    };
    // A later block's log shows every log of the trade's block is out.
    sell(&mut harness, SEED + 10, 1);
    let later = harness.mine(
        SEED + 11,
        2,
        &[Move::trade(wallet(0x99), wallet(0x98), token(9), shares(1))],
    );
    harness.release(&later);
    assert_eq!(harness.changes(followed, token(1)), vec![(Reduce, 4, 3)]);
    // Its wait ends.
    sell(&mut harness, SEED + 12, 3);
    assert_eq!(harness.changes(followed, token(1)).len(), 1);
    harness.now = harness.now.saturating_add(FILL_WAIT);
    harness.tick();
    assert_eq!(harness.changes(followed, token(1)).len(), 2);
    // The step's bound reaches it: drafted before the step.
    sell(&mut harness, SEED + 14, 4);
    assert_eq!(harness.changes(followed, token(1)).len(), 2);
    let out = harness.tracker.recorded(&[], BlockNumber::new(SEED + 14));
    harness.take(out);
    assert_eq!(
        harness.changes(followed, token(1)),
        vec![(Reduce, 4, 3), (Reduce, 3, 2), (Reduce, 2, 1)]
    );
}

#[tokio::test]
async fn a_transfer_by_a_non_exchange_operator_to_an_unknown_wallet_is_a_transfer_out() {
    let (mut harness, followed) = resumed(4).await;
    let stranger = wallet(0x77);
    let moved = Move {
        operator: followed,
        from: followed,
        to: stranger,
        token: token(1),
        amount: shares(1),
    };
    let logs = harness.mine(SEED + 10, 1, &[moved]);
    harness.release(&logs);
    assert_eq!(
        harness.changes(followed, token(1)),
        vec![(TransferOut, 4, 3)]
    );
    let received = Move {
        operator: stranger,
        from: stranger,
        to: followed,
        token: token(1),
        amount: shares(2),
    };
    let logs = harness.mine(SEED + 11, 2, &[received]);
    harness.release(&logs);
    assert_eq!(
        harness.changes(followed, token(1)).last(),
        Some(&(TransferIn, 3, 5))
    );
}

/// Follows `wallet` with a row of each of its tokens in `receipt` holding what it sends,
/// releases the receipt's logs, and answers its receipt request with the receipt.
async fn replay_receipt(name: &str, followed: &[Wallet]) -> Harness {
    replay_receipt_final_through(name, followed, None).await
}

/// [`replay_receipt`], with receipts answered only by a provider final through `final_through`.
async fn replay_receipt_final_through(
    name: &str,
    followed: &[Wallet],
    final_through: Option<u64>,
) -> Harness {
    let receipt = fixture_receipt(name);
    let mut harness = Harness::new().await;
    harness.chain.final_through = final_through;
    let block = receipt.block.get();
    for (_, transfer) in transfers(&receipt) {
        for item in &transfer.items {
            if followed.contains(&transfer.from) {
                let mut stored = row(
                    transfer.from,
                    item.token,
                    item.amount.as_micros(),
                    block - 1,
                );
                stored.protocol = transfer.protocol;
                harness.rows.commit(&[stored]);
            }
        }
    }
    harness.chain.head = block;
    harness.chain.receipts.insert(receipt.tx, receipt.clone());
    for wallet in followed {
        // The ledger has no coverage before the block: every first-seen token holds nothing.
        harness
            .tracker
            .covered(*wallet, BlockNumber::new(block - 5));
        harness
            .rows
            .commit(&[row(*wallet, token(9_999), 0, block - 1)]);
    }
    harness
        .until("the wallets go live", |harness| {
            harness
                .tracker
                .held_from()
                .is_none_or(|held| held.get() > block - 5)
        })
        .await;
    let released: Vec<Release> = receipt
        .logs
        .iter()
        .map(|log| {
            Release::Log(SequencedLog {
                provider: hot(),
                subscription: Subscription {
                    stream: Stream::WalletTransfers,
                    chunk: 0,
                },
                log: log.clone(),
                delayed: false,
                observed: 0,
            })
        })
        .collect();
    harness.apply_released(&released);
    harness
}

#[tokio::test]
async fn the_neg_risk_redeem_and_merge_shapes_are_a_redeem_and_a_merge() {
    let adapter = address("0xada2005600dec949baf300f4c6120000bdb6eaab");
    for (name, kind) in [
        ("receipt_negrisk_redeem.json", Redeem),
        ("receipt_negrisk_merge.json", Merge),
    ] {
        let receipt = fixture_receipt(name);
        let (_, sent) = transfers(&receipt)
            .into_iter()
            .find(|(_, transfer)| transfer.to == adapter)
            .unwrap();
        let followed = sent.from;
        let harness = replay_receipt(name, &[followed]).await;
        for item in &sent.items {
            let drafts = harness.drafts(followed, item.token);
            assert_eq!(
                drafts.last().map(|draft| draft.change),
                Some(kind),
                "{name}"
            );
            assert_eq!(drafts.last().unwrap().size_after.as_micros(), 0, "{name}");
        }
    }
}

#[tokio::test]
async fn a_settlement_of_two_followed_wallets_reads_its_receipt_once() {
    let (mut harness, first) = resumed(4).await;
    let second = wallet(0x12);
    harness
        .rows
        .commit(&[row(second, token(1), shares(3), SEED + 5)]);
    harness.chain.credit(second, token(1), SEED, shares(3));
    harness.follow(second).await;
    let zero = address("0x0000000000000000000000000000000000000000");
    let burnt = harness.mine(
        SEED + 8,
        1,
        &[first, second].map(|from| Move {
            operator: from,
            from,
            to: zero,
            token: token(1),
            amount: shares(1),
        }),
    );
    harness.chain.receipts.insert(
        tx(1),
        DecodedReceipt {
            tx: tx(1),
            block: BlockNumber::new(SEED + 8),
            block_hash: block_hash(SEED + 8),
            outcome: TxOutcome::Succeeded,
            logs: burnt.clone(),
            malformed: 0,
        },
    );
    harness.answering = false;
    harness.release(&burnt);
    let receipts = harness
        .requests
        .iter()
        .filter(|(_, request)| matches!(request, LedgerRequest::Receipt { .. }))
        .count();
    assert_eq!(receipts, 1);
    harness.answering = true;
    harness.answer();
    for (followed, after) in [(first, 3), (second, 2)] {
        let drafts: Vec<_> = harness
            .drafts(followed, token(1))
            .iter()
            .map(|draft| (draft.change, draft.size_after.as_micros()))
            .collect();
        assert_eq!(drafts, [(TransferOut, shares(after))]);
    }
}

#[tokio::test]
async fn a_settlement_whose_receipt_is_not_final_for_every_try_is_still_its_kind() {
    let name = "receipt_negrisk_redeem.json";
    let adapter = address("0xada2005600dec949baf300f4c6120000bdb6eaab");
    let receipt = fixture_receipt(name);
    let (_, sent) = transfers(&receipt)
        .into_iter()
        .find(|(_, transfer)| transfer.to == adapter)
        .unwrap();
    let followed = sent.from;
    let lagging = Some(receipt.block.get() - 1);
    let mut harness = replay_receipt_final_through(name, &[followed], lagging).await;
    for _ in 1..MAX_TRIES {
        harness.wait_retry();
    }
    // Finality reaches the block only after every try a failing read would get.
    harness.chain.final_through = None;
    harness.wait_retry();
    for item in &sent.items {
        let drafts = harness.drafts(followed, item.token);
        assert_eq!(drafts.last().map(|draft| draft.change), Some(Redeem));
    }
}

#[tokio::test]
async fn ctf_and_v2_direct_matches_are_trades_that_open_and_close() {
    let registry = ContractRegistry::polygon();
    for name in [
        "receipt_ctf_direct_match.json",
        "receipt_v2_direct_match.json",
    ] {
        let receipt = fixture_receipt(name);
        let (_, direct) = transfers(&receipt)
            .into_iter()
            .find(|(_, transfer)| {
                matches!(
                    registry.role(&transfer.operator),
                    Some(ContractRole::Exchange(_))
                ) && registry.role(&transfer.from).is_none()
                    && registry.role(&transfer.to).is_none()
            })
            .unwrap();
        let (seller, buyer, moved) = (direct.from, direct.to, direct.items[0].token);
        assert_eq!(classify(&registry, seller, direct), Class::Trade);
        assert_eq!(classify(&registry, buyer, direct), Class::Trade);
        let harness = replay_receipt(name, &[seller, buyer]).await;
        assert_eq!(
            harness
                .drafts(seller, moved)
                .last()
                .map(|draft| draft.change),
            Some(Close),
            "{name}"
        );
        assert_eq!(
            harness
                .drafts(buyer, moved)
                .last()
                .map(|draft| draft.change),
            Some(Open),
            "{name}"
        );
    }
}

#[tokio::test]
async fn the_ada1_mint_match_nets_out_for_the_minter_and_opens_for_the_taker() {
    let ada1 = address("0xada100874d00e3331d00f2007a9c336a65009718");
    let registry = ContractRegistry::polygon();
    let receipt = fixture_receipt("receipt_ctf_mint_match.json");
    // Not in the registry: its transfers classify by the generic rules.
    assert_eq!(registry.role(&ada1), None);
    let classes: Vec<Class> = transfers(&receipt)
        .into_iter()
        .filter(|(_, transfer)| transfer.from == ada1 || transfer.to == ada1)
        .map(|(_, transfer)| classify(&registry, ada1, transfer))
        .collect();
    assert_eq!(classes, vec![Class::Settlement, Class::Trade]);
    let taker = transfers(&receipt)
        .into_iter()
        .filter(|(_, transfer)| transfer.from == address(CTF_EXCHANGE))
        .map(|(_, transfer)| transfer.to)
        .next_back()
        .unwrap();
    let harness = replay_receipt("receipt_ctf_mint_match.json", &[ada1, taker]).await;
    let ada1_facts = harness.facts.iter().filter(|fact| match fact {
        PositionFact::Changed(draft) => draft.change.wallet == ada1,
        _ => false,
    });
    assert_eq!(
        ada1_facts.count(),
        0,
        "minted and sold in one transaction: no change"
    );
    let opened: Vec<_> = harness
        .facts
        .iter()
        .filter_map(|fact| match fact {
            PositionFact::Changed(draft) if draft.change.wallet == taker => {
                Some(draft.change.change)
            }
            _ => None,
        })
        .collect();
    assert_eq!(opened, vec![Open]);
}

#[tokio::test]
async fn unfollow_trade_and_refollow_within_seven_days_gives_exact_sizes() {
    let (mut harness, followed) = resumed(4).await;
    let bought = harness.mine(
        SEED + 10,
        1,
        &[Move::trade(wallet(0x99), followed, token(1), shares(2))],
    );
    harness.release(&bought);
    harness.finalize(SEED + 10);
    assert_eq!(harness.stored(followed, token(1)), Some((shares(6), KNOWN)));
    harness.tracker.dropped(followed);
    // Trades nobody follows.
    harness.mine(
        SEED + 20,
        2,
        &[Move::trade(followed, wallet(0x99), token(1), shares(5))],
    );
    harness.mine(
        SEED + 30,
        3,
        &[Move::trade(wallet(0x99), followed, token(2), shares(8))],
    );
    harness.finalize(SEED + 40);
    harness
        .open
        .lock()
        .unwrap()
        .push(OpenRow::ctf(followed, token(2), shares(8)));
    harness.chain.head = SEED + 60;
    harness
        .tracker
        .covered(followed, BlockNumber::new(SEED + 51));
    harness
        .until("the refollowed wallet goes live", |harness| {
            harness.tracker.held_from().is_none()
        })
        .await;
    harness.finalize(SEED + 60);
    assert_eq!(harness.stored(followed, token(1)), Some((shares(1), KNOWN)));
    assert_eq!(harness.stored(followed, token(2)), Some((shares(8), KNOWN)));
    assert!(
        harness
            .rows
            .get(followed, token(1))
            .unwrap()
            .applied_through
            .get()
            >= SEED + 50
    );
}

#[tokio::test]
async fn a_log_below_the_cursor_makes_its_position_unknown_late_log_never_a_delta() {
    let (mut harness, followed) = resumed(4).await;
    harness.finalize(SEED + 20);
    let below = harness.mine(
        SEED + 15,
        1,
        &[Move::trade(followed, wallet(0x99), token(1), shares(1))],
    );
    harness.answering = false;
    harness.tracker.arrived_late(&below[0]);
    harness.finalize(SEED + 21);
    assert_eq!(
        harness.stored(followed, token(1)),
        Some((shares(4), unknown(UnknownReason::LateLog)))
    );
    assert!(harness.drafts(followed, token(1)).is_empty());
    harness.answering = true;
    harness.tick();
    harness.finalize(SEED + 22);
    assert_eq!(harness.stored(followed, token(1)), Some((shares(3), KNOWN)));
    assert!(
        harness.drafts(followed, token(1)).is_empty(),
        "the re-baseline drafts nothing"
    );
}

#[tokio::test]
async fn a_sale_of_more_than_was_held_is_a_gap_re_baselined_keeping_the_changes_after_its_read() {
    let (mut harness, followed) = resumed(4).await;
    // A transfer in that no log brought, then a sale of more than the tracker holds.
    harness
        .chain
        .credit(followed, token(1), SEED + 10, shares(2));
    let sold = harness.mine(
        SEED + 12,
        1,
        &[Move::trade(followed, wallet(0x99), token(1), shares(5))],
    );
    harness.answering = false;
    harness.release(&sold);
    harness.finalize(SEED + 12);
    assert_eq!(
        harness.stored(followed, token(1)),
        Some((shares(4), unknown(UnknownReason::Gap)))
    );
    assert!(harness.drafts(followed, token(1)).is_empty());
    // A lagging provider answers the re-baseline at a head before the sale.
    harness.chain.head = SEED + 11;
    harness.answering = true;
    harness.tick();
    harness.finalize(SEED + 13);
    assert_eq!(harness.stored(followed, token(1)), Some((shares(1), KNOWN)));
}

#[tokio::test]
async fn a_lapsed_log_the_sweep_omits_leaves_its_position_finality_stalled() {
    let (mut harness, followed) = resumed(4).await;
    let sold = harness.mine(
        SEED + 10,
        1,
        &[Move::trade(followed, wallet(0x99), token(1), shares(1))],
    );
    harness.apply_released(&[held(HeldPair {
        block: BlockNumber::new(SEED + 10),
        wallet: followed,
        token: token(1),
    })]);
    harness.answering = false;
    harness.finalize(SEED + 10);
    assert_eq!(
        harness.stored(followed, token(1)),
        Some((shares(4), unknown(UnknownReason::FinalityStalled)))
    );
    harness.answering = true;
    harness.answer();
    harness.finalize(SEED + 11);
    assert_eq!(harness.stored(followed, token(1)), Some((shares(3), KNOWN)));
    drop(sold);
}

#[tokio::test]
async fn a_log_below_the_cursor_of_a_token_never_seen_makes_it_unknown_late_log() {
    let (mut harness, followed) = resumed(4).await;
    harness.finalize(SEED + 20);
    let below = harness.mine(
        SEED + 15,
        1,
        &[Move::trade(wallet(0x99), followed, token(2), shares(3))],
    );
    harness.answering = false;
    harness.tracker.arrived_late(&below[0]);
    harness.finalize(SEED + 21);
    assert_eq!(
        harness.stored(followed, token(2)).map(|(_, state)| state),
        Some(unknown(UnknownReason::LateLog))
    );
    harness.answering = true;
    harness.tick();
    harness.finalize(SEED + 22);
    assert_eq!(harness.stored(followed, token(2)), Some((shares(3), KNOWN)));
}

#[tokio::test]
async fn a_lapsed_log_the_sweep_omits_of_a_token_never_seen_makes_it_finality_stalled() {
    let (mut harness, followed) = resumed(4).await;
    // Token 2 is on the CTF ledger: the V2 one reads none of it.
    harness
        .chain
        .ledgers
        .insert(token(2), ProtocolVersion::CtfV1);
    harness.mine(
        SEED + 10,
        1,
        &[Move::trade(wallet(0x99), followed, token(2), shares(3))],
    );
    harness.apply_released(&[held(HeldPair {
        block: BlockNumber::new(SEED + 10),
        wallet: followed,
        token: token(2),
    })]);
    harness.finalize(SEED + 10);
    assert_eq!(
        harness.stored(followed, token(2)).map(|(_, state)| state),
        Some(unknown(UnknownReason::FinalityStalled))
    );
    harness.finalize(SEED + 11);
    assert_eq!(harness.stored(followed, token(2)), Some((shares(3), KNOWN)));
}

#[tokio::test]
async fn a_lapsed_fill_the_sweep_redelivers_leaves_its_released_transfer_known() {
    let (mut harness, followed) = resumed(4).await;
    let sold = harness.mine(
        SEED + 10,
        1,
        &[Move::trade(followed, wallet(0x99), token(1), shares(1))],
    );
    let fill = harness.fill(SEED + 10, 1, followed, Side::Sell, token(1), shares(1));
    harness.release(&sold);
    harness.apply_released(&[held(HeldPair {
        block: BlockNumber::new(SEED + 10),
        wallet: followed,
        token: token(1),
    })]);
    harness.late(&[fill]);
    harness.finalize(SEED + 10);
    assert_eq!(harness.stored(followed, token(1)), Some((shares(3), KNOWN)));
}

#[tokio::test]
async fn a_lapsed_fill_redelivered_without_its_transfer_leaves_the_position_finality_stalled() {
    let (mut harness, followed) = resumed(4).await;
    let sold = harness.mine(
        SEED + 10,
        1,
        &[Move::trade(followed, wallet(0x99), token(1), shares(1))],
    );
    let fill = harness.fill(SEED + 10, 1, followed, Side::Sell, token(1), shares(1));
    harness.apply_released(&[held(HeldPair {
        block: BlockNumber::new(SEED + 10),
        wallet: followed,
        token: token(1),
    })]);
    harness.late(&[fill]);
    harness.answering = false;
    harness.finalize(SEED + 10);
    assert_eq!(
        harness.stored(followed, token(1)),
        Some((shares(4), unknown(UnknownReason::FinalityStalled)))
    );
    drop(sold);
}

#[tokio::test]
async fn a_lapsed_log_the_sweep_redelivers_keeps_the_exact_known_balance() {
    let (mut harness, followed) = resumed(4).await;
    let sold = harness.mine(
        SEED + 10,
        1,
        &[Move::trade(followed, wallet(0x99), token(1), shares(1))],
    );
    harness.apply_released(&[held(HeldPair {
        block: BlockNumber::new(SEED + 10),
        wallet: followed,
        token: token(1),
    })]);
    harness.late(&sold);
    harness.finalize(SEED + 10);
    assert_eq!(harness.stored(followed, token(1)), Some((shares(3), KNOWN)));
    assert_eq!(harness.changes(followed, token(1)), vec![(Reduce, 4, 3)]);
}

#[tokio::test]
async fn a_wallet_stalled_while_its_rows_cannot_be_read_holds_finality_no_more_and_re_reads_them() {
    let mut harness = Harness::new().await;
    let followed = wallet(0x11);
    harness
        .rows
        .commit(&[row(followed, token(1), shares(4), SEED + 5)]);
    harness.chain.credit(followed, token(1), SEED, shares(4));
    // A change the stall drops with the wallet's pending logs.
    harness
        .chain
        .credit(followed, token(1), SEED + 7, shares(2));
    harness.chain.head = SEED + 8;
    harness.rows.fail_reads(true);
    harness
        .tracker
        .covered(followed, BlockNumber::new(SEED + 1));
    harness
        .until("a read of its rows fails", |harness| {
            harness.rows.failed_reads() > 0
        })
        .await;
    assert_eq!(
        harness.tracker.held_from(),
        Some(BlockNumber::new(SEED + 1))
    );
    harness.tracker.stalled(followed);
    assert_eq!(harness.tracker.held_from(), None);
    harness.rows.fail_reads(false);
    harness.answering = false;
    harness.wait_retry();
    harness
        .until("its rows are read and re-baselined", |harness| {
            !harness.requests.is_empty()
        })
        .await;
    harness.finalize(SEED + 8);
    assert_eq!(
        harness.stored(followed, token(1)),
        Some((shares(4), unknown(UnknownReason::FinalityStalled)))
    );
    harness.answering = true;
    harness.answer();
    harness.finalize(SEED + 9);
    assert_eq!(harness.stored(followed, token(1)), Some((shares(6), KNOWN)));
}

#[tokio::test]
async fn a_token_first_seen_while_a_stalled_wallets_rows_are_read_holds_no_finality() {
    let mut harness = Harness::new().await;
    let followed = wallet(0x11);
    harness.chain.credit(followed, token(2), 900, shares(3));
    harness.rows.fail_reads(true);
    harness
        .tracker
        .covered(followed, BlockNumber::new(SEED + 1));
    harness
        .until("a read of its rows fails", |harness| {
            harness.rows.failed_reads() > 0
        })
        .await;
    harness.tracker.stalled(followed);
    let bought = harness.mine(
        SEED + 9,
        1,
        &[Move::trade(wallet(0x99), followed, token(2), shares(2))],
    );
    harness.release(&bought);
    assert_eq!(harness.tracker.held_from(), None);
    harness.rows.fail_reads(false);
    harness.answering = false;
    harness.wait_retry();
    harness
        .until("token 2 is read once the rows come", |harness| {
            !harness.requests.is_empty()
        })
        .await;
    assert!(matches!(
        harness.requests[0].1,
        LedgerRequest::Balances {
            at: BlockTag::Latest,
            ..
        }
    ));
    harness.answering = true;
    harness.answer();
    harness.finalize(SEED + 9);
    assert_eq!(harness.stored(followed, token(2)), Some((shares(5), KNOWN)));
}

#[tokio::test]
async fn a_stalled_wallet_is_finality_stalled_until_re_baselined() {
    let (mut harness, followed) = resumed(4).await;
    let sold = harness.mine(
        SEED + 10,
        1,
        &[Move::trade(followed, wallet(0x99), token(1), shares(1))],
    );
    harness.release(&sold);
    harness.answering = false;
    harness.tracker.stalled(followed);
    harness.finalize(SEED + 10);
    assert_eq!(
        harness.stored(followed, token(1)),
        Some((shares(4), unknown(UnknownReason::FinalityStalled)))
    );
    harness.answering = true;
    harness.answer();
    harness.late(&sold);
    harness.finalize(SEED + 11);
    assert_eq!(harness.stored(followed, token(1)), Some((shares(3), KNOWN)));
}

/// A change the engine recorded at `block` in transaction `tx_n`.
fn recorded(followed: Wallet, tx_n: u64, block: u64) -> RecordedPosition {
    RecordedPosition {
        key: FactKey::position_change(followed, token(1), tx(tx_n)),
        wallet: followed,
        token: token(1),
        tx: tx(tx_n),
        block: BlockNumber::new(block),
    }
}

#[tokio::test]
async fn a_downtime_reorg_retracts_on_a_fresh_receipt_and_an_omitted_transfer_is_counted() {
    let (mut harness, followed) = resumed(4).await;
    // Transaction 2 is in the chain at block 1010; no log brought it. Transaction 1 is gone.
    let kept = harness.mine(
        SEED + 10,
        2,
        &[Move::trade(followed, wallet(0x99), token(1), shares(1))],
    );
    let mut receipt = fixture_receipt("receipt_ctf_direct_match.json");
    receipt.tx = tx(2);
    receipt.block = BlockNumber::new(SEED + 10);
    receipt.logs = kept;
    harness.chain.receipts.insert(tx(2), receipt);
    harness.answering = false;
    let out = harness.tracker.recorded(
        &[
            recorded(followed, 1, SEED + 8),
            recorded(followed, 2, SEED + 10),
        ],
        BlockNumber::new(SEED + 12),
    );
    harness.take(out);
    assert_eq!(harness.requests.len(), 2);
    assert_eq!(
        harness.tracker.held_from(),
        Some(BlockNumber::new(SEED + 8)),
        "the step waits"
    );
    harness.answering = true;
    harness.answer();
    let retracted: Vec<FactKey> = harness
        .facts
        .iter()
        .filter_map(|fact| match fact {
            PositionFact::Retracted { key, .. } => Some(key.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(retracted, vec![recorded(followed, 1, SEED + 8).key]);
    assert_eq!(harness.tracker.omitted_transfers(), 1);
    assert_eq!(harness.tracker.held_from(), None);
    // Judged once.
    let out = harness.tracker.recorded(
        &[recorded(followed, 1, SEED + 8)],
        BlockNumber::new(SEED + 12),
    );
    assert!(out.requests.is_empty());
}

#[tokio::test]
async fn a_lagging_providers_receipt_is_no_evidence_and_retracts_nothing() {
    let (mut harness, followed) = resumed(4).await;
    // No provider is final through the change's block: each asks ends `NotFinal`.
    harness.chain.final_through = Some(SEED + 7);
    let out = harness.tracker.recorded(
        &[recorded(followed, 1, SEED + 8)],
        BlockNumber::new(SEED + 12),
    );
    harness.take(out);
    for _ in 0..MAX_TRIES {
        harness.wait_retry();
    }
    assert_eq!(harness.retracted(), 0);
    assert_eq!(
        harness.tracker.held_from(),
        None,
        "given up, it holds nothing"
    );
}

#[tokio::test]
async fn a_receipt_with_a_malformed_log_is_no_evidence_that_the_transfer_is_absent() {
    let (mut harness, followed) = resumed(4).await;
    let mut receipt = fixture_receipt("receipt_ctf_direct_match.json");
    receipt.tx = tx(1);
    receipt.block = BlockNumber::new(SEED + 8);
    receipt.logs = Vec::new();
    receipt.malformed = 1;
    harness.chain.receipts.insert(tx(1), receipt);
    let out = harness.tracker.recorded(
        &[recorded(followed, 1, SEED + 8)],
        BlockNumber::new(SEED + 12),
    );
    harness.take(out);
    assert_eq!(harness.retracted(), 0);
    assert_eq!(harness.tracker.held_from(), None);
}

#[tokio::test]
async fn a_final_providers_receipt_without_the_transfer_retracts_once_whatever_its_health() {
    let (mut harness, followed) = resumed(4).await;
    // Health is no evidence: the chain task asked only a provider final through the block.
    harness
        .health
        .send_modify(|health| health.providers[0].state = ProviderState::Stale);
    for _ in 0..2 {
        let out = harness.tracker.recorded(
            &[recorded(followed, 1, SEED + 8)],
            BlockNumber::new(SEED + 12),
        );
        harness.take(out);
    }
    assert_eq!(harness.retracted(), 1);
    assert_eq!(harness.tracker.held_from(), None);
}

#[tokio::test]
async fn every_hold_is_released_once_failing_reads_are_given_up() {
    let (mut harness, followed) = resumed(4).await;
    harness.chain.failing = true;
    let bought = harness.mine(
        SEED + 10,
        1,
        &[Move::trade(wallet(0x99), followed, token(2), shares(5))],
    );
    harness.release(&bought);
    assert_eq!(
        harness.tracker.held_from(),
        None,
        "the point read failed over to the head"
    );
    for _ in 0..MAX_TRIES {
        harness.wait_retry();
    }
    harness.finalize(SEED + 10);
    assert_eq!(
        harness.stored(followed, token(2)).map(|(_, state)| state),
        Some(unknown(UnknownReason::BaselineFailed))
    );
    // A settlement whose receipt never comes is a plain transfer.
    let burned = harness.mine(
        SEED + 11,
        2,
        &[Move {
            operator: followed,
            from: followed,
            to: Wallet::from_bytes([0; 20]),
            token: token(1),
            amount: shares(1),
        }],
    );
    harness.chain.failing = false;
    harness.release(&burned);
    assert_eq!(
        harness.tracker.held_from(),
        Some(BlockNumber::new(SEED + 11))
    );
    for _ in 0..MAX_TRIES {
        harness.wait_retry();
    }
    assert_eq!(harness.tracker.held_from(), None);
    assert_eq!(
        harness.changes(followed, token(1)),
        vec![(TransferOut, 4, 3)]
    );
}

/// A resumed wallet with token 1 and `quiet` more positions, audited `audits` times against the
/// rows `open` makes; the stored states after.
async fn audited(
    quiet: u16,
    open: impl Fn(Wallet) -> Vec<OpenRow>,
    audits: u32,
) -> (Harness, Wallet) {
    let (mut harness, followed) = resumed(4).await;
    for n in 2..quiet + 2 {
        harness
            .rows
            .commit(&[row(followed, token(n), shares(1), SEED + 5)]);
        harness.chain.credit(followed, token(n), SEED, shares(1));
    }
    harness.restart();
    harness.follow(followed).await;
    *harness.open.lock().unwrap() = open(followed);
    run_audits(&mut harness, audits).await;
    (harness, followed)
}

/// A wallet seeded from OPEN rows that list its 4 shares of token 1, so the token's market is
/// known, audited `audits` times against the rows `open` makes.
async fn seeded_then_audited(
    open: impl Fn(Wallet) -> Vec<OpenRow>,
    audits: u32,
) -> (Harness, Wallet) {
    let mut harness = Harness::new().await;
    let followed = wallet(0x11);
    harness.chain.credit(followed, token(1), 900, shares(4));
    harness
        .open
        .lock()
        .unwrap()
        .push(OpenRow::ctf(followed, token(1), shares(4)));
    harness.follow(followed).await;
    harness.finalize(SEED + 1);
    harness.chain.head = SEED + 20;
    *harness.open.lock().unwrap() = open(followed);
    run_audits(&mut harness, audits).await;
    (harness, followed)
}

/// The counter of audits whose reads ended.
const AUDITS: &str = "positions_audits_total";

/// Runs `audits` audits, each in its own hour, with a finality step before and after.
async fn run_audits(harness: &mut Harness, audits: u32) {
    for _ in 0..audits {
        // An audit whose read was not whole waits twice as long.
        harness.now = harness
            .now
            .saturating_add(AUDIT_EVERY.saturating_mul(2) + Duration::from_secs(1));
        let counted = Counted::default();
        let _recorder = metrics::set_default_local_recorder(&counted);
        let through = harness.through + 1;
        harness.finalize(through);
        harness
            .until("the audit reads", |_| counted.total(AUDITS) > 0)
            .await;
        let through = harness.through + 1;
        harness.finalize(through);
    }
}

#[tokio::test]
async fn a_combo_and_a_hundred_quiet_positions_stay_known_over_three_audits() {
    let combo = {
        let mut bytes = [3_u8; 32];
        bytes[31] = 1;
        TokenId::from_be_bytes(bytes)
    };
    let (mut harness, followed) = audited(
        100,
        |followed| {
            let mut rows: Vec<OpenRow> = (1..102)
                .map(|n| OpenRow::ctf(followed, token(n), shares(if n == 1 { 4 } else { 1 })))
                .collect();
            let mut listed = OpenRow::ctf(followed, combo, shares(50));
            listed.condition = {
                let mut condition = *combo.as_be_bytes();
                condition[31] = 0;
                condition
            };
            rows.push(listed);
            rows
        },
        3,
    )
    .await;
    harness.finalize(harness.through + 1);
    for n in 1..102 {
        assert_eq!(
            harness.stored(followed, token(n)).map(|(_, state)| state),
            Some(KNOWN),
            "token {n}"
        );
    }
    assert_eq!(
        harness.stored(followed, combo),
        None,
        "the listed combo is never judged"
    );
}

#[tokio::test]
async fn a_held_combo_missing_from_open_is_never_judged() {
    let combo = {
        let mut bytes = [3_u8; 32];
        bytes[31] = 1;
        TokenId::from_be_bytes(bytes)
    };
    let (mut harness, followed) = resumed(4).await;
    harness.rows.commit(&[FinalizedPosition {
        token: combo,
        protocol: ProtocolVersion::PmV2,
        ..row(followed, combo, shares(50), SEED + 5)
    }]);
    harness.chain.credit(followed, combo, SEED, shares(50));
    harness.restart();
    harness.follow(followed).await;
    // Token 1 agrees; the combo, whose market is its own id's, is left out.
    *harness.open.lock().unwrap() = vec![OpenRow::ctf(followed, token(1), shares(4))];
    run_audits(&mut harness, 3).await;
    let held = harness.rows.get(followed, combo).unwrap();
    assert_eq!(
        (held.size.as_micros(), held.state, held.baseline_block.get()),
        (shares(50), KNOWN, SEED)
    );
}

#[tokio::test]
async fn a_present_but_wrong_size_flips_after_two_audits_and_returns_to_known_after_the_rebaseline()
{
    let wrong = |followed| vec![OpenRow::ctf(followed, token(1), shares(9))];
    let (harness, followed) = audited(0, wrong, 1).await;
    assert_eq!(
        harness.stored(followed, token(1)),
        Some((shares(4), KNOWN)),
        "one mismatch is not enough"
    );
    let (mut harness, followed) = audited(0, wrong, 2).await;
    // The re-baseline reads the chain, which holds 4, at its head: the step that reaches that
    // block writes it.
    harness.finalize(harness.chain.head.max(harness.through + 1));
    assert_eq!(harness.stored(followed, token(1)), Some((shares(4), KNOWN)));
    let flipped = harness.rows.get(followed, token(1)).unwrap();
    assert!(
        flipped.baseline_block.get() > super::harness::SEED,
        "re-baselined"
    );
}

#[tokio::test]
async fn a_trade_racing_the_audit_does_not_flip() {
    let racing = |followed| {
        let mut row = OpenRow::ctf(followed, token(1), shares(12));
        // The API has a change newer than the cursor's block time.
        row.last_event_at = super::harness::START.as_millis() / 1_000 + 30 * 86_400;
        vec![row]
    };
    let (harness, followed) = audited(0, racing, 3).await;
    assert_eq!(
        token_one(&harness, followed),
        (shares(4), KNOWN, SEED),
        "never re-baselined"
    );
}

#[tokio::test]
async fn a_position_that_changes_while_its_audit_reads_is_compared_next_time() {
    let (mut harness, followed) = audited(0, |_| Vec::new(), 0).await;
    let mut size = 4;
    for (tx_n, block) in [(1, SEED + 6), (2, SEED + 7)] {
        size += 8;
        // The API already lists the size after the trade the audit races.
        *harness.open.lock().unwrap() = vec![OpenRow::ctf(followed, token(1), shares(size))];
        harness.now = harness
            .now
            .saturating_add(AUDIT_EVERY.saturating_mul(2) + Duration::from_secs(1));
        let counted = Counted::default();
        let _recorder = metrics::set_default_local_recorder(&counted);
        // The audit starts: it holds the size before the trade.
        harness.tick();
        let bought = harness.mine(
            block,
            tx_n,
            &[Move::trade(wallet(0x99), followed, token(1), shares(8))],
        );
        harness.release(&bought);
        harness
            .until("the audit reads", |_| counted.total(AUDITS) > 0)
            .await;
        harness.finalize(block);
    }
    assert_eq!(token_one(&harness, followed), (shares(20), KNOWN, SEED));
}

/// The stored size, state and baseline block of `wallet`'s token 1.
fn token_one(harness: &Harness, wallet: Wallet) -> (i64, PositionState, u64) {
    let row = harness.rows.get(wallet, token(1)).unwrap();
    (row.size.as_micros(), row.state, row.baseline_block.get())
}

#[tokio::test]
async fn a_held_token_missing_from_open_without_a_known_market_is_never_a_mismatch() {
    // Resumed from its rows, the tracker knows no market of token 1 to look it up by.
    let (harness, followed) = audited(0, |_| Vec::new(), 3).await;
    assert_eq!(token_one(&harness, followed), (shares(4), KNOWN, SEED));
}

#[tokio::test]
async fn a_held_token_missing_from_open_and_from_its_market_flips_after_two_audits() {
    let (mut harness, followed) = seeded_then_audited(|_| Vec::new(), 2).await;
    harness.finalize(harness.chain.head.max(harness.through + 1));
    let (size, state, baseline) = token_one(&harness, followed);
    assert_eq!((size, state), (shares(4), KNOWN));
    assert!(baseline > SEED, "re-baselined");
}

#[tokio::test]
async fn an_open_walk_with_a_rejected_row_is_no_evidence_of_a_missing_token() {
    let broken = |followed| {
        let mut row = OpenRow::ctf(followed, token(7), shares(1));
        row.broken = true;
        vec![row]
    };
    let (harness, followed) = seeded_then_audited(broken, 3).await;
    assert_eq!(token_one(&harness, followed).1, KNOWN);
    assert_eq!(token_one(&harness, followed).2, SEED);
}

/// OPEN leaves token 1 out; its market's lookup lists it at `size` on its second page.
fn on_the_second_page(size: i64) -> impl Fn(Wallet) -> Vec<OpenRow> {
    move |followed| {
        (100..1_100)
            .map(|n| OpenRow::ctf(followed, token(n), 0))
            .chain([OpenRow::ctf(followed, token(1), size)])
            .map(|mut row| {
                row.hidden = true;
                row
            })
            .collect()
    }
}

#[tokio::test]
async fn a_market_lookup_reads_on_past_its_first_page() {
    let (harness, followed) = seeded_then_audited(on_the_second_page(shares(4)), 3).await;
    assert_eq!(token_one(&harness, followed), (shares(4), KNOWN, SEED));
    // Only the second page shows the size is wrong.
    let (mut harness, followed) = seeded_then_audited(on_the_second_page(shares(9)), 2).await;
    harness.finalize(harness.chain.head.max(harness.through + 1));
    let (size, state, baseline) = token_one(&harness, followed);
    assert_eq!((size, state), (shares(4), KNOWN));
    assert!(baseline > SEED, "re-baselined");
}
