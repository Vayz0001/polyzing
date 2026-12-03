//! What a finality step commits is enough to resume exactly: no row runs ahead of its step, and
//! a position whose balance is still read, or was read past the step, is stored `Unknown` at
//! every step until one reaches its settled block.

use polyzing_core::event::fact::FactKey;
use polyzing_core::event::kinds::PositionChangeKind::Reduce;
use polyzing_core::ids::{BlockNumber, ProtocolVersion, TokenId, Wallet};
use polyzing_core::money::Side;
use polyzing_core::seams::{PositionState, UnknownReason};

use polyzing_sources::chain::pipeline::{
    LedgerAnswer, LedgerFailure, LedgerRequest, RecordedPosition, WalletLedger,
};
use polyzing_sources::chain::rpc::BlockTag;

use super::harness::{
    Harness, Move, OpenRow, SEED, block_hash, hot, row, shares, token, tx, unknown, wallet,
};

const KNOWN: PositionState = PositionState::Known;

/// A wallet that resumes from a stored row of 4 shares of token 1.
async fn resumed() -> Harness {
    let mut harness = Harness::new().await;
    let followed = wallet(0x11);
    harness
        .rows
        .commit(&[row(followed, token(1), shares(4), SEED + 5)]);
    harness.chain.credit(followed, token(1), SEED, shares(4));
    harness.chain.head = SEED + 5;
    harness.follow(followed).await;
    harness
}

#[tokio::test]
async fn a_seed_on_a_head_read_is_stored_unknown_once_a_step_passes_its_change() {
    let mut harness = Harness::new().await;
    let followed = wallet(0x11);
    harness.chain.credit(followed, token(1), 900, shares(3));
    harness
        .open
        .lock()
        .unwrap()
        .push(OpenRow::ctf(followed, token(1), shares(3)));
    // The seed's point read fails and falls back to the head, whose first read fails too.
    harness.chain.failing = true;
    harness.follow(followed).await;
    harness.chain.failing = false;
    let sold = harness.mine(
        SEED + 2,
        1,
        &[Move::trade(followed, wallet(0x99), token(1), shares(1))],
    );
    harness.release(&sold);
    harness.finalize(SEED + 2);
    // Killed before the head read: the restart replays only what is past block 1002.
    harness.restart();
    harness.follow(followed).await;
    harness.finalize(SEED + 3);
    assert_eq!(harness.stored(followed, token(1)), Some((shares(2), KNOWN)));
}

#[tokio::test]
async fn a_point_read_ahead_of_the_step_is_written_only_by_a_step_that_reaches_it() {
    let mut harness = resumed().await;
    let followed = wallet(0x11);
    harness.chain.credit(followed, token(2), 900, shares(2));
    let bought = harness.mine(
        SEED + 20,
        1,
        &[Move::trade(wallet(0x99), followed, token(2), shares(5))],
    );
    harness.release(&bought);
    // A sweep's step through an earlier block.
    let rows = harness.finalize(SEED + 10);
    assert!(
        rows.iter()
            .all(|row| row.applied_through.get() <= SEED + 10),
        "{rows:?}"
    );
    harness.finalize(SEED + 20);
    assert_eq!(harness.stored(followed, token(2)), Some((shares(7), KNOWN)));
}

#[tokio::test]
async fn a_head_read_baseline_keeps_the_fill_its_change_needs_past_the_step() {
    let mut harness = resumed().await;
    let followed = wallet(0x11);
    harness.chain.failing = true;
    let mut logs = harness.mine(
        SEED + 10,
        1,
        &[Move::trade(wallet(0x99), followed, token(2), shares(4))],
    );
    logs.push(harness.fill(SEED + 10, 1, followed, Side::Buy, token(2), shares(4)));
    harness.release(&logs);
    harness.chain.failing = false;
    harness.finalize(SEED + 10);
    harness.wait_retry();
    let drafts = harness.drafts(followed, token(2));
    assert!(
        drafts
            .last()
            .is_some_and(|draft| draft.fill.is_some() && draft.cost_after.is_some()),
        "{drafts:?}"
    );
}

#[tokio::test]
async fn a_restart_between_a_sweep_step_and_the_head_reads_block_keeps_the_buffered_transfer() {
    let mut harness = resumed().await;
    let followed = wallet(0x11);
    harness.chain.failing = true;
    let bought = harness.mine(
        SEED + 10,
        1,
        &[Move::trade(wallet(0x99), followed, token(2), shares(5))],
    );
    harness.release(&bought);
    harness.chain.failing = false;
    harness.chain.head = SEED + 30;
    // The head read answers at block 1030; logs have arrived only through 1015.
    harness.wait_retry();
    harness.finalize(SEED + 15);
    harness.restart();
    harness.follow(followed).await;
    harness.finalize(SEED + 31);
    assert_eq!(harness.stored(followed, token(2)), Some((shares(5), KNOWN)));
}

#[tokio::test]
async fn a_resumed_wallet_reads_its_stale_rows_again() {
    let mut harness = Harness::new().await;
    let followed = wallet(0x11);
    harness.rows.commit(&[
        row(followed, token(1), shares(4), SEED + 5),
        row(followed, token(2), shares(2), SEED - 50),
    ]);
    harness.chain.credit(followed, token(1), SEED, shares(4));
    // Token 2 grew while the wallet was not followed, and has not moved since.
    harness
        .chain
        .credit(followed, token(2), SEED - 60, shares(2));
    harness
        .chain
        .credit(followed, token(2), SEED - 10, shares(4));
    harness.chain.head = SEED + 5;
    harness.follow(followed).await;
    harness.finalize(SEED + 5);
    assert_eq!(harness.stored(followed, token(1)), Some((shares(4), KNOWN)));
    assert_eq!(harness.stored(followed, token(2)), Some((shares(6), KNOWN)));
}

#[tokio::test]
async fn a_transfer_buffered_while_the_rows_load_is_drafted_on_its_valid_row() {
    let mut harness = Harness::new().await;
    let followed = wallet(0x11);
    harness
        .rows
        .commit(&[row(followed, token(1), shares(4), SEED + 5)]);
    harness.chain.credit(followed, token(1), SEED, shares(4));
    harness
        .tracker
        .covered(followed, BlockNumber::new(SEED + 1));
    let sold = harness.mine(
        SEED + 6,
        1,
        &[Move::trade(followed, wallet(0x99), token(1), shares(1))],
    );
    harness.release(&sold);
    harness
        .until("the wallet resumes", |harness| {
            harness.tracker.held_from().is_none()
        })
        .await;
    assert_eq!(harness.changes(followed, token(1)), vec![(Reduce, 4, 3)]);
    harness.finalize(SEED + 6);
    assert_eq!(harness.stored(followed, token(1)), Some((shares(3), KNOWN)));
}

#[tokio::test]
async fn a_parked_position_follows_every_step_its_first_balance_stays_out() {
    let mut harness = resumed().await;
    let followed = wallet(0x11);
    harness.chain.failing = true;
    let bought = harness.mine(
        SEED + 10,
        1,
        &[Move::trade(wallet(0x99), followed, token(2), shares(5))],
    );
    harness.release(&bought);
    harness.finalize(SEED + 10);
    let again = harness.mine(
        SEED + 13,
        2,
        &[Move::trade(wallet(0x99), followed, token(2), shares(3))],
    );
    harness.release(&again);
    harness.finalize(SEED + 15);
    // Killed here. After the restart a lagging provider's head is before the second buy.
    harness.restart();
    harness.chain.failing = false;
    harness.chain.head = SEED + 11;
    harness.follow(followed).await;
    harness.finalize(SEED + 16);
    assert_eq!(
        harness.stored(followed, token(2)),
        Some((0, unknown(UnknownReason::BaselineFailed)))
    );
    harness.chain.head = SEED + 16;
    harness.wait_retry();
    harness.finalize(SEED + 17);
    assert_eq!(harness.stored(followed, token(2)), Some((shares(8), KNOWN)));
}

#[tokio::test]
async fn an_unknown_position_follows_every_step_its_re_baseline_stays_out() {
    let mut harness = resumed().await;
    let followed = wallet(0x11);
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
    let again = harness.mine(
        SEED + 14,
        2,
        &[Move::trade(followed, wallet(0x99), token(1), shares(1))],
    );
    harness.release(&again);
    harness.finalize(SEED + 16);
    // Killed here. After the restart a lagging provider's head is before the second sale.
    harness.restart();
    harness.chain.head = SEED + 13;
    harness.answering = true;
    harness.follow(followed).await;
    harness.finalize(SEED + 17);
    assert_eq!(
        harness.stored(followed, token(1)),
        Some((shares(4), unknown(UnknownReason::Gap)))
    );
    harness.chain.head = SEED + 17;
    harness.wait_retry();
    harness.finalize(SEED + 18);
    assert_eq!(harness.stored(followed, token(1)), Some((0, KNOWN)));
}

/// A `balanceOfBatch` word of `amount` micro-shares.
fn word(amount: i64) -> [u8; 32] {
    let mut word = [0_u8; 32];
    word[24..].copy_from_slice(&u64::try_from(amount).unwrap().to_be_bytes());
    word
}

/// A change the engine recorded of token `token_n` at `block`, in transaction `tx_n`.
fn recorded(followed: Wallet, token_n: u16, tx_n: u64, block: u64) -> RecordedPosition {
    RecordedPosition {
        key: FactKey::position_change(followed, token(token_n), tx(tx_n)),
        wallet: followed,
        token: token(token_n),
        tx: tx(tx_n),
        block: BlockNumber::new(block),
    }
}

/// Answers `followed`'s head read of `token` at `at`, leaving every other request out.
fn answer_head_read(harness: &mut Harness, followed: Wallet, token: TokenId, at: u64) {
    let asked = std::mem::take(&mut harness.requests);
    let (mine, others): (Vec<_>, Vec<_>) = asked.into_iter().partition(|(_, request)| {
        matches!(
            request,
            LedgerRequest::Balances { holdings, at: BlockTag::Latest, .. }
                if holdings.as_slice() == [(followed, token)]
        )
    });
    assert_eq!(mine.len(), 1, "the head read is asked");
    harness.requests = others;
    let balance = harness.chain.balance(followed, token, at);
    let out = harness.tracker.answered(
        mine[0].0,
        Ok(LedgerAnswer::Balances {
            provider: hot(),
            at: BlockNumber::new(at),
            hash: block_hash(at),
            balances: vec![word(balance)],
        }),
    );
    harness.take(out);
}

#[tokio::test]
async fn a_re_baseline_settled_ahead_of_a_held_step_is_stored_unknown_at_the_step() {
    let mut harness = resumed().await;
    let followed = wallet(0x11);
    harness.finalize(SEED + 10);
    // Token 1 gained a share at 1008, delivered below the cursor.
    let below = harness.mine(
        SEED + 8,
        1,
        &[Move::trade(wallet(0x99), followed, token(1), shares(1))],
    );
    harness.answering = false;
    harness.tracker.arrived_late(&below[0]);
    let sold = harness.mine(
        SEED + 17,
        2,
        &[Move::trade(followed, wallet(0x99), token(1), shares(1))],
    );
    harness.release(&sold);
    // A buy after the re-baseline's block stays pending past it.
    let bought = harness.mine(
        SEED + 19,
        3,
        &[Move::trade(wallet(0x99), followed, token(1), shares(1))],
    );
    harness.release(&bought);
    answer_head_read(&mut harness, followed, token(1), SEED + 18);
    // A change recorded at 1014 that no log brought in this run: inside recorded(), after the
    // re-baseline settled at 1018, the read of its receipt, which stays out, holds the step.
    harness.finalize_with(&[recorded(followed, 7, 77, SEED + 14)], SEED + 20);
    assert_eq!(
        harness.through,
        SEED + 13,
        "the receipt read holds the step"
    );
    assert_eq!(
        harness.stored(followed, token(1)),
        Some((shares(4), unknown(UnknownReason::LateLog)))
    );
    // Killed here. The restart replays every log past the cursor.
    harness.restart();
    harness.answering = true;
    harness.follow(followed).await;
    harness.release(&sold);
    harness.release(&bought);
    harness.finalize(SEED + 20);
    assert_eq!(
        harness.chain.balance(followed, token(1), SEED + 20),
        shares(5)
    );
    assert_eq!(harness.stored(followed, token(1)), Some((shares(5), KNOWN)));
}

#[tokio::test]
async fn a_seed_position_whose_first_balance_stays_out_is_parked_beside_the_seeded_rows() {
    let mut harness = Harness::new().await;
    let followed = wallet(0x11);
    // A V2 token, whose condition is its top 31 bytes: the seed reads it in its own request.
    let mut bytes = [0x0a_u8; 32];
    bytes[31] = 1;
    let v2 = TokenId::from_be_bytes(bytes);
    bytes[31] = 0;
    harness.chain.credit(followed, token(1), 900, shares(3));
    harness.chain.credit(followed, v2, 900, shares(2));
    *harness.open.lock().unwrap() = vec![
        OpenRow::ctf(followed, token(1), shares(3)),
        OpenRow {
            condition: bytes,
            ..OpenRow::ctf(followed, v2, shares(2))
        },
    ];
    harness.answering = false;
    harness
        .tracker
        .covered(followed, BlockNumber::new(SEED + 1));
    harness
        .until("the seed is asked on both ledgers", |harness| {
            harness.requests.len() == 2
        })
        .await;
    // The V2 seed read fails, and so does its fallback at the head.
    for (id, request) in std::mem::take(&mut harness.requests) {
        let answer = match &request {
            LedgerRequest::Balances {
                ledger: ProtocolVersion::PmV2,
                ..
            } => Err(LedgerFailure::JobEnded),
            _ => harness.read(&request),
        };
        let out = harness.tracker.answered(id, answer);
        harness.take(out);
    }
    harness.finalize(SEED + 2);
    assert_eq!(harness.stored(followed, token(1)), Some((shares(3), KNOWN)));
    assert_eq!(
        harness.stored(followed, v2),
        Some((0, unknown(UnknownReason::BaselineFailed)))
    );
    // Killed here: the restart resumes from token 1's row, and reads token 2 again only
    // because a row stands for it.
    harness.restart();
    harness.chain.head = SEED + 3;
    harness.answering = true;
    harness.follow(followed).await;
    harness.finalize(SEED + 3);
    assert_eq!(harness.stored(followed, v2), Some((shares(2), KNOWN)));
}

#[tokio::test]
async fn a_never_stored_seed_position_settled_ahead_of_the_step_is_stored_unknown_at_it() {
    let mut harness = Harness::new().await;
    let followed = wallet(0x11);
    // A V2 token, read in its own request.
    let mut bytes = [0x0a_u8; 32];
    bytes[31] = 1;
    let v2 = TokenId::from_be_bytes(bytes);
    bytes[31] = 0;
    harness.chain.credit(followed, token(1), 900, shares(3));
    harness.chain.credit(followed, v2, 900, shares(2));
    *harness.open.lock().unwrap() = vec![
        OpenRow::ctf(followed, token(1), shares(3)),
        OpenRow {
            condition: bytes,
            ..OpenRow::ctf(followed, v2, shares(2))
        },
    ];
    harness.answering = false;
    harness
        .tracker
        .covered(followed, BlockNumber::new(SEED + 1));
    harness
        .until("the seed is asked on both ledgers", |harness| {
            harness.requests.len() == 2
        })
        .await;
    // The V2 seed read fails; its fallback reads the head at 1005, ahead of the step.
    for (id, request) in std::mem::take(&mut harness.requests) {
        let answer = match &request {
            LedgerRequest::Balances {
                ledger: ProtocolVersion::PmV2,
                ..
            } => Err(LedgerFailure::JobEnded),
            _ => harness.read(&request),
        };
        let out = harness.tracker.answered(id, answer);
        harness.take(out);
    }
    answer_head_read(&mut harness, followed, v2, SEED + 5);
    // A recorded change's receipt read, which stays out, holds the step at 1002.
    harness.finalize_with(&[recorded(followed, 7, 77, SEED + 3)], SEED + 6);
    assert_eq!(harness.through, SEED + 2, "the receipt read holds the step");
    assert_eq!(
        harness.stored(followed, v2).map(|(_, state)| state),
        Some(unknown(UnknownReason::BaselineFailed))
    );
    // Killed here: the restart resumes from token 1's row, and reads the V2 token again only
    // because a row stands for it.
    harness.restart();
    harness.chain.head = SEED + 6;
    harness.answering = true;
    harness.follow(followed).await;
    harness.finalize(SEED + 6);
    assert_eq!(harness.stored(followed, token(1)), Some((shares(3), KNOWN)));
    assert_eq!(harness.stored(followed, v2), Some((shares(2), KNOWN)));
}

#[tokio::test]
async fn a_settled_row_with_only_later_changes_pending_is_not_rewritten_at_a_step() {
    let mut harness = resumed().await;
    let followed = wallet(0x11);
    harness.finalize(SEED + 10);
    let sold = harness.mine(
        SEED + 15,
        1,
        &[Move::trade(followed, wallet(0x99), token(1), shares(1))],
    );
    harness.release(&sold);
    let rows = harness.finalize(SEED + 12);
    assert!(
        rows.is_empty(),
        "nothing of token 1 changed through the step"
    );
    assert_eq!(harness.stored(followed, token(1)), Some((shares(4), KNOWN)));
    harness.finalize(SEED + 15);
    assert_eq!(harness.stored(followed, token(1)), Some((shares(3), KNOWN)));
}
