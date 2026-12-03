//! What a finality step commits is enough to resume exactly: no row runs ahead of its step, and
//! a position still waiting for its first balance is stored `Unknown` once a step passes it.

use polyzing_core::event::kinds::PositionChangeKind::Reduce;
use polyzing_core::ids::BlockNumber;
use polyzing_core::money::Side;
use polyzing_core::seams::PositionState;

use polyzing_sources::chain::pipeline::WalletLedger;

use super::harness::{Harness, Move, OpenRow, SEED, row, shares, token, wallet};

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
