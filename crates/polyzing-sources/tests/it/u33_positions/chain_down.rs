//! `Unknown(chain_down)` is a display state only (decision D8, A §3.8 and §5): a chain outage
//! that a backfill covers in order leaves the stored position `Known` and exact, with no
//! re-baseline.

use polyzing_core::event::kinds::PositionChangeKind::Add;
use polyzing_core::ids::{TokenId, Wallet};
use polyzing_core::money::Side;
use polyzing_core::seams::{FinalizedPosition, PositionState, UnknownReason};
use polyzing_sources::chain::ProviderState;
use polyzing_sources::chain::decode::DecodedLog;
use polyzing_sources::chain::pipeline::LedgerRequest;
use polyzing_sources::chain::sequencer::{Release, SequencedLog, Stream, Subscription};
use polyzing_sources::positions::tracker::{CHAIN_DOWN_AFTER, WalletBoard};

use super::harness::{Harness, Move, SEED, hot, row, shares, token, unknown, wallet};

const KNOWN: PositionState = PositionState::Known;

/// The followed wallet's positions as its board shows them: token, size and state.
fn shown(board: &WalletBoard, followed: Wallet) -> Vec<(TokenId, i64, PositionState)> {
    board.borrow()[&followed]
        .positions
        .iter()
        .map(|position| (position.token, position.size.as_micros(), position.state))
        .collect()
}

/// `logs` as a backfill hands them on: fetched by range, so released as delayed.
fn backfilled(logs: &[DecodedLog]) -> Vec<Release> {
    logs.iter()
        .map(|log| {
            Release::Log(SequencedLog {
                provider: hot(),
                subscription: Subscription {
                    stream: Stream::WalletTransfers,
                    chunk: 0,
                },
                log: log.clone(),
                delayed: true,
                observed: 0,
            })
        })
        .collect()
}

/// The balance reads among `requests` that cover `followed`'s `held` token.
fn balance_reads(harness: &Harness, followed: Wallet, held: TokenId) -> Vec<LedgerRequest> {
    harness
        .requests
        .iter()
        .filter_map(|(_, request)| match request {
            LedgerRequest::Balances { holdings, .. } if holdings.contains(&(followed, held)) => {
                Some(request.clone())
            }
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn an_outage_a_backfill_covers_shows_chain_down_stores_known_and_re_baselines_nothing() {
    let mut harness = Harness::new().await;
    let followed = wallet(0x11);
    let held = token(1);
    let cursor = SEED + 5;
    harness
        .rows
        .commit(&[row(followed, held, shares(10), cursor)]);
    harness.chain.credit(followed, held, SEED, shares(10));
    harness.chain.head = cursor;
    harness.follow(followed).await;
    let board = harness.tracker.wallet_board();
    assert_eq!(shown(&board, followed), [(held, shares(10), KNOWN)]);

    // Every provider goes stale. From here on requests wait, so any balance read shows.
    harness.answering = false;
    let outage_from = harness.now;
    harness.health.send_modify(|health| {
        health.head_received_at = Some(outage_from);
        for provider in &mut health.providers {
            provider.state = ProviderState::Stale;
        }
    });
    let down_for = CHAIN_DOWN_AFTER.as_secs() * 12;
    for _ in 0..down_for {
        harness.tick();
    }
    let chain_down = unknown(UnknownReason::ChainDown);
    assert_eq!(shown(&board, followed), [(held, shares(10), chain_down)]);

    // The wallet buys 3 shares during the outage; nobody hears it.
    let bought_at = cursor + 3;
    let mut outage_logs = harness.mine(
        bought_at,
        1,
        &[Move::trade(wallet(0x99), followed, held, shares(3))],
    );
    outage_logs.push(harness.fill(bought_at, 1, followed, Side::Buy, held, shares(3)));
    harness.chain.head = cursor + 8;
    for _ in 0..down_for {
        harness.tick();
    }
    assert_eq!(shown(&board, followed), [(held, shares(10), chain_down)]);
    assert_eq!(harness.stored(followed, held), Some((shares(10), KNOWN)));

    // A provider is back: the board shows the position's own state again.
    let back_at = harness.now;
    harness.health.send_modify(|health| {
        health.head_received_at = Some(back_at);
        for provider in &mut health.providers {
            provider.state = ProviderState::Fresh;
        }
    });
    harness.tick();
    assert_eq!(shown(&board, followed), [(held, shares(10), KNOWN)]);

    // The backfill hands on the outage's logs in order, then finality passes them.
    harness.apply_released(&backfilled(&outage_logs));
    assert_eq!(harness.changes(followed, held), vec![(Add, 10, 13)]);
    harness.tick();
    assert_eq!(shown(&board, followed), [(held, shares(13), KNOWN)]);
    let mut committed: Vec<FinalizedPosition> = harness.finalize(bought_at);
    committed.extend(harness.finalize(cursor + 8));
    for _ in 0..3 {
        harness.tick();
    }

    assert_eq!(harness.stored(followed, held), Some((shares(13), KNOWN)));
    assert_eq!(
        harness.chain.balance(followed, held, cursor + 8),
        shares(13),
        "the stored size is the chain's"
    );
    assert!(
        committed
            .iter()
            .any(|row| row.wallet == followed && row.token == held),
        "a step wrote the position"
    );
    assert!(
        committed
            .iter()
            .all(|row| row.state != chain_down && row.state == KNOWN),
        "no step stored anything but Known: {committed:?}"
    );
    assert_eq!(
        balance_reads(&harness, followed, held),
        Vec::<LedgerRequest>::new(),
        "no re-baseline since the outage began"
    );
    assert_eq!(shown(&board, followed), [(held, shares(13), KNOWN)]);
}
