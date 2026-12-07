//! The tracker's housekeeping: a dropped wallet's reads stop, a lapse marks only the wallets
//! whose coverage held its block, and the lapses a stationary cursor keeps stay bounded.

use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

use polyzing_core::ids::{BlockNumber, ProtocolVersion, Wallet};
use polyzing_core::seams::{PositionState, UnknownReason};
use polyzing_sources::chain::finality::PENDING_CAP_BLOCKS;
use polyzing_sources::chain::pipeline::WalletLedger;
use polyzing_sources::chain::sequencer::{HeldPair, Release};
use polyzing_sources::positions::audit::AUDIT_EVERY;
use polyzing_testkit::fake_data_api::{Reply, Request};
use tokio::sync::watch;

use super::harness::{
    Harness, Move, OpenRow, SEED, held, pages, row, shares, token, unknown, wallet,
};

const KNOWN: PositionState = PositionState::Known;

/// Holds one wallet's `/v2/positions` answers once armed, until opened, and counts its requests.
struct Gate {
    wallet: Wallet,
    state: Mutex<(bool, bool)>,
    opened: Condvar,
    asked: watch::Sender<usize>,
}

impl Gate {
    fn new(wallet: Wallet) -> Arc<Self> {
        Arc::new(Self {
            wallet,
            state: Mutex::new((false, false)),
            opened: Condvar::new(),
            asked: watch::channel(0).0,
        })
    }

    fn arm(&self) {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).0 = true;
    }

    fn open(&self) {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).1 = true;
        self.opened.notify_all();
    }

    fn asked(&self) -> usize {
        *self.asked.borrow()
    }

    /// Counts `request` if it is the wallet's, and waits while the gate is armed and shut. It
    /// blocks the server's thread, so the test runs on several.
    fn pass(&self, request: &Request) {
        let user = self.wallet.to_string();
        if !request
            .query
            .iter()
            .any(|(key, value)| key == "user" && *value == user)
        {
            return;
        }
        self.asked.send_modify(|asked| *asked += 1);
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let _open = self
            .opened
            .wait_while(state, |(armed, open)| *armed && !*open)
            .unwrap_or_else(PoisonError::into_inner);
    }
}

/// A wallet seeded from OPEN rows listing its 4 shares of token 1, so its market is known, with
/// its `/v2/positions` answers behind a gate.
async fn seeded_behind_a_gate() -> (Harness, Wallet, Arc<Gate>) {
    let mut harness = Harness::new().await;
    let followed = wallet(0x11);
    let gate = Gate::new(followed);
    let served = Arc::clone(&harness.open);
    let gated = Arc::clone(&gate);
    harness.api.on("/v2/positions", move |request| -> Reply {
        gated.pass(request);
        pages(
            &served.lock().unwrap_or_else(PoisonError::into_inner),
            request,
        )
    });
    harness.chain.credit(followed, token(1), 900, shares(4));
    harness
        .open
        .lock()
        .unwrap()
        .push(OpenRow::ctf(followed, token(1), shares(4)));
    harness.follow(followed).await;
    harness.finalize(SEED + 1);
    (harness, followed, gate)
}

/// How long a read the tracker should have stopped gets to ask again.
const NO_MORE_WITHIN: Duration = Duration::from_millis(500);

/// Whether the gated wallet is asked for anything past `asked` requests within
/// [`NO_MORE_WITHIN`].
async fn asked_again(gate: &Gate, asked: usize) -> bool {
    let mut seen = gate.asked.subscribe();
    tokio::time::timeout(NO_MORE_WITHIN, seen.wait_for(|now| *now > asked))
        .await
        .is_ok()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_audit_in_flight_when_its_wallet_is_dropped_asks_nothing_more() {
    let (mut harness, followed, gate) = seeded_behind_a_gate().await;
    // OPEN now leaves token 1 out: an audit that goes on looks it up by its market.
    harness.open.lock().unwrap().clear();
    let before = gate.asked();
    gate.arm();
    harness.now = harness
        .now
        .saturating_add(AUDIT_EVERY + Duration::from_secs(1));
    harness
        .until("the audit asks for OPEN", |_| gate.asked() > before)
        .await;
    harness.tracker.dropped(followed);
    let asked = gate.asked();
    gate.open();
    assert!(
        !asked_again(&gate, asked).await,
        "the dropped wallet's audit read on"
    );
    harness.tick();
    assert_eq!(gate.asked(), asked);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_seed_walk_in_flight_when_its_wallet_is_dropped_asks_nothing_more() {
    let mut harness = Harness::new().await;
    let followed = wallet(0x11);
    let gate = Gate::new(followed);
    let served = Arc::clone(&harness.open);
    let gated = Arc::clone(&gate);
    harness.api.on("/v2/positions", move |request| -> Reply {
        gated.pass(request);
        pages(
            &served.lock().unwrap_or_else(PoisonError::into_inner),
            request,
        )
    });
    // Two pages: a walk that goes on asks for the second.
    *harness.open.lock().unwrap() = (1..1_002)
        .map(|n| OpenRow::ctf(followed, token(n), 0))
        .collect();
    gate.arm();
    harness
        .tracker
        .covered(followed, BlockNumber::new(SEED + 1));
    harness
        .until("the seed asks for OPEN", |_| gate.asked() > 0)
        .await;
    harness.tracker.dropped(followed);
    let asked = gate.asked();
    gate.open();
    assert!(
        !asked_again(&gate, asked).await,
        "the dropped wallet's OPEN walk read on"
    );
}

#[tokio::test]
async fn a_lapse_before_a_wallets_coverage_leaves_its_seeded_position_known() {
    let mut harness = Harness::new().await;
    let sender = wallet(0x99);
    let followed = wallet(0x11);
    // A to B at block N; B is followed from N + 1 and seeded at N, which holds the transfer.
    harness.mine(
        SEED,
        1,
        &[Move::trade(sender, followed, token(1), shares(4))],
    );
    harness
        .open
        .lock()
        .unwrap()
        .push(OpenRow::ctf(followed, token(1), shares(4)));
    harness.follow(followed).await;
    harness.apply_released(&[
        held(HeldPair {
            block: BlockNumber::new(SEED),
            wallet: sender,
            token: token(1),
        }),
        held(HeldPair {
            block: BlockNumber::new(SEED),
            wallet: followed,
            token: token(1),
        }),
    ]);
    harness.answering = false;
    harness.finalize(SEED + 1);
    assert_eq!(harness.stored(followed, token(1)), Some((shares(4), KNOWN)));
    assert!(harness.requests.is_empty(), "nothing is re-baselined");
}

#[tokio::test]
async fn a_lapse_at_the_first_block_of_a_wallets_coverage_is_finality_stalled() {
    let mut harness = Harness::new().await;
    let followed = wallet(0x11);
    harness.chain.credit(followed, token(1), 900, shares(4));
    harness
        .open
        .lock()
        .unwrap()
        .push(OpenRow::ctf(followed, token(1), shares(4)));
    harness.follow(followed).await;
    harness.mine(
        SEED + 1,
        1,
        &[Move::trade(followed, wallet(0x99), token(1), shares(1))],
    );
    harness.apply_released(&[held(HeldPair {
        block: BlockNumber::new(SEED + 1),
        wallet: followed,
        token: token(1),
    })]);
    harness.answering = false;
    harness.finalize(SEED + 1);
    assert_eq!(
        harness.stored(followed, token(1)),
        Some((shares(4), unknown(UnknownReason::FinalityStalled)))
    );
}

/// A wallet that resumes from a stored row of 4 shares of token 1.
async fn resumed() -> (Harness, Wallet) {
    let mut harness = Harness::new().await;
    let followed = wallet(0x11);
    harness
        .rows
        .commit(&[row(followed, token(1), shares(4), SEED + 5)]);
    harness.chain.credit(followed, token(1), SEED, shares(4));
    harness.chain.head = SEED + 5;
    harness.follow(followed).await;
    (harness, followed)
}

/// Token `token_n` of `followed` lapsed at `block`.
fn lapse(followed: Wallet, token_n: u16, block: u64) -> Release {
    held(HeldPair {
        block: BlockNumber::new(block),
        wallet: followed,
        token: token(token_n),
    })
}

/// A wallet resumed from 4 shares of token 1, its pair lapsed at `blocks` blocks from
/// `SEED + 10` on, and a finality step below all of them.
async fn lapsed_at(blocks: u64) -> (Harness, Wallet) {
    let (mut harness, followed) = resumed().await;
    let lapsed: Vec<Release> = (0..blocks)
        .map(|n| lapse(followed, 1, SEED + 10 + n))
        .collect();
    harness.answering = false;
    harness.apply_released(&lapsed);
    harness.finalize(SEED + 6);
    (harness, followed)
}

#[tokio::test]
async fn lapses_at_up_to_the_cap_of_blocks_wait_for_finality() {
    let (harness, followed) = lapsed_at(PENDING_CAP_BLOCKS).await;
    assert_eq!(harness.stored(followed, token(1)), Some((shares(4), KNOWN)));
}

#[tokio::test]
async fn lapses_at_more_blocks_than_the_cap_give_the_lowest_up_as_finality_stalled() {
    let (harness, followed) = lapsed_at(PENDING_CAP_BLOCKS + 1).await;
    assert_eq!(
        harness.stored(followed, token(1)),
        Some((shares(4), unknown(UnknownReason::FinalityStalled)))
    );
}

#[tokio::test]
async fn lapses_of_several_pairs_at_one_block_count_once_toward_the_cap() {
    let (mut harness, followed) = resumed().await;
    let lapsed: Vec<Release> = (0..PENDING_CAP_BLOCKS)
        .flat_map(|n| [1, 2].map(|token_n| lapse(followed, token_n, SEED + 10 + n)))
        .collect();
    harness.answering = false;
    harness.apply_released(&lapsed);
    harness.finalize(SEED + 6);
    assert_eq!(harness.stored(followed, token(1)), Some((shares(4), KNOWN)));
}

#[tokio::test]
async fn a_token_never_seen_given_up_while_its_ledger_is_read_is_finality_stalled_once_read() {
    let (mut harness, followed) = resumed().await;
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
    harness.answering = false;
    let lapsed: Vec<Release> = std::iter::once(lapse(followed, 2, SEED + 10))
        .chain((1..=PENDING_CAP_BLOCKS).map(|n| lapse(followed, 1, SEED + 10 + n)))
        .collect();
    harness.apply_released(&lapsed);
    assert_eq!(
        harness.stored(followed, token(2)),
        None,
        "its ledger is read"
    );
    harness.answer();
    harness.finalize(SEED + 6);
    assert_eq!(
        harness.stored(followed, token(2)).map(|(_, state)| state),
        Some(unknown(UnknownReason::FinalityStalled))
    );
}
