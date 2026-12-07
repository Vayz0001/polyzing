//! The tracker's housekeeping: a dropped wallet's reads stop, a lapse marks only the wallets
//! whose coverage held its block, and the lapses a stationary cursor keeps stay bounded.

use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

use polyzing_core::ids::{BlockNumber, ProtocolVersion, Wallet};
use polyzing_core::seams::{PositionState, UnknownReason};
use polyzing_sources::chain::finality::PENDING_CAP_BLOCKS;
use polyzing_sources::chain::pipeline::{
    LedgerFailure, LedgerRequest, LedgerRequestId, WalletLedger,
};
use polyzing_sources::chain::sequencer::{HeldPair, Release};
use polyzing_sources::positions::audit::AUDIT_EVERY;
use polyzing_sources::positions::tracker::{AUDIT_PROBES, MAX_TRIES};
use polyzing_testkit::fake_data_api::{Reply, Request};
use tokio::sync::watch;

use super::harness::{
    Counted, Harness, Move, OpenRow, SEED, held, pages, row, shares, token, unknown, wallet,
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

/// Ticks until no read task of the tracker's holds its Data API budget beyond `idle` holders:
/// every read task it started has ended and its future is dropped, whether it ran to its end or
/// was stopped. Only a hung task makes the harness's watchdog fail it.
async fn reads_ended(harness: &mut Harness, idle: usize) {
    harness
        .until("the tracker's read tasks end", |harness| {
            Arc::strong_count(&harness.budget) == idle
        })
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_audit_in_flight_when_its_wallet_is_dropped_asks_nothing_more() {
    let (mut harness, followed, gate) = seeded_behind_a_gate().await;
    let idle = Arc::strong_count(&harness.budget);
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
    assert!(
        Arc::strong_count(&harness.budget) > idle,
        "the audit holds the budget"
    );
    harness.tracker.dropped(followed);
    let asked = gate.asked();
    gate.open();
    reads_ended(&mut harness, idle).await;
    assert_eq!(gate.asked(), asked, "the dropped wallet's audit read on");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_seed_walk_in_flight_when_its_wallet_is_dropped_asks_nothing_more() {
    let mut harness = Harness::new().await;
    let idle = Arc::strong_count(&harness.budget);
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
    assert!(
        Arc::strong_count(&harness.budget) > idle,
        "the walk holds the budget"
    );
    harness.tracker.dropped(followed);
    let asked = gate.asked();
    gate.open();
    reads_ended(&mut harness, idle).await;
    assert_eq!(
        gate.asked(),
        asked,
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

/// Whether `stored` is `Unknown(finality_stalled)`, or known at `size` from a read that covers
/// the given-up lapse.
fn stalled_or(stored: Option<(i64, PositionState)>, size: i64) -> bool {
    matches!(
        stored,
        Some((_, PositionState::Unknown(UnknownReason::FinalityStalled)))
    ) || stored == Some((size, KNOWN))
}

/// Whether `stored` is `Unknown` for any reason, or known at `size` from a read that covers
/// the given-up lapse.
fn unknown_or(stored: Option<(i64, PositionState)>, size: i64) -> bool {
    matches!(stored, Some((_, PositionState::Unknown(_)))) || stored == Some((size, KNOWN))
}

/// Which comes first after a lapse is given up while its token's ledger is read.
#[derive(Clone, Copy)]
enum First {
    /// The sweep hands the earlier log late.
    LateLog,
    /// The ledger reads answer.
    Answers,
}

/// A token never seen, 3 shares of which `followed` receives at `SEED + 10`, then moves by
/// `at_lapse` at `SEED + 20` in a log that lapses and is given up while its ledger is read; the
/// sweep hands the earlier log late, before or after the reads answer. The position after a step
/// through `SEED + 20`.
async fn late_below_a_given_up_lapse(at_lapse: Move, first: First) -> (Harness, Wallet) {
    let (mut harness, followed) = resumed().await;
    // Token 2 is on the CTF ledger: the V2 one reads none of it.
    harness
        .chain
        .ledgers
        .insert(token(2), ProtocolVersion::CtfV1);
    let earlier = harness.mine(
        SEED + 10,
        1,
        &[Move::trade(wallet(0x99), followed, token(2), shares(3))],
    );
    harness.mine(SEED + 20, 2, &[at_lapse]);
    harness.answering = false;
    let lapsed: Vec<Release> = std::iter::once(lapse(followed, 2, SEED + 20))
        .chain((1..=PENDING_CAP_BLOCKS).map(|n| lapse(followed, 1, SEED + 20 + n)))
        .collect();
    harness.apply_released(&lapsed);
    match first {
        First::LateLog => {
            harness.late(&earlier);
            harness.answer();
        }
        First::Answers => {
            harness.answer();
            harness.late(&earlier);
            harness.answer();
        }
    }
    harness.finalize(SEED + 20);
    (harness, followed)
}

#[tokio::test]
async fn a_late_log_below_a_given_up_lapse_of_a_token_never_seen_keeps_the_lapse_owed() {
    let followed = wallet(0x11);
    let (harness, followed) = late_below_a_given_up_lapse(
        Move::trade(wallet(0x99), followed, token(2), shares(2)),
        First::LateLog,
    )
    .await;
    let stored = harness.stored(followed, token(2));
    assert!(stalled_or(stored, shares(5)), "{stored:?}");
}

#[tokio::test]
async fn a_given_up_lapse_whose_token_no_ledger_holds_any_more_still_stalls_the_position() {
    let followed = wallet(0x11);
    let (harness, followed) = late_below_a_given_up_lapse(
        Move::trade(followed, wallet(0x99), token(2), shares(3)),
        First::LateLog,
    )
    .await;
    let stored = harness.stored(followed, token(2));
    assert!(stalled_or(stored, 0), "{stored:?}");
}

#[tokio::test]
async fn a_given_up_lapse_whose_ledger_reads_answer_before_the_late_log_still_owes_a_read() {
    let followed = wallet(0x11);
    let (harness, followed) = late_below_a_given_up_lapse(
        Move::trade(followed, wallet(0x99), token(2), shares(3)),
        First::Answers,
    )
    .await;
    let stored = harness.stored(followed, token(2));
    assert!(stalled_or(stored, 0), "{stored:?}");
}

#[tokio::test]
async fn a_re_baseline_read_below_a_given_up_lapse_does_not_make_it_known_past_the_lapse() {
    let (mut harness, followed) = resumed().await;
    harness.chain.head = SEED + 20;
    // A re-baseline read at SEED + 20, which waits for every log through it.
    harness.tracker.stalled(followed);
    harness.tick();
    // The lapsed log: a sale of 1 at SEED + 30, given up at once.
    harness.mine(
        SEED + 30,
        1,
        &[Move::trade(followed, wallet(0x99), token(1), shares(1))],
    );
    harness.answering = false;
    harness.apply_released(&given_up_at(followed, SEED + 30));
    harness.finalize(SEED + 20);
    harness.finalize(SEED + 30);
    let stored = harness.stored(followed, token(1));
    assert!(stalled_or(stored, shares(3)), "{stored:?}");
    // A read at or past the lapse makes it known again at the next step.
    harness.answering = true;
    harness.answer();
    harness.finalize(SEED + 31);
    assert_eq!(harness.stored(followed, token(1)), Some((shares(3), KNOWN)));
}

/// Token 1 of `followed` lapsed at `block`, then a token never seen at the cap of blocks after
/// it: token 1's lapse is given up at once, and no other marker of token 1 is left.
fn given_up_at(followed: Wallet, block: u64) -> Vec<Release> {
    std::iter::once(lapse(followed, 1, block))
        .chain((1..=PENDING_CAP_BLOCKS).map(|n| lapse(followed, 3, block + n)))
        .collect()
}

#[tokio::test]
async fn a_re_baseline_read_out_when_a_lapse_is_given_up_must_read_past_it() {
    let (mut harness, followed) = resumed().await;
    harness.chain.head = SEED + 20;
    harness.answering = false;
    // A re-baseline read asked, not answered yet.
    harness.tracker.stalled(followed);
    harness.tick();
    harness.mine(
        SEED + 30,
        1,
        &[Move::trade(followed, wallet(0x99), token(1), shares(1))],
    );
    harness.apply_released(&given_up_at(followed, SEED + 30));
    // A lagging provider answers at SEED + 20, before the lapse.
    harness.chain.head = SEED + 20;
    harness.answer();
    harness.finalize(SEED + 30);
    let stored = harness.stored(followed, token(1));
    assert!(unknown_or(stored, shares(3)), "{stored:?}");
    harness.chain.head = SEED + 30;
    harness.wait_retry();
    harness.answer();
    harness.finalize(SEED + 31);
    assert_eq!(harness.stored(followed, token(1)), Some((shares(3), KNOWN)));
}

#[tokio::test]
async fn two_lapses_given_up_while_a_tokens_ledger_is_read_owe_a_read_past_the_later() {
    let (mut harness, followed) = resumed().await;
    harness
        .chain
        .ledgers
        .insert(token(2), ProtocolVersion::CtfV1);
    for (block, tx_n, amount) in [(SEED + 10, 1, 3), (SEED + 20, 2, 2), (SEED + 30, 3, 1)] {
        harness.mine(
            block,
            tx_n,
            &[Move::trade(
                wallet(0x99),
                followed,
                token(2),
                shares(amount),
            )],
        );
    }
    harness.answering = false;
    // Lapses at SEED + 20 and SEED + 30, both given up while token 2's ledger is read.
    let lapsed: Vec<Release> = [lapse(followed, 2, SEED + 20), lapse(followed, 2, SEED + 30)]
        .into_iter()
        .chain((1..=PENDING_CAP_BLOCKS).map(|n| lapse(followed, 3, SEED + 30 + n)))
        .collect();
    harness.apply_released(&lapsed);
    // A lagging provider answers between the two lapses.
    harness.chain.head = SEED + 25;
    harness.answer();
    harness.finalize(SEED + 30);
    let stored = harness.stored(followed, token(2));
    assert!(unknown_or(stored, shares(6)), "{stored:?}");
    // A read past the later lapse makes it known.
    harness.chain.head = SEED + 30;
    harness.wait_retry();
    harness.answer();
    harness.finalize(SEED + 31);
    assert_eq!(harness.stored(followed, token(2)), Some((shares(6), KNOWN)));
}

/// The counter of audits whose reads ended.
const AUDITS: &str = "positions_audits_total";

#[tokio::test]
async fn an_audit_re_asking_a_given_up_read_still_reads_past_the_lapse() {
    let (mut harness, followed) = resumed().await;
    harness.mine(
        SEED + 20,
        1,
        &[Move::trade(followed, wallet(0x99), token(1), shares(1))],
    );
    // A lagging provider: every read is at SEED + 18, past the step below but before the lapse.
    harness.chain.head = SEED + 18;
    harness.apply_released(&given_up_at(followed, SEED + 20));
    for _ in 0..MAX_TRIES {
        harness.wait_retry();
    }
    harness.finalize(SEED + 16);
    assert_eq!(
        harness.stored(followed, token(1)).map(|(_, state)| state),
        Some(unknown(UnknownReason::BaselineFailed)),
        "the reads are given up"
    );
    // The audit asks the read again; the provider still lags.
    harness.now = harness
        .now
        .saturating_add(AUDIT_EVERY.saturating_mul(2) + Duration::from_secs(1));
    let counted = Counted::default();
    let _recorder = metrics::set_default_local_recorder(&counted);
    harness.tick();
    harness
        .until("the audit reads", |_| counted.total(AUDITS) > 0)
        .await;
    harness.finalize(SEED + 20);
    let stored = harness.stored(followed, token(1));
    assert!(unknown_or(stored, shares(3)), "{stored:?}");
    // A read past the lapse makes it known again.
    harness.chain.head = SEED + 25;
    harness.wait_retry();
    harness.finalize(SEED + 25);
    assert_eq!(harness.stored(followed, token(1)), Some((shares(3), KNOWN)));
    // That read cleared what was owed: the next step keeps it known.
    harness.finalize(SEED + 26);
    assert_eq!(harness.stored(followed, token(1)), Some((shares(3), KNOWN)));
}

#[tokio::test]
async fn a_lapse_given_up_while_a_wallets_rows_are_read_owes_a_read_past_it_after_they_come() {
    let mut harness = Harness::new().await;
    let followed = wallet(0x11);
    harness
        .rows
        .commit(&[row(followed, token(1), shares(4), SEED + 5)]);
    harness.chain.credit(followed, token(1), SEED, shares(4));
    harness.chain.head = SEED + 5;
    harness.rows.fail_reads(true);
    harness
        .tracker
        .covered(followed, BlockNumber::new(SEED + 1));
    harness
        .until("a read of its rows fails", |harness| {
            harness.rows.failed_reads() > 0
        })
        .await;
    // While its rows are read: a buy of 2 released, then a sale of 1 that lapses, given up.
    let bought = harness.mine(
        SEED + 10,
        1,
        &[Move::trade(wallet(0x99), followed, token(1), shares(2))],
    );
    harness.release(&bought);
    harness.mine(
        SEED + 20,
        2,
        &[Move::trade(followed, wallet(0x99), token(1), shares(1))],
    );
    harness.apply_released(&given_up_at(followed, SEED + 20));
    // The rows come; a lagging provider answers at SEED + 15.
    harness.chain.head = SEED + 15;
    harness.rows.fail_reads(false);
    harness.wait_retry();
    harness
        .until("its rows are read", |harness| {
            harness
                .tracker
                .held_from()
                .is_none_or(|held| held.get() > SEED + 1)
        })
        .await;
    harness.finalize(SEED + 20);
    let stored = harness.stored(followed, token(1));
    assert!(unknown_or(stored, shares(5)), "{stored:?}");
    // A read past the lapse makes it known.
    harness.chain.head = SEED + 20;
    harness.wait_retry();
    harness.finalize(SEED + 21);
    assert_eq!(harness.stored(followed, token(1)), Some((shares(5), KNOWN)));
}

#[tokio::test]
async fn a_read_owed_for_a_given_up_lapse_outlives_a_new_coverage_of_its_wallet() {
    let (mut harness, followed) = resumed().await;
    harness.mine(
        SEED + 20,
        1,
        &[Move::trade(followed, wallet(0x99), token(1), shares(1))],
    );
    // A lagging provider: every read is at SEED + 18, before the lapse.
    harness.chain.head = SEED + 18;
    harness.apply_released(&given_up_at(followed, SEED + 20));
    // Covered again, it resumes from its stored row of 4 shares at SEED + 5.
    harness.follow(followed).await;
    harness.finalize(SEED + 20);
    let stored = harness.stored(followed, token(1));
    assert!(unknown_or(stored, shares(3)), "{stored:?}");
}

/// Takes the requests out, unanswered, so later answers leave them out.
fn hold_requests(harness: &mut Harness) -> Vec<(LedgerRequestId, LedgerRequest)> {
    std::mem::take(&mut harness.requests)
}

#[tokio::test]
async fn a_known_position_whose_probe_is_out_is_held_when_its_lapse_is_given_up() {
    let (mut harness, followed) = resumed().await;
    harness
        .chain
        .ledgers
        .insert(token(2), ProtocolVersion::CtfV1);
    let credit = harness.mine(
        SEED + 10,
        1,
        &[Move::trade(wallet(0x99), followed, token(2), shares(3))],
    );
    harness.mine(
        SEED + 20,
        2,
        &[Move::trade(followed, wallet(0x99), token(2), shares(3))],
    );
    let later = harness.mine(
        SEED + 25,
        3,
        &[Move::trade(wallet(0x99), followed, token(2), shares(1))],
    );
    harness.answering = false;
    harness.apply_released(&[lapse(followed, 2, SEED + 20), lapse(followed, 2, SEED + 25)]);
    // Token 2's ledger reads stay out.
    let probes = hold_requests(&mut harness);
    harness.finalize(SEED + 10);
    // A receipt brings the credit below the cursor: a lagging provider reads it known at 3.
    harness.tracker.arrived_late(&credit[0]);
    harness.chain.head = SEED + 15;
    harness.tick();
    harness.answer();
    harness.finalize(SEED + 15);
    assert_eq!(harness.stored(followed, token(2)), Some((shares(3), KNOWN)));
    // The lapse at SEED + 20 is given up while the probe is out; then the sweep hands SEED + 25.
    let others: Vec<Release> = (1..PENDING_CAP_BLOCKS)
        .map(|n| lapse(followed, 3, SEED + 25 + n))
        .collect();
    harness.apply_released(&others);
    harness.late(&later);
    harness.chain.head = SEED + 25;
    harness.requests.extend(probes);
    harness.answer();
    harness.finalize(SEED + 25);
    let stored = harness.stored(followed, token(2));
    assert!(unknown_or(stored, shares(1)), "{stored:?}");
}

#[tokio::test]
async fn a_row_loaded_while_a_probe_is_out_is_held_when_its_lapse_is_given_up() {
    let mut harness = Harness::new().await;
    let followed = wallet(0x11);
    harness
        .chain
        .ledgers
        .insert(token(2), ProtocolVersion::CtfV1);
    harness.rows.commit(&[
        row(followed, token(1), shares(4), SEED + 5),
        row(followed, token(2), 0, SEED + 5),
    ]);
    harness.chain.credit(followed, token(1), SEED, shares(4));
    harness.chain.head = SEED + 5;
    harness.answering = false;
    harness.rows.fail_reads(true);
    harness
        .tracker
        .covered(followed, BlockNumber::new(SEED + 1));
    harness
        .until("a read of its rows fails", |harness| {
            harness.rows.failed_reads() > 0
        })
        .await;
    // While its rows are read, token 2 lapses at SEED + 20: a probe goes out, unanswered.
    let credit = harness.mine(
        SEED + 10,
        1,
        &[Move::trade(wallet(0x99), followed, token(2), shares(3))],
    );
    harness.mine(
        SEED + 20,
        2,
        &[Move::trade(followed, wallet(0x99), token(2), shares(3))],
    );
    harness.apply_released(&[lapse(followed, 2, SEED + 20)]);
    // The rows come: token 2 resumes known at 0.
    harness.rows.fail_reads(false);
    harness.wait_retry();
    harness
        .until("its rows are read", |harness| {
            harness
                .tracker
                .held_from()
                .is_none_or(|held| held.get() > SEED + 1)
        })
        .await;
    // The lapse is given up while the probe is out; then the sweep hands the credit late.
    let others: Vec<Release> = (1..=PENDING_CAP_BLOCKS)
        .map(|n| lapse(followed, 3, SEED + 20 + n))
        .collect();
    harness.apply_released(&others);
    harness.late(&credit);
    harness.chain.head = SEED + 20;
    harness.answer();
    harness.finalize(SEED + 20);
    let stored = harness.stored(followed, token(2));
    assert!(unknown_or(stored, 0), "{stored:?}");
    assert_eq!(harness.stored(followed, token(2)), Some((0, KNOWN)));
}

#[tokio::test]
async fn a_probes_zeros_from_before_its_lapse_are_no_evidence() {
    let (mut harness, followed) = resumed().await;
    harness
        .chain
        .ledgers
        .insert(token(2), ProtocolVersion::CtfV1);
    // The lapsed log is the wallet's first of token 2.
    harness.mine(
        SEED + 20,
        1,
        &[Move::trade(wallet(0x99), followed, token(2), shares(3))],
    );
    harness.answering = false;
    harness.apply_released(
        &std::iter::once(lapse(followed, 2, SEED + 20))
            .chain((1..=PENDING_CAP_BLOCKS).map(|n| lapse(followed, 3, SEED + 20 + n)))
            .collect::<Vec<_>>(),
    );
    // A lagging provider reads none of it before the lapse; then the head reaches it.
    harness.chain.head = SEED + 15;
    let lagging: Vec<_> = hold_requests(&mut harness);
    for (id, request) in lagging {
        let answer = harness.read(&request);
        let out = harness.tracker.answered(id, answer);
        harness.take(out);
    }
    harness.chain.head = SEED + 20;
    harness.answer();
    harness.finalize(SEED + 20);
    assert_eq!(harness.stored(followed, token(2)), Some((shares(3), KNOWN)));
}

#[tokio::test]
async fn a_given_up_read_outlives_a_restart_after_finality_passes_the_lapse() {
    let (mut harness, followed) = resumed().await;
    harness.mine(
        SEED + 20,
        1,
        &[Move::trade(followed, wallet(0x99), token(1), shares(1))],
    );
    // A lagging provider: every read is at SEED + 18, before the lapse.
    harness.chain.head = SEED + 18;
    harness.apply_released(&given_up_at(followed, SEED + 20));
    for _ in 0..MAX_TRIES {
        harness.wait_retry();
    }
    harness.finalize(SEED + 16);
    assert_eq!(
        harness.stored(followed, token(1)).map(|(_, state)| state),
        Some(unknown(UnknownReason::BaselineFailed)),
        "the reads are given up"
    );
    // Finality passes the lapse with nothing else of token 1; then a restart, before an audit.
    harness.finalize(SEED + 20);
    harness.restart();
    harness.follow(followed).await;
    harness.finalize(SEED + 21);
    let stored = harness.stored(followed, token(1));
    assert!(unknown_or(stored, shares(3)), "{stored:?}");
    harness.chain.head = SEED + 25;
    harness.wait_retry();
    harness.finalize(SEED + 25);
    assert_eq!(harness.stored(followed, token(1)), Some((shares(3), KNOWN)));
    // That read cleared what was owed: the next step keeps it known.
    harness.finalize(SEED + 26);
    assert_eq!(harness.stored(followed, token(1)), Some((shares(3), KNOWN)));
}

#[tokio::test]
async fn a_first_balance_read_past_a_given_up_lapse_clears_what_it_owed() {
    let (mut harness, followed) = resumed().await;
    harness
        .chain
        .ledgers
        .insert(token(2), ProtocolVersion::CtfV1);
    harness.mine(
        SEED + 10,
        1,
        &[Move::trade(wallet(0x99), followed, token(2), shares(3))],
    );
    harness.mine(
        SEED + 20,
        2,
        &[Move::trade(followed, wallet(0x99), token(2), shares(3))],
    );
    // The lapse at SEED + 20 is given up; none of token 2 is held after it, so nothing is read.
    harness.apply_released(
        &std::iter::once(lapse(followed, 2, SEED + 20))
            .chain((1..=PENDING_CAP_BLOCKS).map(|n| lapse(followed, 3, SEED + 20 + n)))
            .collect::<Vec<_>>(),
    );
    // A later buy is read just before it, past the lapse, and is exact from there on.
    let bought = harness.mine(
        SEED + 30,
        3,
        &[Move::trade(wallet(0x99), followed, token(2), shares(2))],
    );
    harness.release(&bought);
    harness.finalize(SEED + 20);
    harness.finalize(SEED + 30);
    assert_eq!(harness.stored(followed, token(2)), Some((shares(2), KNOWN)));
    harness.finalize(SEED + 31);
    assert_eq!(harness.stored(followed, token(2)), Some((shares(2), KNOWN)));
}

/// When the read of a token never seen answers again, after a later lapse of it.
#[derive(Clone, Copy)]
enum Reread {
    /// Before the lapses are given up.
    BeforeGiveUp,
    /// After the lapses are given up.
    AfterGiveUp,
}

/// A token never seen that `followed` buys and sells back at `SEED + 10`, in a log that lapses;
/// its ledgers read none of it at `SEED + 15`. Then `at_later` moves it at `SEED + 20` in a log
/// that lapses too, and both lapses are given up past the cap. The position after a step through
/// `SEED + 20`.
async fn a_later_lapse_after_a_zero_read(at_later: Move, reread: Reread) -> (Harness, Wallet) {
    let (mut harness, followed) = resumed().await;
    harness
        .chain
        .ledgers
        .insert(token(2), ProtocolVersion::CtfV1);
    harness.mine(
        SEED + 10,
        1,
        &[
            Move::trade(wallet(0x99), followed, token(2), shares(2)),
            Move::trade(followed, wallet(0x99), token(2), shares(2)),
        ],
    );
    harness.mine(SEED + 20, 2, &[at_later]);
    // The first lapse's reads answer at once, at SEED + 15: none of token 2 on either ledger.
    harness.chain.head = SEED + 15;
    harness.apply_released(&[lapse(followed, 2, SEED + 10)]);
    assert!(
        harness.requests.is_empty(),
        "the first lapse's reads answered"
    );
    harness.chain.head = SEED + 20;
    match reread {
        Reread::BeforeGiveUp => {
            harness.apply_released(&[lapse(followed, 2, SEED + 20)]);
            harness.answering = false;
        }
        Reread::AfterGiveUp => {
            harness.answering = false;
            harness.apply_released(&[lapse(followed, 2, SEED + 20)]);
        }
    }
    // Lapses at the cap of blocks after it give up both of token 2's.
    let others: Vec<Release> = (1..=PENDING_CAP_BLOCKS)
        .map(|n| lapse(followed, 3, SEED + 20 + n))
        .collect();
    harness.apply_released(&others);
    harness.answer();
    harness.finalize(SEED + 20);
    (harness, followed)
}

#[tokio::test]
async fn a_later_lapse_of_a_token_read_as_none_before_it_reads_again_before_its_give_up() {
    let followed = wallet(0x11);
    let (mut harness, followed) = a_later_lapse_after_a_zero_read(
        Move::trade(wallet(0x99), followed, token(2), shares(3)),
        Reread::BeforeGiveUp,
    )
    .await;
    let stored = harness.stored(followed, token(2));
    assert!(stalled_or(stored, shares(3)), "{stored:?}");
    harness.finalize(SEED + 21);
    assert_eq!(harness.stored(followed, token(2)), Some((shares(3), KNOWN)));
}

#[tokio::test]
async fn a_later_lapse_of_a_token_read_as_none_before_it_reads_again_after_its_give_up() {
    let followed = wallet(0x11);
    let (mut harness, followed) = a_later_lapse_after_a_zero_read(
        Move::trade(wallet(0x99), followed, token(2), shares(3)),
        Reread::AfterGiveUp,
    )
    .await;
    let stored = harness.stored(followed, token(2));
    assert!(stalled_or(stored, shares(3)), "{stored:?}");
    harness.finalize(SEED + 21);
    assert_eq!(harness.stored(followed, token(2)), Some((shares(3), KNOWN)));
}

#[tokio::test]
async fn a_later_lapse_of_a_token_none_of_which_is_held_after_it_still_tracks_nothing() {
    // The later log moves other wallets' shares: none of it is held after either lapse.
    let (harness, followed) = a_later_lapse_after_a_zero_read(
        Move::trade(wallet(0x99), wallet(0x98), token(2), shares(3)),
        Reread::AfterGiveUp,
    )
    .await;
    assert_eq!(harness.stored(followed, token(2)), None);
}

#[tokio::test]
async fn reads_out_when_a_later_lapse_comes_that_find_none_before_it_are_read_again() {
    let (mut harness, followed) = resumed().await;
    harness
        .chain
        .ledgers
        .insert(token(2), ProtocolVersion::CtfV1);
    harness.mine(
        SEED + 10,
        1,
        &[
            Move::trade(wallet(0x99), followed, token(2), shares(2)),
            Move::trade(followed, wallet(0x99), token(2), shares(2)),
        ],
    );
    harness.mine(
        SEED + 20,
        2,
        &[Move::trade(wallet(0x99), followed, token(2), shares(3))],
    );
    harness.answering = false;
    harness.apply_released(&[lapse(followed, 2, SEED + 10)]);
    let first = hold_requests(&mut harness);
    // The later lapse comes while the first one's reads are out.
    harness.apply_released(&[lapse(followed, 2, SEED + 20)]);
    // A lagging provider answers them at SEED + 15: none of token 2, before the later lapse.
    harness.chain.head = SEED + 15;
    for (id, request) in first {
        let answer = harness.read(&request);
        let out = harness.tracker.answered(id, answer);
        harness.take(out);
    }
    harness.chain.head = SEED + 20;
    harness.answer();
    let others: Vec<Release> = (1..=PENDING_CAP_BLOCKS)
        .map(|n| lapse(followed, 3, SEED + 20 + n))
        .collect();
    harness.apply_released(&others);
    harness.answer();
    harness.finalize(SEED + 20);
    let stored = harness.stored(followed, token(2));
    assert!(stalled_or(stored, shares(3)), "{stored:?}");
    harness.finalize(SEED + 21);
    assert_eq!(harness.stored(followed, token(2)), Some((shares(3), KNOWN)));
}

/// Answers each request out once, each ledger at the head `at` gives it, and keeps the requests
/// the answers make out.
fn answer_at(harness: &mut Harness, at: impl Fn(ProtocolVersion) -> u64) {
    for (id, request) in hold_requests(harness) {
        if let LedgerRequest::Balances { ledger, .. } = &request {
            harness.chain.head = at(*ledger);
        }
        let answer = harness.read(&request);
        let out = harness.tracker.answered(id, answer);
        harness.take(out);
    }
}

#[tokio::test]
async fn later_lapses_that_keep_a_tokens_reads_going_do_not_hold_finality_at_a_given_up_one() {
    let (mut harness, followed) = resumed().await;
    harness
        .chain
        .ledgers
        .insert(token(2), ProtocolVersion::CtfV1);
    harness.mine(
        SEED + 10,
        1,
        &[Move::trade(wallet(0x99), followed, token(2), shares(3))],
    );
    // A lagging provider: every read is at SEED + 9, before every lapse.
    harness.chain.head = SEED + 9;
    harness.answering = false;
    harness.apply_released(&[lapse(followed, 2, SEED + 10)]);
    // Each round of reads gets one stale answer, then a higher lapse, then its last stale answer:
    // the round is read again, and the lowest lapses are given up past the cap.
    for n in 1..=PENDING_CAP_BLOCKS + 5 {
        let mut round = hold_requests(&mut harness);
        let last = round.pop().unwrap();
        harness.requests = round;
        answer_at(&mut harness, |_| SEED + 9);
        harness.apply_released(&[lapse(followed, 2, SEED + 10 + n)]);
        harness.requests.push(last);
        answer_at(&mut harness, |_| SEED + 9);
    }
    let held = harness.tracker.held_from();
    assert!(
        held.is_none_or(|held| held.get() > SEED + 15),
        "finality is held at {held:?}"
    );
    // The lowest lapse not given up still holds it.
    assert_eq!(held, Some(BlockNumber::new(SEED + 16)));
    // The provider catches up: the position is read past every given-up lapse.
    harness.chain.head = SEED + 20 + PENDING_CAP_BLOCKS;
    harness.answering = true;
    harness.answer();
    harness.finalize(SEED + 15);
    let stored = harness.stored(followed, token(2));
    assert!(stalled_or(stored, shares(3)), "{stored:?}");
    harness.finalize(SEED + 20 + PENDING_CAP_BLOCKS);
    harness.finalize(SEED + 21 + PENDING_CAP_BLOCKS);
    assert_eq!(harness.stored(followed, token(2)), Some((shares(3), KNOWN)));
}

/// When a token's reads run out on a lagging provider.
#[derive(Clone, Copy)]
enum RanOut {
    /// Before its lapses are given up.
    BeforeGiveUp,
    /// After, the reads being out when they are.
    AfterGiveUp,
}

/// A token never seen that `followed` buys and sells back at `SEED + 10`, then gets 3 of at
/// `SEED + 20`, both in logs that lapse; every read of it is at `SEED + 15` until they run out,
/// and both lapses are given up past the cap. Then the provider catches up, and with no further
/// lapse of the token the wallet's next audit reads it again.
async fn reads_ran_out(ran_out: RanOut) {
    let (mut harness, followed) = resumed().await;
    harness
        .chain
        .ledgers
        .insert(token(2), ProtocolVersion::CtfV1);
    harness.mine(
        SEED + 10,
        1,
        &[
            Move::trade(wallet(0x99), followed, token(2), shares(2)),
            Move::trade(followed, wallet(0x99), token(2), shares(2)),
        ],
    );
    harness.mine(
        SEED + 20,
        2,
        &[Move::trade(wallet(0x99), followed, token(2), shares(3))],
    );
    harness.chain.head = SEED + 15;
    harness.apply_released(&[lapse(followed, 2, SEED + 10)]);
    let others: Vec<Release> = (1..=PENDING_CAP_BLOCKS)
        .map(|n| lapse(followed, 3, SEED + 20 + n))
        .collect();
    match ran_out {
        RanOut::BeforeGiveUp => {
            harness.apply_released(&[lapse(followed, 2, SEED + 20)]);
            assert!(harness.requests.is_empty(), "the reads ran out");
            harness.chain.head = SEED + 20;
            harness.apply_released(&others);
        }
        RanOut::AfterGiveUp => {
            harness.answering = false;
            harness.apply_released(&[lapse(followed, 2, SEED + 20)]);
            let reads = hold_requests(&mut harness);
            harness.apply_released(&others);
            harness.requests = reads;
            harness.answering = true;
            harness.answer();
            harness.chain.head = SEED + 20;
        }
    }
    harness.finalize(SEED + 20);
    harness.now = harness
        .now
        .saturating_add(AUDIT_EVERY.saturating_mul(2) + Duration::from_secs(1));
    harness.tick();
    harness.finalize(SEED + 21);
    let stored = harness.stored(followed, token(2));
    assert!(stalled_or(stored, shares(3)), "{stored:?}");
    harness.finalize(SEED + 22);
    assert_eq!(harness.stored(followed, token(2)), Some((shares(3), KNOWN)));
}

#[tokio::test]
async fn a_given_up_lapse_whose_tokens_reads_ran_out_before_is_read_again_at_the_next_audit() {
    reads_ran_out(RanOut::BeforeGiveUp).await;
}

#[tokio::test]
async fn a_given_up_lapse_whose_tokens_reads_run_out_after_is_read_again_at_the_next_audit() {
    reads_ran_out(RanOut::AfterGiveUp).await;
}

/// Which ledger answers first.
#[derive(Clone, Copy)]
enum FirstLedger {
    Ctf,
    V2,
}

/// The later lapse's reads: the CTF ledger, which holds the credit, answers none at
/// `SEED + 15`, before it, and the V2 one none at `SEED + 20`, `first` first.
async fn a_later_lapse_read_on_two_heads(first: FirstLedger) {
    let (mut harness, followed) = resumed().await;
    harness
        .chain
        .ledgers
        .insert(token(2), ProtocolVersion::CtfV1);
    harness.mine(
        SEED + 10,
        1,
        &[
            Move::trade(wallet(0x99), followed, token(2), shares(2)),
            Move::trade(followed, wallet(0x99), token(2), shares(2)),
        ],
    );
    harness.mine(
        SEED + 20,
        2,
        &[Move::trade(wallet(0x99), followed, token(2), shares(3))],
    );
    harness.chain.head = SEED + 15;
    harness.apply_released(&[lapse(followed, 2, SEED + 10)]);
    harness.answering = false;
    harness.apply_released(&[lapse(followed, 2, SEED + 20)]);
    let mut round = hold_requests(&mut harness);
    round.sort_by_key(|(_, request)| match (request, first) {
        (LedgerRequest::Balances { ledger, .. }, FirstLedger::Ctf) => {
            *ledger != ProtocolVersion::CtfV1
        }
        (LedgerRequest::Balances { ledger, .. }, FirstLedger::V2) => {
            *ledger == ProtocolVersion::CtfV1
        }
        (LedgerRequest::Receipt { .. }, _) => true,
    });
    harness.requests = round;
    answer_at(&mut harness, |ledger| match ledger {
        ProtocolVersion::CtfV1 => SEED + 15,
        ProtocolVersion::PmV2 => SEED + 20,
    });
    harness.chain.head = SEED + 20;
    harness.answering = true;
    harness.answer();
    let others: Vec<Release> = (1..=PENDING_CAP_BLOCKS)
        .map(|n| lapse(followed, 3, SEED + 20 + n))
        .collect();
    harness.apply_released(&others);
    harness.finalize(SEED + 20);
    let stored = harness.stored(followed, token(2));
    assert!(stalled_or(stored, shares(3)), "{stored:?}");
    harness.finalize(SEED + 21);
    assert_eq!(harness.stored(followed, token(2)), Some((shares(3), KNOWN)));
}

#[tokio::test]
async fn a_stale_none_from_the_ledger_holding_a_credit_first_is_no_evidence_beside_a_later_one() {
    a_later_lapse_read_on_two_heads(FirstLedger::Ctf).await;
}

#[tokio::test]
async fn a_stale_none_from_the_ledger_holding_a_credit_last_is_no_evidence_beside_a_later_one() {
    a_later_lapse_read_on_two_heads(FirstLedger::V2).await;
}

#[tokio::test]
async fn a_later_lapse_reads_a_token_again_with_tries_of_its_own_after_failed_reads() {
    let (mut harness, followed) = resumed().await;
    harness
        .chain
        .ledgers
        .insert(token(2), ProtocolVersion::CtfV1);
    harness.mine(
        SEED + 20,
        1,
        &[Move::trade(wallet(0x99), followed, token(2), shares(3))],
    );
    harness.chain.head = SEED + 25;
    harness.answering = false;
    harness.apply_released(&[lapse(followed, 2, SEED + 10)]);
    // Every try: the CTF read fails, the V2 one reads none at SEED + 25.
    for _ in 0..MAX_TRIES {
        for (id, request) in hold_requests(&mut harness) {
            let answer = match &request {
                LedgerRequest::Balances {
                    ledger: ProtocolVersion::CtfV1,
                    ..
                } => Err(LedgerFailure::JobEnded),
                _ => harness.read(&request),
            };
            let out = harness.tracker.answered(id, answer);
            harness.take(out);
        }
    }
    assert!(harness.requests.is_empty(), "the reads ran out");
    // A later lapse; its first round lags at SEED + 15.
    harness.apply_released(&[lapse(followed, 2, SEED + 20)]);
    answer_at(&mut harness, |_| SEED + 15);
    harness.chain.head = SEED + 25;
    harness.answering = true;
    harness.answer();
    let others: Vec<Release> = (1..=PENDING_CAP_BLOCKS)
        .map(|n| lapse(followed, 3, SEED + 20 + n))
        .collect();
    harness.apply_released(&others);
    harness.finalize(SEED + 20);
    let stored = harness.stored(followed, token(2));
    assert!(stalled_or(stored, shares(3)), "{stored:?}");
    // The covering read was at SEED + 25.
    harness.finalize(SEED + 25);
    assert_eq!(harness.stored(followed, token(2)), Some((shares(3), KNOWN)));
}

#[tokio::test]
async fn a_lower_lapse_coming_after_a_higher_one_lowers_the_hold_of_its_tokens_reads() {
    let (mut harness, followed) = resumed().await;
    harness.answering = false;
    harness.apply_released(&[lapse(followed, 2, SEED + 20)]);
    assert_eq!(
        harness.tracker.held_from(),
        Some(BlockNumber::new(SEED + 20))
    );
    harness.apply_released(&[lapse(followed, 2, SEED + 10)]);
    assert_eq!(
        harness.tracker.held_from(),
        Some(BlockNumber::new(SEED + 10))
    );
}

#[tokio::test]
async fn a_higher_lapse_coming_after_a_lower_one_keeps_the_hold_of_its_tokens_reads() {
    let (mut harness, followed) = resumed().await;
    harness.answering = false;
    harness.apply_released(&[lapse(followed, 2, SEED + 10)]);
    harness.apply_released(&[lapse(followed, 2, SEED + 11)]);
    assert_eq!(
        harness.tracker.held_from(),
        Some(BlockNumber::new(SEED + 10))
    );
    // Other lapses past the cap give SEED + 10 up: SEED + 11 holds now, below every other read.
    let others: Vec<Release> = (1..PENDING_CAP_BLOCKS)
        .map(|n| lapse(followed, 3, SEED + 11 + n))
        .collect();
    harness.apply_released(&others);
    assert_eq!(
        harness.tracker.held_from(),
        Some(BlockNumber::new(SEED + 11))
    );
    // A higher lapse, at a block already held, gives nothing else up and keeps the hold.
    harness.apply_released(&[lapse(followed, 2, SEED + 300)]);
    assert_eq!(
        harness.tracker.held_from(),
        Some(BlockNumber::new(SEED + 11))
    );
}

#[tokio::test]
async fn a_read_below_a_given_up_lapse_from_a_transfer_at_its_block_still_owes_one_past_it() {
    let (mut harness, followed) = resumed().await;
    harness
        .chain
        .ledgers
        .insert(token(12), ProtocolVersion::CtfV1);
    harness.mine(
        SEED + 20,
        1,
        &[Move::trade(wallet(0x99), followed, token(12), shares(3))],
    );
    // The credit's log lapses; its ledger reads, at SEED + 15, run out; the lapse is given up.
    harness.chain.head = SEED + 15;
    harness.apply_released(&[lapse(followed, 12, SEED + 20)]);
    assert!(harness.requests.is_empty(), "the reads ran out");
    harness.chain.head = SEED + 20;
    let others: Vec<Release> = (1..=PENDING_CAP_BLOCKS)
        .map(|n| lapse(followed, 3, SEED + 20 + n))
        .collect();
    harness.apply_released(&others);
    harness.finalize(SEED + 19);
    // A buy of 1 in another transaction at the same block is released while the audit reads the
    // token's ledgers; its point read at SEED + 19 is below the lapse.
    let bought = harness.mine(
        SEED + 20,
        2,
        &[Move::trade(wallet(0x99), followed, token(12), shares(1))],
    );
    harness.answering = false;
    audit(&mut harness);
    assert_eq!(
        probed_tokens(&harness, followed),
        [12, 12],
        "the audit reads"
    );
    let reads = hold_requests(&mut harness);
    harness.release(&bought);
    let point = hold_requests(&mut harness);
    // The audit's reads find the ledger first; then the point read answers.
    harness.requests = reads;
    answer_at(&mut harness, |_| SEED + 20);
    harness.requests.extend(point);
    harness.answering = true;
    harness.answer();
    harness.finalize(SEED + 20);
    let stored = harness.stored(followed, token(12));
    assert!(stalled_or(stored, shares(4)), "{stored:?}");
    harness.finalize(SEED + 21);
    assert_eq!(
        harness.stored(followed, token(12)),
        Some((shares(4), KNOWN))
    );
}

#[tokio::test]
async fn each_wallets_audit_reads_the_ledgers_of_its_own_ran_out_tokens_only() {
    let (mut harness, first) = resumed().await;
    let second = wallet(0x22);
    harness.follow(second).await;
    for (wallet_of, token_n, tx_n) in [(first, 12, 1), (second, 13, 2)] {
        harness
            .chain
            .ledgers
            .insert(token(token_n), ProtocolVersion::CtfV1);
        harness.mine(
            SEED + 20,
            tx_n,
            &[Move::trade(
                wallet(0x99),
                wallet_of,
                token(token_n),
                shares(3),
            )],
        );
    }
    harness.chain.head = SEED + 15;
    harness.apply_released(&[lapse(first, 12, SEED + 20), lapse(second, 13, SEED + 20)]);
    assert!(harness.requests.is_empty(), "the reads ran out");
    harness.chain.head = SEED + 20;
    give_up_at_seed_20(&mut harness, first);
    harness.answering = false;
    audit(&mut harness);
    assert_eq!(probed_tokens(&harness, first), [12, 12]);
    assert_eq!(probed_tokens(&harness, second), [13, 13]);
}

/// Lets the wallets' audits come due, and polls.
fn audit(harness: &mut Harness) {
    harness.now = harness
        .now
        .saturating_add(AUDIT_EVERY.saturating_mul(2) + Duration::from_secs(1));
    harness.tick();
}

/// The tokens of `followed` the requests out read alone at the head, as a token's ledger is.
fn probed_tokens(harness: &Harness, followed: Wallet) -> Vec<u16> {
    harness
        .requests
        .iter()
        .filter_map(|(_, request)| match request {
            LedgerRequest::Balances { holdings, .. } => match holdings.as_slice() {
                [(wallet, read)] if *wallet == followed => {
                    (10..100).find(|token_n| token(*token_n) == *read)
                }
                _ => None,
            },
            LedgerRequest::Receipt { .. } => None,
        })
        .collect()
}

/// Gives the lapses of `followed` at `SEED + 20` up, past the cap, with other lapses after it.
fn give_up_at_seed_20(harness: &mut Harness, followed: Wallet) {
    let others: Vec<Release> = (1..=PENDING_CAP_BLOCKS)
        .map(|n| lapse(followed, 3, SEED + 20 + n))
        .collect();
    harness.apply_released(&others);
    harness.finalize(SEED + 20);
}

/// When a covering read of a token restores it while its ledger reads ran out.
#[derive(Clone, Copy)]
enum Covered {
    /// Before the next audit reads the token's ledgers again.
    BeforeTheAudit,
    /// While the audit's reads are out.
    WhileReadsAreOut,
    /// After the audit's reads, which find the token's ledger, while the covering read is out.
    BeforeItsAnswer,
}

/// A token never seen that `followed` gets 3 of at `SEED + 20`, in a log that lapses, while
/// every read is at `SEED + 15`: its ledger reads run out and the lapse is given up. A buy of 1
/// at `SEED + 30` is released, and its point read at `SEED + 29` covers the lapse. The next
/// audit reads the token's ledgers again; `covered` says when the covering read comes, and from
/// then on every read fails until the step through `SEED + 30`: the audit's ledger reads too,
/// except in [`Covered::BeforeItsAnswer`], where they succeed first.
async fn covered_after_reads_ran_out(covered: Covered) {
    let (mut harness, followed) = resumed().await;
    harness
        .chain
        .ledgers
        .insert(token(12), ProtocolVersion::CtfV1);
    harness.mine(
        SEED + 20,
        1,
        &[Move::trade(wallet(0x99), followed, token(12), shares(3))],
    );
    harness.chain.head = SEED + 15;
    harness.apply_released(&[lapse(followed, 12, SEED + 20)]);
    assert!(harness.requests.is_empty(), "the reads ran out");
    harness.chain.head = SEED + 20;
    give_up_at_seed_20(&mut harness, followed);
    let bought = harness.mine(
        SEED + 30,
        2,
        &[Move::trade(wallet(0x99), followed, token(12), shares(1))],
    );
    match covered {
        Covered::BeforeTheAudit => {
            harness.release(&bought);
            harness.chain.failing = true;
            harness.answering = false;
            audit(&mut harness);
            assert_eq!(probed_tokens(&harness, followed), Vec::<u16>::new());
            harness.answering = true;
            harness.answer();
        }
        Covered::WhileReadsAreOut => {
            harness.answering = false;
            audit(&mut harness);
            assert_eq!(
                probed_tokens(&harness, followed),
                [12, 12],
                "the audit reads"
            );
            let reads = hold_requests(&mut harness);
            harness.answering = true;
            harness.release(&bought);
            harness.chain.failing = true;
            harness.answering = false;
            harness.requests = reads;
            answer_at(&mut harness, |_| SEED + 30);
            assert_eq!(probed_tokens(&harness, followed), Vec::<u16>::new());
            harness.answering = true;
            harness.answer();
        }
        Covered::BeforeItsAnswer => {
            harness.answering = false;
            audit(&mut harness);
            assert_eq!(
                probed_tokens(&harness, followed),
                [12, 12],
                "the audit reads"
            );
            let reads = hold_requests(&mut harness);
            harness.release(&bought);
            let point = hold_requests(&mut harness);
            harness.requests = reads;
            answer_at(&mut harness, |_| SEED + 30);
            // Then the covering answer; every read after it fails.
            let answers: Vec<_> = point
                .iter()
                .map(|(id, request)| (*id, harness.read(request)))
                .collect();
            harness.chain.failing = true;
            for (id, answer) in answers {
                let out = harness.tracker.answered(id, answer);
                harness.take(out);
            }
            harness.answering = true;
            harness.answer();
        }
    }
    harness.finalize(SEED + 30);
    assert_eq!(
        harness.stored(followed, token(12)),
        Some((shares(4), KNOWN))
    );
    harness.chain.failing = false;
    harness.finalize(SEED + 31);
    assert_eq!(
        harness.stored(followed, token(12)),
        Some((shares(4), KNOWN))
    );
}

#[tokio::test]
async fn a_covering_read_before_the_audit_retires_a_tokens_ran_out_ledger_reads() {
    covered_after_reads_ran_out(Covered::BeforeTheAudit).await;
}

#[tokio::test]
async fn a_covering_read_while_the_audits_ledger_reads_are_out_retires_them() {
    covered_after_reads_ran_out(Covered::WhileReadsAreOut).await;
}

#[tokio::test]
async fn a_covering_read_answered_after_the_audits_ledger_reads_still_settles_its_position() {
    covered_after_reads_ran_out(Covered::BeforeItsAnswer).await;
}

#[tokio::test]
async fn an_audit_reads_the_ledgers_of_at_most_its_share_of_ran_out_tokens_oldest_first() {
    let (mut harness, followed) = resumed().await;
    let idle = Arc::strong_count(&harness.budget);
    let deferred = 3;
    let tokens: Vec<u16> = (10..).take(AUDIT_PROBES + deferred).collect();
    for (tx_n, token_n) in (1..).zip(&tokens) {
        harness
            .chain
            .ledgers
            .insert(token(*token_n), ProtocolVersion::CtfV1);
        harness.mine(
            SEED + 20,
            tx_n,
            &[Move::trade(
                wallet(0x99),
                followed,
                token(*token_n),
                shares(3),
            )],
        );
    }
    // A lagging provider: every read is at SEED + 15, before the lapses, so the reads run out.
    harness.chain.head = SEED + 15;
    let lapses: Vec<Release> = tokens
        .iter()
        .map(|token_n| lapse(followed, *token_n, SEED + 20))
        .collect();
    harness.apply_released(&lapses);
    assert!(harness.requests.is_empty(), "the reads ran out");
    give_up_at_seed_20(&mut harness, followed);
    harness.answering = false;
    audit(&mut harness);
    let first = probed_tokens(&harness, followed);
    assert_eq!(first.len(), AUDIT_PROBES * 2, "{first:?}");
    // Each read again with tries of its own, and no more.
    let mut asked = 0;
    while !harness.requests.is_empty() {
        asked += probed_tokens(&harness, followed).len();
        answer_at(&mut harness, |_| SEED + 15);
    }
    assert_eq!(asked, AUDIT_PROBES * 2 * usize::from(MAX_TRIES));
    // Nothing more until the next audit.
    reads_ended(&mut harness, idle).await;
    for _ in 0..3 {
        harness.tick();
    }
    assert!(harness.requests.is_empty(), "read again before an audit");
    // The next audit reads the tokens the first one left first.
    audit(&mut harness);
    let mut second = probed_tokens(&harness, followed);
    second.dedup();
    assert_eq!(second.len(), AUDIT_PROBES, "{second:?}");
    for token_n in tokens.iter().filter(|token_n| !first.contains(token_n)) {
        assert!(
            second.contains(token_n),
            "token {token_n} waits: {second:?}"
        );
    }
}

#[tokio::test]
async fn an_audit_reading_a_tokens_ledgers_judges_each_round_by_its_own_answers() {
    let (mut harness, followed) = resumed().await;
    let idle = Arc::strong_count(&harness.budget);
    harness.mine(
        SEED + 20,
        1,
        &[Move::trade(
            wallet(0x99),
            wallet(0x98),
            token(12),
            shares(3),
        )],
    );
    // Its reads run out on a lagging provider; none of it is held at any block.
    harness.chain.head = SEED + 15;
    harness.apply_released(&[lapse(followed, 12, SEED + 20)]);
    assert!(harness.requests.is_empty(), "the reads ran out");
    give_up_at_seed_20(&mut harness, followed);
    harness.answering = false;
    audit(&mut harness);
    // A stale round, then one past the lapse: none of it, so it is done.
    let mut asked = probed_tokens(&harness, followed).len();
    answer_at(&mut harness, |_| SEED + 15);
    asked += probed_tokens(&harness, followed).len();
    answer_at(&mut harness, |_| SEED + 25);
    assert!(harness.requests.is_empty(), "read on: {asked}");
    assert_eq!(asked, 4);
    reads_ended(&mut harness, idle).await;
    audit(&mut harness);
    assert_eq!(probed_tokens(&harness, followed), Vec::<u16>::new());
    assert_eq!(harness.stored(followed, token(12)), None);
}
