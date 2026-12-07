//! U28 (milestone 2): the sequencer and legs: release on arrival, group closes, refetch revisions,
//! ordered release across providers, re-inclusion.

#![cfg(test)]

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::event::kinds::{MarketLink, Role, TradeLeg};
use polyzing_core::ids::{BlockHash, BlockNumber, ProtocolVersion, TokenId, TxHash, Wallet};
use polyzing_core::money::{FillAmounts, Price, Shares, Side, Usdc, notional_and_price};
use polyzing_sources::chain::ProviderName;
use polyzing_sources::chain::contracts::ContractRegistry;
use polyzing_sources::chain::decode::{ChainEvent, DecodedLog, Fill, Transfer, TransferItem};
use polyzing_sources::chain::legs::{LegAggregator, LegError, LegId, LegUpdate};
use polyzing_sources::chain::sequencer::{
    Arrival, FALLBACK_CLOSE, Fetched, HeldPair, LogKey, LogState, RETAINED_BLOCKS, Refetch,
    Release, Sequencer, Stream, Subscription,
};
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::prng::XorShift64;

const S1: Subscription = Subscription {
    stream: Stream::Trades,
    chunk: 0,
};
const S2: Subscription = Subscription {
    stream: Stream::WalletFills,
    chunk: 0,
};
const S3: Subscription = Subscription {
    stream: Stream::WalletTransfers,
    chunk: 0,
};
const N: u64 = 98_000_000;

fn exchange() -> Wallet {
    Wallet::from_str("0xe3333700ca9d93003f00f0f71f8515005f6c00aa").unwrap()
}

fn ledger() -> Wallet {
    Wallet::from_str("0x006f54f7f9a22e0000cc2ab60031000000ae9fef").unwrap()
}

fn alpha() -> ProviderName {
    ProviderName::new("alpha").unwrap()
}

fn beta() -> ProviderName {
    ProviderName::new("beta").unwrap()
}

fn wallet(n: u8) -> Wallet {
    Wallet::from_bytes([n; 20])
}

/// A V2 binary position id.
fn token(n: u8) -> TokenId {
    let mut bytes = [n; 32];
    bytes[0] = 1;
    TokenId::from_be_bytes(bytes)
}

fn tx(n: u8) -> TxHash {
    TxHash::from_bytes([n; 32])
}

/// The hash of block `number` on fork `fork`.
fn hash(number: u64, fork: u8) -> BlockHash {
    let mut bytes = [fork; 32];
    bytes[..8].copy_from_slice(&number.to_be_bytes());
    BlockHash::from_bytes(bytes)
}

fn word(value: u64) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[24..].copy_from_slice(&value.to_be_bytes());
    word
}

fn amounts(collateral: u64, shares: u64) -> FillAmounts {
    notional_and_price(Side::Buy, word(collateral), word(shares)).unwrap()
}

fn sequencer() -> (ManualClock, Sequencer) {
    let clock = ManualClock::new(UtcMillis::from_millis(1_764_504_000_000));
    let shared: Arc<dyn Clock> = Arc::new(clock.clone());
    (clock, Sequencer::new(shared, &ContractRegistry::polygon()))
}

#[derive(Clone, Copy)]
struct At {
    block: u64,
    fork: u8,
    tx: u8,
    index: u32,
}

fn at(block: u64, tx: u8, index: u32) -> At {
    At {
        block,
        fork: 0,
        tx,
        index,
    }
}

fn decoded(at: At, event: ChainEvent) -> DecodedLog {
    DecodedLog {
        key: LogKey {
            block_hash: hash(at.block, at.fork),
            tx: tx(at.tx),
            log_index: at.index,
        },
        block: BlockNumber::new(at.block),
        removed: false,
        event,
    }
}

/// An `OrderFilled` of `maker`'s buy order; `taker` decides the role.
fn fill(
    at: At,
    maker: Wallet,
    taker: Wallet,
    token: TokenId,
    collateral: u64,
    shares: u64,
) -> DecodedLog {
    decoded(
        at,
        ChainEvent::Fill(Fill {
            exchange: exchange(),
            protocol: ProtocolVersion::PmV2,
            maker,
            taker,
            side: Side::Buy,
            token,
            amounts: amounts(collateral, shares),
        }),
    )
}

fn taker_fill(at: At, wallet: Wallet, token: TokenId, collateral: u64, shares: u64) -> DecodedLog {
    fill(at, wallet, exchange(), token, collateral, shares)
}

fn maker_fill(at: At, wallet: Wallet, token: TokenId, collateral: u64, shares: u64) -> DecodedLog {
    fill(at, wallet, self::wallet(0xee), token, collateral, shares)
}

fn transfer(at: At, from: Wallet, to: Wallet, token: TokenId) -> DecodedLog {
    decoded(
        at,
        ChainEvent::Transfer(Transfer {
            ledger: ledger(),
            protocol: ProtocolVersion::PmV2,
            operator: exchange(),
            from,
            to,
            items: vec![TransferItem {
                token,
                amount: Shares::from_micros(1_000_000).unwrap(),
            }],
        }),
    )
}

fn removed(mut log: DecodedLog) -> DecodedLog {
    log.removed = true;
    log
}

fn released_keys(releases: &[Release]) -> Vec<(u64, u32)> {
    releases
        .iter()
        .map(|release| match release {
            Release::Log(entry) => Some((entry.log.block.get(), entry.log.key.log_index)),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()
        .expect("only logs, no removals")
}

fn revised(update: LegUpdate) -> Option<(TradeLeg, u16, bool, ProviderName)> {
    match update {
        LegUpdate::Revised {
            leg,
            revision,
            delayed,
            provider,
        } => Some((*leg, revision, delayed, provider)),
        _ => None,
    }
}

/// The single leg update of a batch, revised.
fn only_leg(updates: Vec<LegUpdate>) -> (TradeLeg, u16, bool) {
    assert_eq!(updates.len(), 1, "{updates:?}");
    let (leg, revision, delayed, _) = revised(updates.into_iter().next().unwrap()).expect("a leg");
    (leg, revision, delayed)
}

#[test]
fn an_s1_leg_is_released_on_arrival() {
    let (_clock, mut sequencer) = sequencer();
    let mut legs = LegAggregator::new();
    let log = taker_fill(at(N, 1, 4), wallet(1), token(1), 400_000, 1_000_000);
    assert_eq!(
        sequencer.on_log(&alpha(), S1, log.clone()),
        Arrival::Released
    );
    assert_eq!(sequencer.lowest_held_block(), None);
    let released = sequencer.drain();
    assert_eq!(released.len(), 1);
    let (leg, revision, delayed) = only_leg(legs.apply(&released));
    assert_eq!((revision, delayed, leg.fills), (0, false, 1));
    assert_eq!(
        (leg.wallet, leg.role, leg.side),
        (wallet(1), Role::Taker, Side::Buy)
    );
    assert_eq!(leg.price, Price::from_micros(400_000).unwrap());
    assert_eq!(leg.block_hash, Some(hash(N, 0)));
    assert_eq!(leg.market, MarketLink::Unknown);
    assert_eq!(sequencer.state(&log.key), Some(LogState::Live));
    // The same log again, from the other provider, is a duplicate.
    assert_eq!(sequencer.on_log(&beta(), S1, log), Arrival::Duplicate);
    assert!(sequencer.drain().is_empty());
}

#[test]
fn s2_logs_of_one_block_250_ms_apart_give_one_leg() {
    let (clock, mut sequencer) = sequencer();
    let mut legs = LegAggregator::new();
    let first = maker_fill(at(N, 1, 3), wallet(1), token(1), 300_000, 1_000_000);
    let second = maker_fill(at(N, 1, 7), wallet(1), token(1), 330_000, 1_000_000);
    assert_eq!(sequencer.on_log(&alpha(), S2, first), Arrival::Held);
    clock.advance(Duration::from_millis(250));
    assert_eq!(sequencer.on_log(&alpha(), S2, second), Arrival::Held);
    assert!(sequencer.drain().is_empty());
    assert_eq!(sequencer.lowest_held_block(), Some(BlockNumber::new(N)));
    // Head N arrives before its logs; it does not close them.
    sequencer.on_head(&alpha(), BlockNumber::new(N));
    assert!(sequencer.drain().is_empty());
    sequencer.on_head(&alpha(), BlockNumber::new(N + 1));
    let released = sequencer.drain();
    assert_eq!(released_keys(&released), [(N, 3), (N, 7)]);
    let (leg, revision, _) = only_leg(legs.apply(&released));
    assert_eq!((revision, leg.fills, leg.role), (0, 2, Role::Maker));
    assert_eq!(leg.shares, Shares::from_micros(2_000_000).unwrap());
    assert_eq!(leg.notional, Usdc::from_micros(630_000).unwrap());
    assert_eq!(leg.price, Price::from_micros(315_000).unwrap());
    assert_eq!(sequencer.lowest_held_block(), None);
}

#[test]
fn a_group_closes_on_its_own_providers_next_head() {
    let (_clock, mut sequencer) = sequencer();
    sequencer.on_log(
        &alpha(),
        S2,
        maker_fill(at(N, 1, 3), wallet(1), token(1), 1, 2),
    );
    sequencer.on_head(&beta(), BlockNumber::new(N + 5));
    assert!(sequencer.drain().is_empty());
    sequencer.on_head(&alpha(), BlockNumber::new(N + 1));
    assert_eq!(released_keys(&sequencer.drain()), [(N, 3)]);
}

#[test]
fn a_dead_providers_group_closes_after_one_second_and_a_refetch_revises_it() {
    let (clock, mut sequencer) = sequencer();
    let mut legs = LegAggregator::new();
    let opened = clock.now();
    sequencer.on_log(
        &alpha(),
        S2,
        maker_fill(at(N, 1, 3), wallet(1), token(1), 300_000, 1_000_000),
    );
    clock.advance(Duration::from_millis(200));
    sequencer.on_log(
        &alpha(),
        S2,
        maker_fill(at(N, 2, 4), wallet(2), token(2), 500_000, 1_000_000),
    );
    assert_eq!(
        sequencer.next_fallback(),
        Some(opened.saturating_add(FALLBACK_CLOSE))
    );

    clock.advance(Duration::from_millis(799));
    assert!(sequencer.close_expired().is_empty());
    assert_eq!(
        sequencer.oldest_open_group(),
        Some(Duration::from_millis(999))
    );
    clock.advance(Duration::from_millis(1));
    assert_eq!(
        sequencer.close_expired(),
        [Refetch {
            provider: alpha(),
            subscription: S2,
            block: BlockNumber::new(N),
            block_hash: hash(N, 0),
            request: 1,
        }]
    );
    assert_eq!(sequencer.oldest_open_group(), None);
    let first = legs.apply(&sequencer.drain());
    assert_eq!(first.len(), 2);

    // The refetch by hash, from the other provider, has the whole block: one more fill of wallet
    // 1's leg and a new leg of wallet 3. The two fills already seen are duplicates.
    let fetched = vec![
        maker_fill(at(N, 1, 3), wallet(1), token(1), 300_000, 1_000_000),
        maker_fill(at(N, 1, 5), wallet(1), token(1), 100_000, 1_000_000),
        maker_fill(at(N, 2, 4), wallet(2), token(2), 500_000, 1_000_000),
        maker_fill(at(N, 3, 9), wallet(3), token(3), 900_000, 1_000_000),
    ];
    assert_eq!(
        sequencer.on_fetched(&beta(), S2, hash(N, 0), fetched).new,
        2
    );
    let updates = legs.apply(&sequencer.drain());
    assert_eq!(updates.len(), 2);
    let mut updates = updates
        .into_iter()
        .map(|update| revised(update).expect("a leg"));
    let (leg, revision, delayed, provider) = updates.next().unwrap();
    assert_eq!(
        (leg.wallet, revision, leg.fills, delayed),
        (wallet(1), 1, 2, true)
    );
    assert_eq!(provider, beta());
    assert_eq!(leg.notional, Usdc::from_micros(400_000).unwrap());
    let (leg, revision, _, _) = updates.next().unwrap();
    assert_eq!((leg.wallet, revision), (wallet(3), 0));
}

#[tokio::test]
async fn the_fallback_timer_runs_on_the_clock() {
    let (clock, mut sequencer) = sequencer();
    assert!(sequencer.fallback_timer().is_none());
    sequencer.on_log(
        &alpha(),
        S3,
        transfer(at(N, 1, 3), wallet(1), wallet(2), token(1)),
    );
    let timer = sequencer.fallback_timer().unwrap();
    let waiting = tokio::spawn(timer);
    clock.wait_for_sleepers(1).await;
    clock.advance(Duration::from_millis(999));
    assert!(!waiting.is_finished());
    clock.advance(Duration::from_millis(1));
    waiting.await.unwrap();
    let refetches = sequencer.close_expired();
    assert_eq!(refetches.len(), 1);
    // An S3 transfer waits for its block's refetch.
    assert!(sequencer.drain().is_empty());
    assert_eq!(
        sequencer
            .on_refetched(&beta(), &refetches[0], Vec::new())
            .new,
        0
    );
    assert_eq!(released_keys(&sequencer.drain()), [(N, 3)]);
}

#[test]
fn a_wallet_tokens_logs_release_in_block_order_across_providers() {
    let (_clock, mut sequencer) = sequencer();
    // Alpha is slow with block N; beta already has N + 1 for the same wallet and token, and for
    // another wallet.
    sequencer.on_log(
        &alpha(),
        S3,
        transfer(at(N, 1, 2), wallet(9), wallet(1), token(1)),
    );
    sequencer.on_log(
        &beta(),
        S3,
        transfer(at(N + 1, 2, 1), wallet(1), wallet(9), token(1)),
    );
    sequencer.on_log(
        &beta(),
        S3,
        transfer(at(N + 1, 3, 6), wallet(5), wallet(9), token(5)),
    );
    sequencer.on_head(&beta(), BlockNumber::new(N + 2));
    assert!(sequencer.drain().is_empty());
    assert_eq!(sequencer.lowest_held_block(), Some(BlockNumber::new(N)));
    sequencer.on_head(&alpha(), BlockNumber::new(N + 1));
    assert_eq!(
        released_keys(&sequencer.drain()),
        [(N, 2), (N + 1, 1), (N + 1, 6)]
    );
    assert_eq!(sequencer.lowest_held_block(), None);
}

#[test]
fn a_paused_wallet_holds_its_logs_until_its_backfill_ends() {
    let (_clock, mut sequencer) = sequencer();
    sequencer.pause_wallet(wallet(1));
    sequencer.pause_wallet(wallet(1));
    sequencer.on_log(
        &alpha(),
        S3,
        transfer(at(N, 1, 2), wallet(9), wallet(1), token(1)),
    );
    sequencer.on_log(
        &alpha(),
        S3,
        transfer(at(N, 2, 3), wallet(9), wallet(2), token(2)),
    );
    sequencer.on_head(&alpha(), BlockNumber::new(N + 1));
    sequencer.on_log(
        &alpha(),
        S2,
        maker_fill(at(N + 1, 3, 1), wallet(1), token(1), 1, 2),
    );
    sequencer.on_head(&alpha(), BlockNumber::new(N + 2));
    // The backfill finds an older transfer of the same pair.
    let fetched = sequencer.on_fetched(
        &beta(),
        S3,
        hash(N - 1, 0),
        vec![transfer(at(N - 1, 4, 8), wallet(9), wallet(1), token(1))],
    );
    assert_eq!(fetched.new, 1);
    assert_eq!(released_keys(&sequencer.drain()), [(N, 3)]);
    assert_eq!(sequencer.lowest_held_block(), Some(BlockNumber::new(N - 1)));
    assert!(sequencer.resume_wallet(wallet(1)));
    assert!(sequencer.drain().is_empty());
    assert!(sequencer.resume_wallet(wallet(1)));
    assert_eq!(
        released_keys(&sequencer.drain()),
        [(N - 1, 8), (N, 2), (N + 1, 1)]
    );
    assert!(!sequencer.resume_wallet(wallet(1)));
}

#[test]
fn shuffled_input_gives_the_same_legs() {
    let logs: Vec<DecodedLog> = vec![
        maker_fill(at(N, 1, 1), wallet(1), token(1), 100_000, 1_000_000),
        maker_fill(at(N, 1, 2), wallet(2), token(1), 200_000, 1_000_000),
        maker_fill(at(N, 1, 3), wallet(1), token(1), 150_000, 1_000_000),
        taker_fill(at(N, 1, 4), wallet(3), token(2), 850_000, 3_000_000),
        maker_fill(at(N, 2, 5), wallet(1), token(1), 120_000, 1_000_000),
        maker_fill(at(N, 2, 6), wallet(2), token(2), 880_000, 2_000_000),
        taker_fill(at(N, 2, 7), wallet(4), token(1), 230_000, 2_000_000),
        maker_fill(at(N, 2, 8), wallet(1), token(1), 130_000, 1_000_000),
    ];
    let legs_for = |order: &[DecodedLog]| {
        let (_clock, mut sequencer) = sequencer();
        for (at, log) in order.iter().enumerate() {
            let provider = if at % 2 == 0 { alpha() } else { beta() };
            sequencer.on_log(&provider, S2, log.clone());
        }
        sequencer.on_head(&alpha(), BlockNumber::new(N + 1));
        sequencer.on_head(&beta(), BlockNumber::new(N + 1));
        let released = sequencer.drain();
        let fills: usize = released.len();
        assert_eq!(fills, order.len());
        LegAggregator::new()
            .apply(&released)
            .into_iter()
            .map(|update| {
                let (leg, revision, _, _) = revised(update).expect("a leg");
                (leg, revision)
            })
            .collect::<Vec<_>>()
    };
    let expected = legs_for(&logs);
    assert_eq!(expected.len(), 6);
    assert!(expected.iter().all(|(_, revision)| *revision == 0));
    let mut prng = XorShift64::new(28);
    for _ in 0..20 {
        let mut shuffled = logs.clone();
        prng.shuffle(&mut shuffled);
        assert_eq!(legs_for(&shuffled), expected);
    }
}

#[test]
fn a_reorg_retracts_and_reinclusion_at_the_same_index_restores() {
    let (_clock, mut sequencer) = sequencer();
    let mut legs = LegAggregator::new();
    let log = taker_fill(at(N, 1, 5), wallet(1), token(1), 400_000, 1_000_000);
    sequencer.on_log(&alpha(), S1, log.clone());
    let (_, revision, _) = only_leg(legs.apply(&sequencer.drain()));
    assert_eq!(revision, 0);

    assert_eq!(
        sequencer.on_log(&alpha(), S1, removed(log.clone())),
        Arrival::Removed
    );
    assert_eq!(sequencer.state(&log.key), Some(LogState::Removed));
    assert_eq!(
        sequencer.on_log(&beta(), S1, removed(log.clone())),
        Arrival::Duplicate
    );
    let released = sequencer.drain();
    assert!(matches!(released.as_slice(), [Release::Removed(_)]));
    let id = LegId {
        tx: tx(1),
        wallet: wallet(1),
        token: token(1),
        side: Side::Buy,
        role: Role::Taker,
    };
    assert_eq!(
        legs.apply(&released),
        [LegUpdate::Retracted {
            id,
            provider: alpha()
        }]
    );

    assert_eq!(
        sequencer.on_log(&alpha(), S1, log.clone()),
        Arrival::Released
    );
    assert_eq!(sequencer.state(&log.key), Some(LogState::Reincluded));
    let (leg, revision, _) = only_leg(legs.apply(&sequencer.drain()));
    assert_eq!((revision, leg.fills), (1, 1));
    assert_eq!(leg.notional, Usdc::from_micros(400_000).unwrap());
}

#[test]
fn reinclusion_at_another_block_and_index_moves_the_leg() {
    let (_clock, mut sequencer) = sequencer();
    let mut legs = LegAggregator::new();
    let old = taker_fill(at(N, 1, 5), wallet(1), token(1), 400_000, 1_000_000);
    sequencer.on_log(&alpha(), S1, old.clone());
    legs.apply(&sequencer.drain());
    sequencer.on_log(&alpha(), S1, removed(old.clone()));
    let new_fork = At {
        block: N + 1,
        fork: 7,
        tx: 1,
        index: 9,
    };
    let new = taker_fill(new_fork, wallet(1), token(1), 400_000, 1_000_000);
    assert_eq!(
        sequencer.on_log(&alpha(), S1, new.clone()),
        Arrival::Released
    );
    let updates = legs.apply(&sequencer.drain());
    let (leg, revision, _) = only_leg(updates);
    assert_eq!(revision, 1);
    assert_eq!(
        (leg.block, leg.block_hash, leg.fills),
        (BlockNumber::new(N + 1), Some(hash(N + 1, 7)), 1)
    );
    assert_eq!(sequencer.state(&old.key), Some(LogState::Removed));
    assert_eq!(sequencer.state(&new.key), Some(LogState::Live));
}

#[test]
fn a_log_removed_while_held_is_never_released() {
    let (_clock, mut sequencer) = sequencer();
    let log = maker_fill(at(N, 1, 3), wallet(1), token(1), 1, 2);
    sequencer.on_log(&alpha(), S2, log.clone());
    assert_eq!(
        sequencer.on_log(&alpha(), S2, removed(log.clone())),
        Arrival::Removed
    );
    assert_eq!(sequencer.lowest_held_block(), None);
    sequencer.on_head(&alpha(), BlockNumber::new(N + 1));
    assert!(sequencer.drain().is_empty());
    // A removal for a log never seen is remembered, so the log's later arrival is a
    // re-inclusion.
    let unseen = maker_fill(at(N, 2, 4), wallet(1), token(1), 1, 2);
    assert_eq!(
        sequencer.on_log(&alpha(), S2, removed(unseen.clone())),
        Arrival::Removed
    );
    assert_eq!(
        sequencer.on_log(&alpha(), S2, unseen.clone()),
        Arrival::Held
    );
    assert_eq!(sequencer.state(&unseen.key), Some(LogState::Reincluded));
}

#[test]
fn an_s1_copy_releases_a_held_wallet_copy_at_once() {
    let (_clock, mut sequencer) = sequencer();
    let mut legs = LegAggregator::new();
    let log = taker_fill(at(N, 1, 4), wallet(1), token(1), 400_000, 1_000_000);
    assert_eq!(sequencer.on_log(&alpha(), S2, log.clone()), Arrival::Held);
    assert_eq!(
        sequencer.on_log(&beta(), S2, log.clone()),
        Arrival::Duplicate
    );
    assert_eq!(
        sequencer.on_log(&alpha(), S1, log.clone()),
        Arrival::Released
    );
    assert_eq!(sequencer.lowest_held_block(), None);
    let released = sequencer.drain();
    assert_eq!(released.len(), 1);
    assert!(matches!(&released[0], Release::Log(entry) if entry.subscription == S1));
    sequencer.on_head(&alpha(), BlockNumber::new(N + 1));
    assert!(sequencer.drain().is_empty());
    let (_, revision, _) = only_leg(legs.apply(&released));
    assert_eq!(revision, 0);
    // A later delivery of the same fill changes nothing.
    assert!(legs.apply(&released).is_empty());
}

#[test]
fn released_keys_and_legs_stay_bounded_without_finality() {
    let (_clock, mut sequencer) = sequencer();
    let mut legs = LegAggregator::new();
    for step in 0..2_000u64 {
        let block = N + step;
        let mut log = taker_fill(at(block, 0, 1), wallet(1), token(1), 1, 2);
        let mut distinct = [0u8; 32];
        distinct[..8].copy_from_slice(&step.to_be_bytes());
        log.key.tx = TxHash::from_bytes(distinct);
        sequencer.on_head(&alpha(), BlockNumber::new(block));
        sequencer.on_log(&alpha(), S1, log);
        legs.apply(&sequencer.drain());
    }
    let bound = usize::try_from(RETAINED_BLOCKS + 1).unwrap();
    assert!(
        sequencer.retained_keys() <= bound,
        "{}",
        sequencer.retained_keys()
    );
    assert!(legs.retained_legs() <= bound, "{}", legs.retained_legs());
    assert!(sequencer.retained_keys() >= bound - 1);
    assert!(legs.retained_legs() >= bound - 1);
}

#[test]
fn finality_prunes_keys_and_later_logs_there_are_late() {
    let (_clock, mut sequencer) = sequencer();
    let mut legs = LegAggregator::new();
    for step in 0..10u8 {
        let log = taker_fill(at(N + u64::from(step), step, 1), wallet(1), token(1), 1, 2);
        sequencer.on_log(&alpha(), S1, log);
    }
    legs.apply(&sequencer.drain());
    sequencer.prune_through(BlockNumber::new(N + 4));
    legs.prune_through(BlockNumber::new(N + 4));
    assert_eq!(sequencer.retained_keys(), 5);
    assert_eq!(legs.retained_legs(), 5);
    let below = taker_fill(at(N + 4, 4, 1), wallet(1), token(1), 1, 2);
    assert_eq!(sequencer.on_log(&alpha(), S1, below.clone()), Arrival::Late);
    assert_eq!(
        sequencer.on_fetched(&alpha(), S1, below.key.block_hash, vec![below.clone()]),
        Fetched {
            new: 0,
            late: vec![below]
        }
    );
    let kept = taker_fill(at(N + 5, 5, 1), wallet(1), token(1), 1, 2);
    assert_eq!(sequencer.on_log(&alpha(), S1, kept), Arrival::Duplicate);
    // Pruning never moves back.
    sequencer.prune_through(BlockNumber::new(N));
    assert_eq!(sequencer.retained_keys(), 5);
    // A backfilled S1 log is released at once, marked delayed.
    let backfilled = taker_fill(at(N + 20, 20, 1), wallet(1), token(1), 1, 2);
    assert_eq!(
        sequencer
            .on_fetched(&beta(), S1, hash(N + 20, 0), vec![backfilled])
            .new,
        1
    );
    let released = sequencer.drain();
    assert!(matches!(released.as_slice(), [Release::Log(entry)] if entry.delayed));
}

#[test]
fn a_leg_whose_sums_overflow_is_invalid() {
    let (_clock, mut sequencer) = sequencer();
    let mut legs = LegAggregator::new();
    let half = u64::try_from(i64::MAX / 2 + 1).unwrap();
    sequencer.on_log(
        &alpha(),
        S2,
        maker_fill(at(N, 1, 1), wallet(1), token(1), 1, half),
    );
    sequencer.on_log(
        &alpha(),
        S2,
        maker_fill(at(N, 1, 2), wallet(1), token(1), 1, half),
    );
    sequencer.on_head(&alpha(), BlockNumber::new(N + 1));
    let updates = legs.apply(&sequencer.drain());
    assert!(matches!(
        updates.as_slice(),
        [LegUpdate::Invalid {
            error: LegError::AmountOverflow,
            ..
        }]
    ));
}

/// The replacement fork's copy of a fill, seen before the old fork's removal, moves the leg to
/// the new fork instead of adding to it, at the same and at another log index.
#[test]
fn a_replacement_fork_seen_before_the_removal_moves_the_leg() {
    for new_index in [5, 9] {
        let (_clock, mut sequencer) = sequencer();
        let mut legs = LegAggregator::new();
        let old = taker_fill(at(N, 1, 5), wallet(1), token(1), 400_000, 1_000_000);
        sequencer.on_log(&alpha(), S1, old.clone());
        let (_, revision, _) = only_leg(legs.apply(&sequencer.drain()));
        assert_eq!(revision, 0);

        let new_fork = At {
            block: N,
            fork: 7,
            tx: 1,
            index: new_index,
        };
        let replacement = taker_fill(new_fork, wallet(1), token(1), 400_000, 1_000_000);
        assert_eq!(
            sequencer.on_log(&beta(), S1, replacement),
            Arrival::Released
        );
        let (leg, revision, _) = only_leg(legs.apply(&sequencer.drain()));
        assert_eq!(
            (revision, leg.fills, leg.block_hash),
            (1, 1, Some(hash(N, 7))),
            "index {new_index}"
        );
        assert_eq!(leg.shares, Shares::from_micros(1_000_000).unwrap());
        assert_eq!(leg.notional, Usdc::from_micros(400_000).unwrap());

        // The old fork's removal takes away nothing the leg still shows.
        assert_eq!(
            sequencer.on_log(&alpha(), S1, removed(old)),
            Arrival::Removed
        );
        assert!(legs.apply(&sequencer.drain()).is_empty());
    }
}

/// A replacement fork's closed group replaces the old fork's fills of the leg, not adds to them.
#[test]
fn a_replacement_forks_group_replaces_the_old_forks_fills() {
    let (_clock, mut sequencer) = sequencer();
    let mut legs = LegAggregator::new();
    for index in [3, 7] {
        sequencer.on_log(
            &alpha(),
            S2,
            maker_fill(at(N, 1, index), wallet(1), token(1), 300_000, 1_000_000),
        );
    }
    sequencer.on_head(&alpha(), BlockNumber::new(N + 1));
    let (leg, revision, _) = only_leg(legs.apply(&sequencer.drain()));
    assert_eq!((revision, leg.fills), (0, 2));

    for index in [4, 8] {
        let new_fork = At {
            block: N,
            fork: 7,
            tx: 1,
            index,
        };
        sequencer.on_log(
            &beta(),
            S2,
            maker_fill(new_fork, wallet(1), token(1), 300_000, 1_000_000),
        );
    }
    sequencer.on_head(&beta(), BlockNumber::new(N + 1));
    let (leg, revision, _) = only_leg(legs.apply(&sequencer.drain()));
    assert_eq!(
        (revision, leg.fills, leg.block_hash),
        (1, 2, Some(hash(N, 7)))
    );
    assert_eq!(leg.shares, Shares::from_micros(2_000_000).unwrap());
    assert_eq!(leg.notional, Usdc::from_micros(600_000).unwrap());
}

/// When the replacement fork is removed in turn, the leg goes back to the fork that is left.
#[test]
fn a_removed_replacement_fork_hands_the_leg_back() {
    let (_clock, mut sequencer) = sequencer();
    let mut legs = LegAggregator::new();
    sequencer.on_log(
        &alpha(),
        S1,
        taker_fill(at(N, 1, 5), wallet(1), token(1), 400_000, 1_000_000),
    );
    legs.apply(&sequencer.drain());
    let new_fork = At {
        block: N,
        fork: 7,
        tx: 1,
        index: 9,
    };
    let replacement = taker_fill(new_fork, wallet(1), token(1), 400_000, 1_000_000);
    sequencer.on_log(&beta(), S1, replacement.clone());
    legs.apply(&sequencer.drain());
    sequencer.on_log(&beta(), S1, removed(replacement));
    let (leg, revision, _) = only_leg(legs.apply(&sequencer.drain()));
    assert_eq!(
        (revision, leg.fills, leg.block_hash),
        (2, 1, Some(hash(N, 0)))
    );
    assert_eq!(leg.shares, Shares::from_micros(1_000_000).unwrap());
}

/// A log replayed after its key fell out of the retention window is late while finality is
/// stalled, so neither a fill nor a transfer is released twice.
#[test]
fn a_log_replayed_after_its_key_is_forgotten_is_late() {
    let (_clock, mut sequencer) = sequencer();
    let fill = taker_fill(at(N, 1, 4), wallet(1), token(1), 400_000, 1_000_000);
    let moved = transfer(at(N, 2, 6), wallet(9), wallet(1), token(1));
    sequencer.on_log(&alpha(), S1, fill.clone());
    sequencer.on_log(&alpha(), S3, moved.clone());
    sequencer.on_head(&alpha(), BlockNumber::new(N + 1));
    assert_eq!(released_keys(&sequencer.drain()), [(N, 4), (N, 6)]);

    sequencer.on_head(&alpha(), BlockNumber::new(N + RETAINED_BLOCKS + 1));
    assert_eq!(sequencer.state(&fill.key), None);
    assert_eq!(sequencer.state(&moved.key), None);
    assert_eq!(sequencer.on_log(&beta(), S1, fill), Arrival::Late);
    assert_eq!(sequencer.on_log(&beta(), S3, moved.clone()), Arrival::Late);
    assert_eq!(
        sequencer.on_fetched(&beta(), S3, moved.key.block_hash, vec![moved.clone()]),
        Fetched {
            new: 0,
            late: vec![moved]
        }
    );
    sequencer.on_head(&beta(), BlockNumber::new(N + RETAINED_BLOCKS + 1));
    assert!(sequencer.drain().is_empty());
    // The oldest block still in the window is not late.
    let kept = taker_fill(at(N + 1, 3, 1), wallet(1), token(1), 400_000, 1_000_000);
    assert_eq!(sequencer.on_log(&beta(), S1, kept), Arrival::Released);
    assert_eq!(released_keys(&sequencer.drain()), [(N + 1, 1)]);
}

/// A group the fallback closed holds later blocks back until its refetch answers, so the
/// transfer the dead provider missed still goes out before the next block's.
#[test]
fn an_outstanding_refetch_holds_later_blocks_until_it_answers() {
    let (clock, mut sequencer) = sequencer();
    sequencer.on_log(
        &alpha(),
        S3,
        transfer(at(N, 1, 2), wallet(9), wallet(1), token(1)),
    );
    sequencer.on_log(
        &beta(),
        S3,
        transfer(at(N + 1, 3, 1), wallet(1), wallet(9), token(1)),
    );
    sequencer.on_head(&beta(), BlockNumber::new(N + 2));
    assert!(sequencer.drain().is_empty());
    clock.advance(FALLBACK_CLOSE);
    let refetches = sequencer.close_expired();
    assert_eq!(refetches.len(), 1);
    // The held part of block N waits for the refetch, and N + 1 behind it.
    assert!(sequencer.drain().is_empty());
    assert_eq!(sequencer.lowest_held_block(), Some(BlockNumber::new(N)));

    let fetched = vec![
        (S3, transfer(at(N, 1, 2), wallet(9), wallet(1), token(1))),
        (S3, transfer(at(N, 2, 5), wallet(1), wallet(8), token(1))),
    ];
    assert_eq!(
        sequencer.on_refetched(&beta(), &refetches[0], fetched).new,
        1
    );
    assert_eq!(
        released_keys(&sequencer.drain()),
        [(N, 2), (N, 5), (N + 1, 1)]
    );
    assert_eq!(sequencer.lowest_held_block(), None);
}

/// A refetch by hash of a block a reorg orphaned answers after the removal: neither the removed
/// log nor a log of that block never seen is released, so the retracted leg stays retracted.
#[test]
fn a_refetch_never_revives_an_orphaned_block() {
    let (clock, mut sequencer) = sequencer();
    let mut legs = LegAggregator::new();
    let seen = maker_fill(at(N, 1, 3), wallet(1), token(1), 300_000, 1_000_000);
    sequencer.on_log(&alpha(), S2, seen.clone());
    clock.advance(FALLBACK_CLOSE);
    assert_eq!(sequencer.close_expired().len(), 1);
    let (_, revision, _) = only_leg(legs.apply(&sequencer.drain()));
    assert_eq!(revision, 0);

    assert_eq!(
        sequencer.on_log(&alpha(), S2, removed(seen.clone())),
        Arrival::Removed
    );
    assert!(matches!(
        legs.apply(&sequencer.drain()).as_slice(),
        [LegUpdate::Retracted { .. }]
    ));
    let fetched = vec![
        seen.clone(),
        maker_fill(at(N, 1, 5), wallet(1), token(1), 100_000, 1_000_000),
    ];
    assert_eq!(
        sequencer.on_fetched(&beta(), S2, hash(N, 0), fetched),
        Fetched::default()
    );
    assert!(sequencer.drain().is_empty());
    assert_eq!(sequencer.state(&seen.key), Some(LogState::Removed));
    assert_eq!(sequencer.lowest_held_block(), None);

    // A live notification still re-includes it.
    assert_eq!(sequencer.on_log(&alpha(), S2, seen.clone()), Arrival::Held);
    sequencer.on_head(&alpha(), BlockNumber::new(N + 1));
    assert_eq!(released_keys(&sequencer.drain()), [(N, 3)]);
    assert_eq!(sequencer.state(&seen.key), Some(LogState::Reincluded));
    // Once a live log shows the block again, a fetch of it is taken.
    let missed = maker_fill(at(N, 1, 8), wallet(1), token(1), 100_000, 1_000_000);
    assert_eq!(
        sequencer
            .on_fetched(&beta(), S2, hash(N, 0), vec![missed])
            .new,
        1
    );
    assert_eq!(released_keys(&sequencer.drain()), [(N, 8)]);
}

/// A paused wallet's held logs hold back neither other wallets' mints of the token (from the
/// zero address) nor their transfers with the exchange.
#[test]
fn a_paused_wallet_holds_back_no_one_through_shared_addresses() {
    let (_clock, mut sequencer) = sequencer();
    let zero = Wallet::from_bytes([0; 20]);
    sequencer.pause_wallet(wallet(1));
    let logs = [
        transfer(at(N, 1, 2), zero, wallet(1), token(1)),
        transfer(at(N, 1, 3), exchange(), wallet(1), token(1)),
        transfer(at(N + 1, 2, 1), zero, wallet(2), token(1)),
        transfer(at(N + 1, 3, 4), exchange(), wallet(3), token(1)),
        transfer(at(N + 1, 4, 6), wallet(4), exchange(), token(1)),
    ];
    for log in logs {
        sequencer.on_log(&alpha(), S3, log);
    }
    sequencer.on_head(&alpha(), BlockNumber::new(N + 2));
    assert_eq!(
        released_keys(&sequencer.drain()),
        [(N + 1, 1), (N + 1, 4), (N + 1, 6)]
    );
    assert!(sequencer.resume_wallet(wallet(1)));
    assert_eq!(released_keys(&sequencer.drain()), [(N, 2), (N, 3)]);
}

/// A log held for its paused wallet holds back the other wallet it moves the token with, and
/// only that wallet and token.
#[test]
fn a_held_log_blocks_its_other_wallets_pair_and_nothing_else() {
    let (_clock, mut sequencer) = sequencer();
    sequencer.pause_wallet(wallet(1));
    let logs = [
        transfer(at(N, 1, 2), wallet(1), wallet(2), token(1)),
        transfer(at(N + 1, 2, 3), wallet(2), wallet(3), token(1)),
        transfer(at(N + 1, 3, 4), wallet(2), wallet(3), token(2)),
        transfer(at(N + 1, 4, 5), wallet(4), wallet(5), token(1)),
    ];
    for log in logs {
        sequencer.on_log(&alpha(), S3, log);
    }
    sequencer.on_head(&alpha(), BlockNumber::new(N + 2));
    assert_eq!(released_keys(&sequencer.drain()), [(N + 1, 4), (N + 1, 5)]);
    assert!(sequencer.resume_wallet(wallet(1)));
    assert_eq!(released_keys(&sequencer.drain()), [(N, 2), (N + 1, 3)]);
}

/// A refetch by block hash closes a group still open, before its head or its timer.
#[test]
fn a_block_hash_refetch_closes_a_group_still_open() {
    let (_clock, mut sequencer) = sequencer();
    sequencer.on_log(
        &alpha(),
        S2,
        maker_fill(at(N, 1, 3), wallet(1), token(1), 1, 2),
    );
    assert!(sequencer.next_fallback().is_some());
    let fetched = vec![
        maker_fill(at(N, 1, 3), wallet(1), token(1), 1, 2),
        maker_fill(at(N, 1, 6), wallet(1), token(1), 1, 2),
    ];
    assert_eq!(
        sequencer.on_fetched(&beta(), S2, hash(N, 0), fetched).new,
        1
    );
    let released = sequencer.drain();
    assert_eq!(released_keys(&released), [(N, 3), (N, 6)]);
    let delayed: Vec<bool> = released
        .iter()
        .filter_map(|release| match release {
            Release::Log(entry) => Some(entry.delayed),
            _ => None,
        })
        .collect();
    assert_eq!(delayed, [false, true]);
    assert_eq!(sequencer.next_fallback(), None);
    assert_eq!(sequencer.lowest_held_block(), None);
}

/// Giving up on a refetch lets the later blocks it held back go out.
#[test]
fn giving_up_on_a_refetch_releases_later_blocks() {
    let (clock, mut sequencer) = sequencer();
    sequencer.on_log(
        &alpha(),
        S3,
        transfer(at(N, 1, 2), wallet(9), wallet(1), token(1)),
    );
    sequencer.on_log(
        &beta(),
        S3,
        transfer(at(N + 1, 3, 1), wallet(1), wallet(9), token(1)),
    );
    sequencer.on_head(&beta(), BlockNumber::new(N + 2));
    clock.advance(FALLBACK_CLOSE);
    let refetches = sequencer.close_expired();
    assert_eq!(refetches.len(), 1);
    assert!(sequencer.drain().is_empty());
    let elsewhere = Refetch {
        block_hash: hash(N, 7),
        ..refetches[0].clone()
    };
    assert!(!sequencer.give_up(&elsewhere));
    assert!(sequencer.drain().is_empty());
    assert_eq!(sequencer.lowest_held_block(), Some(BlockNumber::new(N)));
    assert!(sequencer.give_up(&refetches[0]));
    assert_eq!(released_keys(&sequencer.drain()), [(N, 2), (N + 1, 1)]);
    assert_eq!(sequencer.lowest_held_block(), None);
    assert!(!sequencer.give_up(&refetches[0]));
}

/// A late S3 log of a block whose refetch was given up, which the caller hands on while its
/// block is above the late floor, counts as released: another copy is a duplicate, its removal is
/// retracted, and a copy that includes it again is released again.
#[test]
fn a_late_log_handed_on_above_the_floor_counts_as_released() {
    let (clock, mut sequencer) = sequencer();
    sequencer.on_log(
        &alpha(),
        S3,
        transfer(at(N, 1, 2), wallet(9), wallet(1), token(1)),
    );
    clock.advance(FALLBACK_CLOSE);
    let refetches = sequencer.close_expired();
    assert!(sequencer.give_up(&refetches[0]));
    assert_eq!(released_keys(&sequencer.drain()), [(N, 2)]);
    let late = transfer(at(N, 2, 5), wallet(1), wallet(9), token(1));
    assert_eq!(
        sequencer.on_fetched(&beta(), S3, hash(N, 0), vec![late.clone()]),
        Fetched {
            new: 0,
            late: vec![late.clone()]
        }
    );
    assert_eq!(sequencer.state(&late.key), None);
    assert!(sequencer.released_late(&late));
    assert!(!sequencer.released_late(&late), "known already");
    assert_eq!(sequencer.state(&late.key), Some(LogState::Live));
    assert_eq!(
        sequencer.on_log(&beta(), S3, late.clone()),
        Arrival::Duplicate
    );
    assert!(sequencer.drain().is_empty());

    assert_eq!(
        sequencer.on_log(&alpha(), S3, removed(late.clone())),
        Arrival::Removed
    );
    let retracted = sequencer.drain();
    assert!(
        matches!(retracted.as_slice(), [Release::Removed(entry)] if entry.log.key == late.key),
        "{retracted:?}"
    );
    assert_eq!(sequencer.on_log(&alpha(), S3, late.clone()), Arrival::Held);
    sequencer.on_head(&alpha(), BlockNumber::new(N + 1));
    assert_eq!(released_keys(&sequencer.drain()), [(N, 5)]);
    assert_eq!(sequencer.state(&late.key), Some(LogState::Reincluded));
}

/// A late log below the floor, whose key would be forgotten at once, and a removal are never
/// taken as released.
#[test]
fn a_late_log_below_the_floor_or_a_removal_is_not_taken_as_released() {
    let (_clock, mut sequencer) = sequencer();
    sequencer.on_head(&alpha(), BlockNumber::new(N + 500));
    let old = transfer(at(N + 50, 1, 3), wallet(1), wallet(9), token(1));
    assert!(!sequencer.released_late(&old));
    let retained = transfer(at(N + 150, 2, 3), wallet(1), wallet(9), token(1));
    assert!(!sequencer.released_late(&removed(retained)));
    assert_eq!(sequencer.retained_keys(), 0);
    assert!(sequencer.drain().is_empty());
}

/// A late log taken as released is forgotten with the released keys, once finality prunes its
/// block or the late floor passes it: a copy of it there is late again.
#[test]
fn a_late_log_taken_as_released_is_forgotten_with_the_released_keys() {
    let (_clock, mut sequencer) = sequencer();
    let pruned = transfer(at(N, 2, 5), wallet(1), wallet(9), token(1));
    assert!(sequencer.released_late(&pruned));
    assert_eq!(sequencer.retained_keys(), 1);
    sequencer.prune_through(BlockNumber::new(N));
    assert_eq!(sequencer.retained_keys(), 0);
    assert_eq!(sequencer.on_log(&alpha(), S3, pruned), Arrival::Late);

    let passed = transfer(at(N + 10, 3, 1), wallet(1), wallet(9), token(1));
    assert!(sequencer.released_late(&passed));
    assert_eq!(sequencer.retained_keys(), 1);
    sequencer.raise_floor(BlockNumber::new(N + 11 + RETAINED_BLOCKS));
    assert_eq!(sequencer.retained_keys(), 0);
    assert_eq!(sequencer.on_log(&alpha(), S3, passed), Arrival::Late);
}

/// With three forks of a leg seen, removing the newest hands the leg to the one seen before it.
#[test]
fn a_leg_falls_back_to_the_fork_seen_most_recently() {
    let (_clock, mut sequencer) = sequencer();
    let mut legs = LegAggregator::new();
    let on_fork = |fork: u8, index: u32| {
        let at = At {
            block: N,
            fork,
            tx: 1,
            index,
        };
        taker_fill(at, wallet(1), token(1), 400_000, 1_000_000)
    };
    for (fork, index) in [(0, 5), (7, 6), (8, 7)] {
        sequencer.on_log(&alpha(), S1, on_fork(fork, index));
        legs.apply(&sequencer.drain());
    }
    sequencer.on_log(&alpha(), S1, removed(on_fork(8, 7)));
    let (leg, revision, _) = only_leg(legs.apply(&sequencer.drain()));
    assert_eq!(
        (revision, leg.fills, leg.block_hash),
        (3, 1, Some(hash(N, 7)))
    );
}

/// A backfill reaching below the retained keys gets its logs back as late, since they may have been
/// released before; above the floor they go out as usual.
#[test]
fn a_backfill_below_the_window_comes_back_late() {
    let (_clock, mut sequencer) = sequencer();
    sequencer.on_head(&alpha(), BlockNumber::new(N + 500));
    let old = maker_fill(at(N + 50, 1, 3), wallet(1), token(1), 1, 2);
    assert_eq!(
        sequencer.on_fetched(&beta(), S2, hash(N + 50, 0), vec![old.clone()]),
        Fetched {
            new: 0,
            late: vec![old]
        }
    );
    assert!(sequencer.drain().is_empty());
    let kept = maker_fill(at(N + 150, 2, 3), wallet(1), token(1), 1, 2);
    assert_eq!(
        sequencer.on_fetched(&beta(), S2, hash(N + 150, 0), vec![kept]),
        Fetched {
            new: 1,
            late: Vec::new()
        }
    );
    assert_eq!(released_keys(&sequencer.drain()), [(N + 150, 3)]);
}

/// A removal orphans its block: the block's other held logs are dropped, not released when a
/// fetch of the block closes their group.
#[test]
fn a_removal_drops_the_held_logs_of_its_block() {
    let (_clock, mut sequencer) = sequencer();
    let x = transfer(at(N, 1, 2), wallet(9), wallet(1), token(1));
    let y = transfer(at(N, 2, 5), wallet(9), wallet(2), token(2));
    let later = transfer(at(N + 1, 3, 1), wallet(9), wallet(3), token(3));
    sequencer.on_log(&alpha(), S3, x.clone());
    sequencer.on_log(&alpha(), S3, y.clone());
    sequencer.on_log(&alpha(), S3, later);
    assert_eq!(
        sequencer.on_log(&alpha(), S3, removed(x.clone())),
        Arrival::Removed
    );
    assert_eq!(sequencer.state(&y.key), Some(LogState::Removed));
    assert_eq!(
        sequencer.on_fetched(&beta(), S3, hash(N, 0), vec![x, y.clone()]),
        Fetched::default()
    );
    assert!(sequencer.drain().is_empty());
    assert_eq!(sequencer.lowest_held_block(), Some(BlockNumber::new(N + 1)));
    // Y's own removal changes nothing more.
    assert_eq!(
        sequencer.on_log(&alpha(), S3, removed(y)),
        Arrival::Duplicate
    );
    sequencer.on_head(&alpha(), BlockNumber::new(N + 2));
    assert_eq!(released_keys(&sequencer.drain()), [(N + 1, 1)]);
}

/// A removed key stays removed under a fetch even after a live log of its block clears the
/// block's orphan mark.
#[test]
fn a_fetch_never_reincludes_a_removed_key() {
    let (_clock, mut sequencer) = sequencer();
    let x = transfer(at(N, 1, 2), wallet(9), wallet(1), token(1));
    let y = transfer(at(N, 2, 5), wallet(9), wallet(2), token(2));
    sequencer.on_log(&alpha(), S3, removed(x.clone()));
    assert_eq!(sequencer.on_log(&beta(), S3, y), Arrival::Held);
    assert_eq!(
        sequencer.on_fetched(&beta(), S3, hash(N, 0), vec![x.clone()]),
        Fetched::default()
    );
    assert_eq!(sequencer.state(&x.key), Some(LogState::Removed));
    // One chunk's fetch is not the whole S3 block, so y's group stays open until the head.
    assert!(sequencer.drain().is_empty());
    sequencer.on_head(&beta(), BlockNumber::new(N + 1));
    assert_eq!(released_keys(&sequencer.drain()), [(N, 5)]);
}

/// Two providers' groups of one block expire, and one refetch stands for both: a failed attempt
/// is only retried, a stale handle gives up nothing, and the answer puts the block's transfers
/// before the next block's.
#[test]
fn one_refetch_per_block_however_many_providers_held_it() {
    let (clock, mut sequencer) = sequencer();
    let gamma = ProviderName::new("gamma").unwrap();
    let first = transfer(at(N, 1, 2), wallet(9), wallet(1), token(1));
    let second = transfer(at(N, 2, 5), wallet(8), wallet(1), token(1));
    sequencer.on_log(&alpha(), S3, first.clone());
    sequencer.on_log(&beta(), S3, second.clone());
    sequencer.on_log(
        &gamma,
        S3,
        transfer(at(N + 1, 3, 1), wallet(1), wallet(9), token(1)),
    );
    sequencer.on_head(&gamma, BlockNumber::new(N + 2));
    clock.advance(FALLBACK_CLOSE);
    let refetches = sequencer.close_expired();
    assert_eq!(refetches.len(), 1);
    assert_eq!(refetches[0].provider, alpha());
    assert!(sequencer.drain().is_empty());

    // The first attempt fails and the chain task tries again; nothing reaches the sequencer.
    let stale = Refetch {
        request: refetches[0].request + 1,
        ..refetches[0].clone()
    };
    assert!(!sequencer.give_up(&stale));
    assert_eq!(
        sequencer.on_refetched(&beta(), &stale, Vec::new()),
        Fetched::default()
    );
    assert!(sequencer.drain().is_empty());
    assert_eq!(sequencer.lowest_held_block(), Some(BlockNumber::new(N)));

    let missed = transfer(at(N, 4, 3), wallet(7), wallet(1), token(1));
    assert_eq!(
        sequencer
            .on_refetched(
                &beta(),
                &refetches[0],
                vec![(S3, first), (S3, missed), (S3, second)]
            )
            .new,
        1
    );
    assert_eq!(
        released_keys(&sequencer.drain()),
        [(N, 2), (N, 3), (N, 5), (N + 1, 1)]
    );
    assert!(!sequencer.give_up(&refetches[0]));
}

/// A handle of an answered refetch gives up nothing of a later refetch of the same block.
#[test]
fn a_stale_refetch_handle_gives_up_nothing() {
    let (clock, mut sequencer) = sequencer();
    sequencer.on_log(
        &alpha(),
        S2,
        maker_fill(at(N, 1, 3), wallet(1), token(1), 1, 2),
    );
    clock.advance(FALLBACK_CLOSE);
    let old = sequencer.close_expired();
    assert_eq!(
        sequencer
            .on_fetched(&beta(), S2, hash(N, 0), Vec::new())
            .new,
        0
    );
    // A lagging provider brings another fill of the block, and its group times out too.
    sequencer.on_log(
        &gamma(),
        S2,
        maker_fill(at(N, 2, 7), wallet(2), token(2), 1, 2),
    );
    clock.advance(FALLBACK_CLOSE);
    let new = sequencer.close_expired();
    assert_eq!((old.len(), new.len()), (1, 1));
    assert_ne!(old[0].request, new[0].request);
    assert!(!sequencer.give_up(&old[0]));
    assert_eq!(sequencer.lowest_held_block(), Some(BlockNumber::new(N)));
    assert!(sequencer.give_up(&new[0]));
    assert_eq!(sequencer.lowest_held_block(), None);
}

fn gamma() -> ProviderName {
    ProviderName::new("gamma").unwrap()
}

/// A held log the late floor passes is discarded and reported by wallet, token and block, never
/// released; its removal is late, and its wallet's resume releases nothing.
#[test]
fn held_logs_the_late_floor_passes_are_discarded_and_reported() {
    let (_clock, mut sequencer) = sequencer();
    let moved = transfer(at(N, 1, 2), wallet(9), wallet(1), token(1));
    let pulled = transfer(at(N + 1, 2, 4), wallet(1), wallet(9), token(2));
    sequencer.pause_wallet(wallet(1));
    sequencer.on_log(&alpha(), S3, moved.clone());
    sequencer.on_log(&alpha(), S3, pulled.clone());
    sequencer.on_head(&alpha(), BlockNumber::new(N + 2));
    assert!(sequencer.drain().is_empty());
    // A removal clears a held log whatever holds it.
    assert_eq!(
        sequencer.on_log(&alpha(), S3, removed(pulled.clone())),
        Arrival::Removed
    );
    assert_eq!(sequencer.state(&pulled.key), Some(LogState::Removed));

    sequencer.on_head(&alpha(), BlockNumber::new(N + RETAINED_BLOCKS + 1));
    let block = BlockNumber::new(N);
    assert_eq!(
        sequencer.drain(),
        [
            Release::Lapsed(HeldPair {
                block,
                wallet: wallet(1),
                token: token(1)
            }),
            Release::Lapsed(HeldPair {
                block,
                wallet: wallet(9),
                token: token(1)
            }),
        ]
    );
    assert_eq!(sequencer.state(&moved.key), None);
    assert_eq!(sequencer.lowest_held_block(), None);
    assert_eq!(
        sequencer.on_log(&alpha(), S3, removed(moved)),
        Arrival::Late
    );
    assert!(sequencer.resume_wallet(wallet(1)));
    assert!(sequencer.drain().is_empty());
}

/// An outstanding refetch the late floor passes is given up and reported, with its held
/// transfers; its handle then gives up nothing.
#[test]
fn a_refetch_the_late_floor_passes_is_given_up_and_reported() {
    let (clock, mut sequencer) = sequencer();
    sequencer.on_log(
        &alpha(),
        S3,
        transfer(at(N, 1, 2), wallet(9), wallet(1), token(1)),
    );
    clock.advance(FALLBACK_CLOSE);
    let refetches = sequencer.close_expired();
    assert_eq!(refetches.len(), 1);
    sequencer.on_head(&beta(), BlockNumber::new(N + RETAINED_BLOCKS + 1));
    let block = BlockNumber::new(N);
    assert_eq!(
        sequencer.drain(),
        [
            Release::Lapsed(HeldPair {
                block,
                wallet: wallet(1),
                token: token(1)
            }),
            Release::Lapsed(HeldPair {
                block,
                wallet: wallet(9),
                token: token(1)
            }),
            Release::GaveUp(refetches[0].clone()),
        ]
    );
    assert_eq!(sequencer.lowest_held_block(), None);
    assert!(!sequencer.give_up(&refetches[0]));
}

/// Each held log the late floor discards is taken back whole and once, in block and log index
/// order, with the provider and subscription it came in under: a paused wallet's, an open
/// group's and one an outstanding refetch held. One a removal dropped first is not among them.
#[test]
fn the_held_logs_the_late_floor_discards_are_taken_whole_once() {
    let (clock, mut sequencer) = sequencer();
    let paused = transfer(at(N, 1, 2), wallet(9), wallet(1), token(1));
    let dropped = transfer(at(N + 3, 2, 3), wallet(1), wallet(9), token(1));
    let refetched = transfer(at(N + 1, 3, 1), wallet(8), wallet(3), token(3));
    let grouped = transfer(at(N + 2, 4, 4), wallet(9), wallet(2), token(2));
    sequencer.pause_wallet(wallet(1));
    sequencer.on_log(&alpha(), S3, paused.clone());
    sequencer.on_head(&alpha(), BlockNumber::new(N + 1));
    sequencer.on_log(&alpha(), S3, dropped.clone());
    assert_eq!(
        sequencer.on_log(&alpha(), S3, removed(dropped)),
        Arrival::Removed
    );
    sequencer.on_log(&gamma(), S3, refetched.clone());
    clock.advance(FALLBACK_CLOSE);
    assert_eq!(sequencer.close_expired().len(), 1);
    sequencer.on_log(&beta(), S3, grouped.clone());
    assert!(sequencer.take_lapsed().is_empty());

    sequencer.on_head(&alpha(), BlockNumber::new(N + 4 + RETAINED_BLOCKS));
    let taken: Vec<(ProviderName, Subscription, DecodedLog)> = sequencer
        .take_lapsed()
        .into_iter()
        .map(|entry| (entry.provider, entry.subscription, entry.log))
        .collect();
    assert_eq!(
        taken,
        [
            (alpha(), S3, paused),
            (gamma(), S3, refetched),
            (beta(), S3, grouped),
        ]
    );
    assert!(sequencer.take_lapsed().is_empty());
    assert_eq!(sequencer.lowest_held_block(), None);
}

/// The fork a leg follows is the one observed last, also when its fill has the lower log index
/// and so is released first, and whatever the order of one batch.
#[test]
fn the_fork_observed_last_wins_whatever_its_index() {
    let (_clock, mut sequencer) = sequencer();
    let old = maker_fill(at(N, 1, 9), wallet(1), token(1), 400_000, 1_000_000);
    let new_fork = At {
        block: N,
        fork: 7,
        tx: 1,
        index: 3,
    };
    let new = maker_fill(new_fork, wallet(1), token(1), 400_000, 1_000_000);
    sequencer.on_log(&alpha(), S2, old);
    sequencer.on_log(&beta(), S2, new);
    // Another old-fork fill seen after the new fork does not make the old fork newer.
    sequencer.on_log(
        &alpha(),
        S2,
        maker_fill(at(N, 1, 2), wallet(1), token(1), 400_000, 1_000_000),
    );
    sequencer.on_head(&alpha(), BlockNumber::new(N + 1));
    sequencer.on_head(&beta(), BlockNumber::new(N + 1));
    let released = sequencer.drain();
    assert_eq!(released_keys(&released), [(N, 2), (N, 3), (N, 9)]);
    let (leg, revision, _) = only_leg(LegAggregator::new().apply(&released));
    assert_eq!(
        (revision, leg.fills, leg.block_hash),
        (0, 1, Some(hash(N, 7)))
    );
    let mut reversed = released;
    reversed.reverse();
    let (again, _, _) = only_leg(LegAggregator::new().apply(&reversed));
    assert_eq!(again, leg);
}

/// An S3 group the fallback closed is not released: its refetch's answer puts the missed
/// transfer first, and after a give-up the transfer found later is late.
#[test]
fn an_expired_s3_group_waits_for_its_refetch_in_either_order() {
    let held = || transfer(at(N, 1, 8), wallet(9), wallet(1), token(1));
    let missed = || transfer(at(N, 2, 3), wallet(1), wallet(9), token(1));

    {
        let (clock, mut sequencer) = sequencer();
        sequencer.on_log(&alpha(), S3, held());
        clock.advance(FALLBACK_CLOSE);
        let refetches = sequencer.close_expired();
        assert_eq!(refetches.len(), 1);
        assert!(sequencer.drain().is_empty());
        // A live log of the block while its refetch is out waits with it, on any chunk.
        let also = transfer(at(N, 3, 9), wallet(9), wallet(2), token(2));
        assert_eq!(sequencer.on_log(&alpha(), S3B, also), Arrival::Held);
        assert_eq!(sequencer.next_fallback(), None);
        assert_eq!(
            sequencer
                .on_refetched(&beta(), &refetches[0], vec![(S3, missed()), (S3, held())])
                .new,
            1
        );
        assert_eq!(released_keys(&sequencer.drain()), [(N, 3), (N, 8), (N, 9)]);
    }

    let (clock, mut sequencer) = sequencer();
    sequencer.on_log(&alpha(), S3, held());
    clock.advance(FALLBACK_CLOSE);
    let refetches = sequencer.close_expired();
    assert!(sequencer.give_up(&refetches[0]));
    assert_eq!(released_keys(&sequencer.drain()), [(N, 8)]);
    assert_eq!(
        sequencer.on_fetched(&beta(), S3, hash(N, 0), vec![missed(), held()]),
        Fetched {
            new: 0,
            late: vec![missed()]
        }
    );
    assert_eq!(sequencer.on_log(&beta(), S3, missed()), Arrival::Late);
    assert!(sequencer.drain().is_empty());
    // A removal still names the block, though its new logs are late.
    assert_eq!(
        sequencer.on_log(&beta(), S3, removed(missed())),
        Arrival::Removed
    );
}

/// An S2 group keeps its partial release, and after a give-up a fill found later is still a
/// revision, not late.
#[test]
fn an_s2_block_given_up_still_takes_later_fills() {
    let (clock, mut sequencer) = sequencer();
    sequencer.on_log(
        &alpha(),
        S2,
        maker_fill(at(N, 1, 8), wallet(1), token(1), 1, 2),
    );
    clock.advance(FALLBACK_CLOSE);
    let refetches = sequencer.close_expired();
    assert_eq!(released_keys(&sequencer.drain()), [(N, 8)]);
    assert!(sequencer.give_up(&refetches[0]));
    let later = maker_fill(at(N, 1, 3), wallet(1), token(1), 1, 2);
    assert_eq!(
        sequencer
            .on_fetched(&beta(), S2, hash(N, 0), vec![later])
            .new,
        1
    );
    assert_eq!(released_keys(&sequencer.drain()), [(N, 3)]);
}

/// Orphan and give-up marks fall away with the keys, by the head window and by finality.
#[test]
fn orphan_marks_are_pruned_with_the_keys() {
    let (clock, mut sequencer) = sequencer();
    for step in 0..2_000u64 {
        let block = N + step;
        let orphan = At {
            block,
            fork: 5,
            tx: 1,
            index: 1,
        };
        sequencer.on_head(&alpha(), BlockNumber::new(block));
        sequencer.on_log(
            &alpha(),
            S3,
            removed(transfer(orphan, wallet(9), wallet(1), token(1))),
        );
        sequencer.on_log(
            &alpha(),
            S3,
            transfer(at(block, 2, 2), wallet(9), wallet(1), token(1)),
        );
        clock.advance(FALLBACK_CLOSE);
        for refetch in sequencer.close_expired() {
            assert!(sequencer.give_up(&refetch));
        }
    }
    // Per block: the block seen, the orphaned fork and the given-up refetch.
    let bound = usize::try_from(3 * (RETAINED_BLOCKS + 1)).unwrap();
    assert!(
        sequencer.retained_markers() <= bound,
        "{}",
        sequencer.retained_markers()
    );
    assert!(sequencer.retained_markers() >= bound - 3);
    sequencer.prune_through(BlockNumber::new(N + 2_000));
    assert_eq!(sequencer.retained_markers(), 0);
    assert_eq!(sequencer.retained_keys(), 0);
}

/// An S3 refetch's held transfers hold back logs of their wallet and token in their block, so a
/// later index cannot go first; other pairs in the block go out.
#[test]
fn a_refetchs_held_transfers_hold_back_their_pairs_in_their_block() {
    let (clock, mut sequencer) = sequencer();
    let other_chunk = Subscription {
        stream: Stream::WalletTransfers,
        chunk: 1,
    };
    sequencer.on_log(
        &alpha(),
        S3,
        transfer(at(N, 1, 3), wallet(9), wallet(1), token(1)),
    );
    sequencer.on_log(
        &beta(),
        other_chunk,
        transfer(at(N, 2, 5), wallet(1), wallet(2), token(1)),
    );
    sequencer.on_log(
        &beta(),
        other_chunk,
        transfer(at(N, 3, 6), wallet(4), wallet(5), token(2)),
    );
    sequencer.on_head(&beta(), BlockNumber::new(N + 1));
    assert!(sequencer.drain().is_empty());
    clock.advance(FALLBACK_CLOSE);
    let refetches = sequencer.close_expired();
    assert_eq!(refetches.len(), 1);
    // The refetch may still bring a transfer before (N, 6) on chunk 0, so it waits too.
    assert!(sequencer.drain().is_empty());
    assert_eq!(
        sequencer
            .on_refetched(&beta(), &refetches[0], Vec::new())
            .new,
        0
    );
    assert_eq!(released_keys(&sequencer.drain()), [(N, 3), (N, 5), (N, 6)]);
}

/// A fork's logs are stamped by when their block was first seen, so an old-fork log first seen
/// after the new fork (a lagging S1 copy of a held fill) does not make the old fork newer.
#[test]
fn an_old_forks_lagging_copy_does_not_move_the_leg_back() {
    let (_clock, mut sequencer) = sequencer();
    let mut legs = LegAggregator::new();
    let old = taker_fill(at(N, 1, 5), wallet(1), token(1), 400_000, 1_000_000);
    let new_fork = At {
        block: N,
        fork: 7,
        tx: 1,
        index: 6,
    };
    let new = taker_fill(new_fork, wallet(1), token(1), 400_000, 1_000_000);
    assert_eq!(sequencer.on_log(&alpha(), S2, old.clone()), Arrival::Held);
    assert_eq!(sequencer.on_log(&beta(), S1, new), Arrival::Released);
    let (leg, _, _) = only_leg(legs.apply(&sequencer.drain()));
    assert_eq!(leg.block_hash, Some(hash(N, 7)));
    // The old fork's S1 copy releases its held copy, as old as its block.
    assert_eq!(sequencer.on_log(&alpha(), S1, old), Arrival::Released);
    assert!(legs.apply(&sequencer.drain()).is_empty());
}

/// A fork removed and then seen again live is the newest fork.
#[test]
fn a_fork_seen_again_after_its_removal_is_the_newest() {
    let (_clock, mut sequencer) = sequencer();
    let mut legs = LegAggregator::new();
    let old = taker_fill(at(N, 1, 5), wallet(1), token(1), 400_000, 1_000_000);
    let new_fork = At {
        block: N,
        fork: 7,
        tx: 1,
        index: 6,
    };
    let new = taker_fill(new_fork, wallet(1), token(1), 400_000, 1_000_000);
    sequencer.on_log(&alpha(), S1, old.clone());
    sequencer.on_log(&beta(), S1, new);
    let (leg, _, _) = only_leg(legs.apply(&sequencer.drain()));
    assert_eq!(leg.block_hash, Some(hash(N, 7)));
    // The chain goes back to the old fork, which is seen again before the new one is removed.
    sequencer.on_log(&alpha(), S1, removed(old.clone()));
    assert!(legs.apply(&sequencer.drain()).is_empty());
    assert_eq!(sequencer.on_log(&alpha(), S1, old), Arrival::Released);
    let (leg, revision, _) = only_leg(legs.apply(&sequencer.drain()));
    assert_eq!(
        (revision, leg.fills, leg.block_hash),
        (1, 1, Some(hash(N, 0)))
    );
}

// Round 3 review repros, written against the API before the fixes.

const S3B: Subscription = Subscription {
    stream: Stream::WalletTransfers,
    chunk: 1,
};

#[test]
fn every_s3_transfer_of_a_refetched_block_waits_for_it() {
    let (clock, mut sequencer) = sequencer();
    sequencer.on_log(
        &alpha(),
        S3,
        transfer(at(N, 1, 1), wallet(9), wallet(1), token(1)),
    );
    sequencer.on_log(
        &beta(),
        S3B,
        transfer(at(N, 2, 8), wallet(5), wallet(6), token(2)),
    );
    sequencer.on_head(&beta(), BlockNumber::new(N + 1));
    clock.advance(FALLBACK_CLOSE);
    let refetches = sequencer.close_expired();
    assert_eq!(refetches.len(), 1);
    // Chunk 0's part of the block may still hold a transfer of wallet 5 before (N, 8).
    assert!(sequencer.drain().is_empty());
    let fetched = vec![
        (S3, transfer(at(N, 1, 1), wallet(9), wallet(1), token(1))),
        (S3, transfer(at(N, 3, 3), wallet(7), wallet(5), token(2))),
        (S3B, transfer(at(N, 3, 3), wallet(7), wallet(5), token(2))),
        (S3B, transfer(at(N, 2, 8), wallet(5), wallet(6), token(2))),
    ];
    assert_eq!(
        sequencer.on_refetched(&beta(), &refetches[0], fetched).new,
        1
    );
    assert_eq!(released_keys(&sequencer.drain()), [(N, 1), (N, 3), (N, 8)]);
}

#[test]
fn a_refetch_holds_back_only_its_own_blocks_transfers() {
    let (clock, mut sequencer) = sequencer();
    sequencer.on_log(
        &alpha(),
        S3,
        transfer(at(N, 1, 2), wallet(9), wallet(1), token(1)),
    );
    clock.advance(Duration::from_millis(500));
    // A lagging provider's group of the block before.
    sequencer.on_log(
        &beta(),
        S3,
        transfer(at(N - 1, 2, 4), wallet(8), wallet(2), token(2)),
    );
    clock.advance(Duration::from_millis(500));
    assert_eq!(sequencer.close_expired().len(), 1);
    assert!(sequencer.drain().is_empty());
    sequencer.on_head(&beta(), BlockNumber::new(N));
    assert_eq!(released_keys(&sequencer.drain()), [(N - 1, 4)]);
}

#[test]
fn an_s3_refetch_holds_back_every_s2_fill_of_its_block() {
    let (clock, mut sequencer) = sequencer();
    sequencer.on_log(
        &alpha(),
        S3,
        transfer(at(N, 1, 3), wallet(9), wallet(1), token(1)),
    );
    sequencer.on_log(
        &beta(),
        S2,
        maker_fill(at(N, 2, 4), wallet(1), token(1), 100_000, 1_000_000),
    );
    sequencer.on_log(
        &beta(),
        S2,
        maker_fill(at(N, 3, 7), wallet(6), token(3), 100_000, 1_000_000),
    );
    sequencer.on_head(&beta(), BlockNumber::new(N + 1));
    clock.advance(FALLBACK_CLOSE);
    let refetches = sequencer.close_expired();
    assert_eq!(refetches.len(), 1);
    // Wallet 1's fill waits behind its held transfer, and wallet 6's behind whatever the union
    // of the S3 chunks may still bring.
    assert!(sequencer.drain().is_empty());
    let missed = transfer(at(N, 4, 5), wallet(8), wallet(6), token(3));
    assert_eq!(
        sequencer
            .on_refetched(&beta(), &refetches[0], vec![(S3B, missed)])
            .new,
        1
    );
    assert_eq!(
        released_keys(&sequencer.drain()),
        [(N, 3), (N, 4), (N, 5), (N, 7)]
    );
}

#[test]
fn a_given_up_s3_block_is_late_on_every_chunk() {
    let (clock, mut sequencer) = sequencer();
    sequencer.on_log(
        &alpha(),
        S3,
        transfer(at(N, 1, 1), wallet(9), wallet(1), token(1)),
    );
    clock.advance(FALLBACK_CLOSE);
    let refetches = sequencer.close_expired();
    assert!(sequencer.give_up(&refetches[0]));
    let cross = transfer(at(N, 2, 4), wallet(1), wallet(2), token(1));
    assert_eq!(sequencer.on_log(&beta(), S3, cross.clone()), Arrival::Late);
    assert_eq!(sequencer.on_log(&beta(), S3B, cross.clone()), Arrival::Late);
    assert_eq!(
        sequencer.on_fetched(&beta(), S3B, hash(N, 0), vec![cross.clone()]),
        Fetched {
            new: 0,
            late: vec![cross]
        }
    );
}

#[test]
fn an_s3_refetch_covers_a_chunk_that_sent_nothing() {
    let (clock, mut sequencer) = sequencer();
    // Only chunk 1's copy of a transfer from wallet 1 (chunk 0) to wallet 2 (chunk 1) arrives
    // before alpha dies; chunk 0 sent nothing of the block.
    let cross = transfer(at(N, 1, 4), wallet(1), wallet(2), token(1));
    sequencer.on_log(&alpha(), S3B, cross.clone());
    sequencer.on_log(
        &gamma(),
        S3,
        transfer(at(N + 1, 3, 1), wallet(1), wallet(9), token(1)),
    );
    sequencer.on_head(&gamma(), BlockNumber::new(N + 2));
    clock.advance(FALLBACK_CLOSE);
    let refetches = sequencer.close_expired();
    assert_eq!(refetches.len(), 1);
    assert_eq!(refetches[0].subscription, S3B);

    // A sweep of chunk 1 alone does not answer the refetch.
    assert_eq!(
        sequencer
            .on_fetched(&beta(), S3B, hash(N, 0), vec![cross.clone()])
            .new,
        0
    );
    assert!(sequencer.drain().is_empty());
    assert_eq!(sequencer.lowest_held_block(), Some(BlockNumber::new(N)));

    let missed = transfer(at(N, 2, 2), wallet(8), wallet(1), token(1));
    let fetched = vec![(S3, missed), (S3, cross.clone()), (S3B, cross)];
    assert_eq!(
        sequencer.on_refetched(&beta(), &refetches[0], fetched).new,
        1
    );
    assert_eq!(
        released_keys(&sequencer.drain()),
        [(N, 2), (N, 4), (N + 1, 1)]
    );
}

#[test]
fn a_duplicate_live_copy_leaves_an_orphaned_block_orphaned() {
    let (clock, mut sequencer) = sequencer();
    let l1 = taker_fill(at(N, 1, 1), wallet(1), token(1), 1, 2);
    let l2 = taker_fill(at(N, 2, 2), wallet(2), token(2), 1, 2);
    sequencer.on_log(&alpha(), S1, l1.clone());
    sequencer.on_log(&alpha(), S1, l2.clone());
    let t = transfer(at(N, 3, 5), wallet(9), wallet(1), token(1));
    sequencer.on_log(&alpha(), S3, t.clone());
    clock.advance(FALLBACK_CLOSE);
    let refetches = sequencer.close_expired();
    assert_eq!(refetches.len(), 1);
    sequencer.on_log(&alpha(), S1, removed(l1));
    assert_eq!(sequencer.on_log(&beta(), S1, l2), Arrival::Duplicate);
    let _ = sequencer.drain();

    // The duplicate shows nothing about the block, so a node serving it by hash is ignored.
    let u = transfer(at(N, 4, 6), wallet(9), wallet(2), token(2));
    assert_eq!(
        sequencer.on_refetched(&beta(), &refetches[0], vec![(S3, t), (S3, u.clone())]),
        Fetched::default()
    );
    assert!(sequencer.drain().is_empty());

    // A new live log of the block brings it back.
    let l3 = taker_fill(at(N, 5, 7), wallet(3), token(3), 1, 2);
    assert_eq!(sequencer.on_log(&beta(), S1, l3), Arrival::Released);
    assert_eq!(
        sequencer.on_fetched(&beta(), S3, hash(N, 0), vec![u]).new,
        1
    );
    assert_eq!(released_keys(&sequencer.drain()), [(N, 7), (N, 6)]);
}

#[test]
fn a_head_jump_releases_complete_groups_before_forgetting() {
    let (_clock, mut sequencer) = sequencer();
    sequencer.on_log(
        &alpha(),
        S3,
        transfer(at(N, 1, 2), wallet(9), wallet(1), token(1)),
    );
    sequencer.on_head(&alpha(), BlockNumber::new(N + RETAINED_BLOCKS + 1));
    assert_eq!(released_keys(&sequencer.drain()), [(N, 2)]);
    assert_eq!(
        sequencer.on_log(
            &alpha(),
            S3,
            transfer(at(N, 2, 3), wallet(9), wallet(1), token(1))
        ),
        Arrival::Late
    );
}

#[test]
fn an_expiring_s3_group_takes_every_open_s3_group_of_its_block() {
    let (clock, mut sequencer) = sequencer();
    sequencer.on_log(
        &alpha(),
        S3,
        transfer(at(N, 1, 2), wallet(9), wallet(1), token(1)),
    );
    clock.advance(Duration::from_millis(500));
    sequencer.on_log(
        &beta(),
        S3B,
        transfer(at(N, 2, 4), wallet(8), wallet(2), token(2)),
    );
    sequencer.on_log(
        &gamma(),
        S3,
        transfer(at(N, 3, 6), wallet(7), wallet(3), token(3)),
    );
    clock.advance(Duration::from_millis(500));
    let refetches = sequencer.close_expired();
    assert_eq!(refetches.len(), 1);
    assert_eq!(sequencer.next_fallback(), None);
    assert!(sequencer.drain().is_empty());
    assert_eq!(
        sequencer
            .on_refetched(&alpha(), &refetches[0], Vec::new())
            .new,
        0
    );
    assert_eq!(released_keys(&sequencer.drain()), [(N, 2), (N, 4), (N, 6)]);
}

#[test]
fn an_s2_refetch_answer_closes_every_providers_group_of_its_block() {
    let (clock, mut sequencer) = sequencer();
    let fill = |index| maker_fill(at(N, 1, index), wallet(1), token(1), 100_000, 1_000_000);
    sequencer.on_log(&alpha(), S2, fill(3));
    clock.advance(Duration::from_millis(500));
    sequencer.on_log(&beta(), S2, fill(4));
    sequencer.on_log(
        &gamma(),
        S2,
        maker_fill(at(N + 1, 2, 1), wallet(2), token(2), 100_000, 1_000_000),
    );
    sequencer.on_head(&gamma(), BlockNumber::new(N + 2));
    clock.advance(Duration::from_millis(500));
    let refetches = sequencer.close_expired();
    assert_eq!(refetches.len(), 1);
    // Beta's group of the block is still open.
    assert!(sequencer.drain().is_empty());
    // An S2 fill never waits for a refetch, so a new live one opens a group, which holds the
    // block once beta's group closes.
    assert_eq!(sequencer.on_log(&alpha(), S2, fill(6)), Arrival::Held);
    sequencer.on_head(&beta(), BlockNumber::new(N + 1));
    assert!(sequencer.drain().is_empty());
    assert_eq!(
        sequencer.next_fallback(),
        Some(clock.now().saturating_add(FALLBACK_CLOSE))
    );
    let fetched = vec![(S2, fill(3)), (S2, fill(4)), (S2, fill(5)), (S2, fill(6))];
    assert_eq!(
        sequencer.on_refetched(&gamma(), &refetches[0], fetched).new,
        1
    );
    assert_eq!(
        released_keys(&sequencer.drain()),
        [(N, 3), (N, 4), (N, 5), (N, 6), (N + 1, 1)]
    );
    assert_eq!(sequencer.next_fallback(), None);
}

#[test]
fn a_removal_drops_its_blocks_logs_held_by_a_paused_wallet() {
    let (_clock, mut sequencer) = sequencer();
    sequencer.pause_wallet(wallet(1));
    let held = transfer(at(N, 2, 5), wallet(9), wallet(1), token(1));
    sequencer.on_log(&beta(), S3, held.clone());
    sequencer.on_head(&beta(), BlockNumber::new(N + 1));
    assert!(sequencer.drain().is_empty());
    let fill = taker_fill(at(N, 1, 2), wallet(2), token(2), 1, 2);
    sequencer.on_log(&alpha(), S1, fill.clone());
    sequencer.on_log(&alpha(), S1, removed(fill));
    assert!(matches!(
        sequencer.drain().as_slice(),
        [Release::Log(_), Release::Removed(_)]
    ));
    assert!(sequencer.resume_wallet(wallet(1)));
    assert!(sequencer.drain().is_empty());
    assert_eq!(sequencer.state(&held.key), Some(LogState::Removed));
    assert_eq!(sequencer.lowest_held_block(), None);
}

#[test]
fn a_removal_drops_its_blocks_refetch_and_held_transfers() {
    let (clock, mut sequencer) = sequencer();
    let held = transfer(at(N, 1, 2), wallet(9), wallet(1), token(1));
    sequencer.on_log(&alpha(), S3, held.clone());
    sequencer.on_log(
        &gamma(),
        S3,
        transfer(at(N + 1, 3, 1), wallet(1), wallet(9), token(1)),
    );
    clock.advance(FALLBACK_CLOSE);
    let refetches = sequencer.close_expired();
    assert_eq!(refetches.len(), 2);
    assert!(sequencer.drain().is_empty());

    assert_eq!(
        sequencer.on_log(&beta(), S3, removed(held.clone())),
        Arrival::Removed
    );
    // Block N + 1's refetch still holds its transfer.
    assert!(sequencer.drain().is_empty());
    assert_eq!(sequencer.lowest_held_block(), Some(BlockNumber::new(N + 1)));
    assert!(!sequencer.give_up(&refetches[0]));
    assert!(sequencer.give_up(&refetches[1]));
    assert_eq!(released_keys(&sequencer.drain()), [(N + 1, 1)]);
    assert_eq!(
        sequencer.on_refetched(&beta(), &refetches[0], vec![(S3, held)]),
        Fetched::default()
    );
    assert!(sequencer.drain().is_empty());
}

#[test]
fn an_s3_refetch_leaves_the_s2_groups_of_its_block_open() {
    let (clock, mut sequencer) = sequencer();
    sequencer.on_log(
        &alpha(),
        S3,
        transfer(at(N, 1, 2), wallet(9), wallet(1), token(1)),
    );
    clock.advance(Duration::from_millis(500));
    let s2_opened = clock.now();
    sequencer.on_log(
        &beta(),
        S2,
        maker_fill(at(N, 2, 4), wallet(2), token(2), 100_000, 1_000_000),
    );
    clock.advance(Duration::from_millis(500));
    let refetches = sequencer.close_expired();
    assert_eq!(refetches.len(), 1);
    let s2_due = Some(s2_opened.saturating_add(FALLBACK_CLOSE));
    assert_eq!(sequencer.next_fallback(), s2_due);
    assert_eq!(
        sequencer
            .on_refetched(&alpha(), &refetches[0], Vec::new())
            .new,
        0
    );
    assert_eq!(sequencer.next_fallback(), s2_due);
    assert!(sequencer.drain().is_empty());
    sequencer.on_head(&beta(), BlockNumber::new(N + 1));
    assert_eq!(released_keys(&sequencer.drain()), [(N, 2), (N, 4)]);
}

#[test]
fn only_an_s3_refetch_of_their_block_holds_back_s3_transfers() {
    let (clock, mut sequencer) = sequencer();
    sequencer.on_log(
        &alpha(),
        S2,
        maker_fill(at(N, 1, 2), wallet(1), token(1), 100_000, 1_000_000),
    );
    sequencer.on_log(
        &gamma(),
        S3,
        transfer(at(N + 1, 3, 1), wallet(9), wallet(3), token(3)),
    );
    sequencer.on_log(
        &beta(),
        S3,
        transfer(at(N, 2, 4), wallet(8), wallet(2), token(2)),
    );
    sequencer.on_head(&beta(), BlockNumber::new(N + 1));
    clock.advance(FALLBACK_CLOSE);
    // An S2 refetch of block N and an S3 refetch of block N + 1.
    assert_eq!(sequencer.close_expired().len(), 2);
    assert_eq!(released_keys(&sequencer.drain()), [(N, 2), (N, 4)]);
}

#[test]
fn a_head_jump_releases_what_a_discarded_group_held_back() {
    let (_clock, mut sequencer) = sequencer();
    let far = N + RETAINED_BLOCKS + 1;
    sequencer.on_log(
        &beta(),
        S3,
        transfer(at(N, 1, 2), wallet(8), wallet(2), token(2)),
    );
    sequencer.on_log(
        &alpha(),
        S3,
        transfer(at(far, 2, 4), wallet(9), wallet(1), token(1)),
    );
    sequencer.on_head(&alpha(), BlockNumber::new(far + 1));
    let releases = sequencer.drain();
    assert!(matches!(
        releases.as_slice(),
        [Release::Lapsed(_), Release::Lapsed(_), Release::Log(_)]
    ));
    assert_eq!(released_keys(&releases[2..]), [(far, 4)]);
}

#[test]
fn giving_up_an_s3_refetch_releases_the_fills_of_its_block() {
    let (clock, mut sequencer) = sequencer();
    sequencer.on_log(
        &alpha(),
        S3,
        transfer(at(N, 1, 3), wallet(9), wallet(1), token(1)),
    );
    sequencer.on_log(
        &beta(),
        S2,
        maker_fill(at(N, 2, 7), wallet(6), token(3), 100_000, 1_000_000),
    );
    sequencer.on_head(&beta(), BlockNumber::new(N + 1));
    clock.advance(FALLBACK_CLOSE);
    let refetches = sequencer.close_expired();
    assert_eq!(refetches.len(), 1);
    assert!(sequencer.drain().is_empty());
    assert!(sequencer.give_up(&refetches[0]));
    assert_eq!(released_keys(&sequencer.drain()), [(N, 3), (N, 7)]);
}

#[test]
fn a_cancelled_refetchs_answer_closes_no_group_opened_since() {
    let (clock, mut sequencer) = sequencer();
    let earlier = transfer(at(N, 1, 3), wallet(9), wallet(1), token(1));
    let later = transfer(at(N, 2, 8), wallet(1), wallet(2), token(1));
    sequencer.on_log(&alpha(), S3, earlier.clone());
    sequencer.on_log(&alpha(), S3, later.clone());
    clock.advance(FALLBACK_CLOSE);
    let refetches = sequencer.close_expired();
    assert_eq!(refetches.len(), 1);

    // A reorg removes the block, which cancels the refetch, then brings the block back.
    assert_eq!(
        sequencer.on_log(&alpha(), S3, removed(earlier.clone())),
        Arrival::Removed
    );
    assert_eq!(sequencer.state(&later.key), Some(LogState::Removed));
    assert!(!sequencer.give_up(&refetches[0]));
    assert_eq!(sequencer.on_log(&alpha(), S3, later.clone()), Arrival::Held);

    // The cancelled refetch's answer may predate the re-inclusion, so the group stays open.
    assert_eq!(
        sequencer.on_refetched(
            &beta(),
            &refetches[0],
            vec![(S3, earlier.clone()), (S3, later)]
        ),
        Fetched::default()
    );
    assert!(sequencer.drain().is_empty());
    assert_eq!(sequencer.on_log(&alpha(), S3, earlier), Arrival::Held);
    sequencer.on_head(&alpha(), BlockNumber::new(N + 1));
    assert_eq!(released_keys(&sequencer.drain()), [(N, 3), (N, 8)]);
}
