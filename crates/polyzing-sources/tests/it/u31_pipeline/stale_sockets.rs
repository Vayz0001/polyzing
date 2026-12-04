//! Sockets stale while HTTPS answers (U31i): the sweeps read the head over HTTPS, so caps, lag
//! and the late floor follow the chain rather than the sockets' last head, and a followed wallet
//! whose feed gap never closes is paused no longer than the sweeps take to deliver its blocks.

use polyzing_core::clock::Clock as _;
use polyzing_core::ids::{BlockNumber, TokenId, Wallet};
use polyzing_core::rules::interest::SourcePart;
use polyzing_sources::health::HEADS_STALE_AFTER;

use super::{DEPTH, Rig, Spec, following, interest, wallet, word};

/// A followed wallet's fill and a transfer to it every 250 blocks, from the 35th on.
const EVERY: u64 = 250;
const FIRST: u64 = 35;
/// The token the transfers move.
const TOKEN: u64 = 13;
/// Blocks within which a fill in a final block alerts: three sweeps, ten seconds each, at two
/// seconds a block.
const THREE_SWEEPS: u64 = 15;

/// What the ledger committed for `holder`'s transfers of [`TOKEN`].
fn size(rig: &Rig, holder: Wallet) -> i64 {
    rig.book()
        .positions
        .get(&(holder, TokenId::from_be_bytes(word(TOKEN))))
        .map_or(0, |position| position.size.as_micros())
}

/// One virtual second, then waits until the chain task has checked at it and finished its jobs.
async fn second(rig: &mut Rig) {
    rig.tick().await;
    rig.settle().await;
}

/// A followed wallet, with S1 too when `trades`, runs live; then every log subscription is
/// refused, so each feed gap stays open and the wallet stays paused, and `blocks` blocks are
/// mined that no socket announces while HTTPS answers. Each fill alerts within three sweeps of
/// its block turning final, every transfer reaches the ledger in order and once, finality follows
/// the HTTPS `finalized` block, and the wallet is never marked stalled.
async fn sockets_stale_for(trades: bool, blocks: u64) {
    let followed = wallet(45);
    let parts: &[SourcePart] = if trades {
        &[SourcePart::TakerTrades, SourcePart::WalletActivity]
    } else {
        &[SourcePart::WalletActivity]
    };
    let mut rig = Rig::new(interest(parts, &[followed])).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.model().refuse_logs = true;
    for fake in [&rig.hot, &rig.standby] {
        fake.drop_connections();
    }
    let mut fills: Vec<(u64, Spec)> = Vec::new();
    let mut received = 0;
    for offset in 1..=blocks {
        let logs = if offset % EVERY == FIRST {
            let fill = Spec::fill(40_000 + offset, followed, Some(wallet(46)), 7, 2_000_000);
            let transfer = Spec::transfer(41_000 + offset, wallet(46), followed, TOKEN, offset);
            received += i64::try_from(offset).unwrap();
            vec![fill, transfer]
        } else {
            Vec::new()
        };
        let n = rig.model().mine(logs.clone());
        if let Some(fill) = logs.into_iter().next() {
            fills.push((n, fill));
        }
        second(&mut rig).await;
        second(&mut rig).await;
        let head = rig.model().head;
        for (at, fill) in &fills {
            if head == at + DEPTH + THREE_SWEEPS {
                assert_eq!(
                    rig.alerts(&fill.leg()),
                    1,
                    "the fill at {at}, final since {}, alerted within three sweeps: {:?}",
                    at + DEPTH,
                    rig.stats()
                );
            }
        }
    }
    let last = fills.last().map(|(at, _)| *at).unwrap();
    for _ in 0..THREE_SWEEPS {
        rig.model().mine(Vec::new());
        second(&mut rig).await;
        second(&mut rig).await;
    }
    let (cursor, finalized) = (rig.cursor(), rig.model().finalized());
    assert!(
        cursor >= last && cursor + 100 >= finalized,
        "finality follows the HTTPS finalized block: {cursor} for {finalized}"
    );
    for (at, fill) in &fills {
        assert_eq!(rig.alerts(&fill.leg()), 1, "the fill at {at}");
    }
    assert_eq!(size(&rig, followed), received, "sizes are exact");
    let book = rig.book();
    assert!(book.stalled.is_empty(), "stalled: {:?}", book.stalled);
    assert!(book.unordered.is_empty(), "{:?}", book.unordered);
    assert!(book.after_final.is_empty(), "{:?}", book.after_final);
    assert!(book.late_arrivals.is_empty(), "{:?}", book.late_arrivals);
    drop(book);
    // A head read over HTTPS never passes for one the sockets brought.
    let health = rig.health();
    let now = rig.clock.now();
    assert!(
        health
            .head_received_at
            .is_some_and(|at| now.saturating_duration_since(at) > HEADS_STALE_AFTER),
        "the health shows the sockets' head as stale: {health:?}"
    );
    let stats = rig.stats();
    let head = rig.model().head;
    if blocks > 400 {
        // Each taken past the last one by more than 400 blocks, as past a socket's.
        assert!(
            stats
                .head
                .is_some_and(|taken| taken > BlockNumber::new(head - 400 - THREE_SWEEPS)),
            "heads read over HTTPS far past the sockets' are taken: {stats:?} at head {head}"
        );
    }
}

/// 30 virtual minutes of a followed wallet's fills heard live while no socket brings a head, and
/// the store refuses fill rows, so finality is held: the sweeps read the head over HTTPS, so the
/// pending cap and the late floor judge against it, not against the sockets' last head. The
/// wallet is marked stalled once its pending state falls below the cap, and that state stays
/// bounded; once the store works again every fill is alerted once.
#[tokio::test]
async fn the_pending_cap_judges_against_the_head_read_over_https_while_the_sockets_bring_none() {
    let followed = wallet(14);
    let mut rig = Rig::new(following(&[followed])).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.faults().record_fills = true;
    let mut legs = Vec::new();
    for block in 0..900_u64 {
        let fill = Spec::fill(60_000 + block, followed, Some(wallet(15)), 12, 1_000_000);
        legs.push(fill.leg());
        rig.block_without_head(vec![fill]).await;
        let stats = rig.stats();
        assert!(stats.pending_blocks <= 402 + 300, "at {block}: {stats:?}");
        assert!(
            stats.retained_keys <= 2 * (402 + 300),
            "at {block}: {stats:?}"
        );
    }
    assert!(rig.book().stalled.contains(&followed));
    rig.faults().record_fills = false;
    rig.until("finality catches up", 120, |rig| {
        rig.stats().finality == super::pipeline_state::HEALTHY
    })
    .await;
    let unalerted: Vec<_> = legs.iter().filter(|key| rig.alerts(key) != 1).collect();
    assert!(
        unalerted.is_empty(),
        "{} fills not alerted once: {unalerted:?}",
        unalerted.len()
    );
}

/// Opus S2-only, 300 blocks.
#[tokio::test]
async fn a_paused_wallet_alone_is_drained_while_the_sockets_are_stale_300_blocks() {
    sockets_stale_for(false, 300).await;
}

/// Opus S2-only, 900 blocks: also past the 400 blocks after which the head read over HTTPS
/// raises the late floor.
#[tokio::test]
async fn a_paused_wallet_alone_is_drained_while_the_sockets_are_stale_900_blocks() {
    sockets_stale_for(false, 900).await;
}

/// B1 probe D with S1, 300 blocks.
#[tokio::test]
async fn a_paused_wallet_beside_s1_is_drained_while_the_sockets_are_stale_300_blocks() {
    sockets_stale_for(true, 300).await;
}

/// B1 probe D with S1, 900 blocks: without the drain, the held fill lapses past 400 blocks and
/// the wallet ends stalled.
#[tokio::test]
async fn a_paused_wallet_beside_s1_is_drained_while_the_sockets_are_stale_900_blocks() {
    sockets_stale_for(true, 900).await;
}
