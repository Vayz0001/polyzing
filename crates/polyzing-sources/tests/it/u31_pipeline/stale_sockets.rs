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

/// A transfer between two followed wallets, both paused while the sockets are stale: the drain
/// lifts both pauses before either is paused again, so the transfer goes, and finality passes
/// it.
#[tokio::test]
async fn a_transfer_between_two_paused_wallets_is_drained_while_the_sockets_are_stale() {
    let (sender, receiver) = (wallet(47), wallet(48));
    let mut rig = Rig::new(interest(&[SourcePart::WalletActivity], &[sender, receiver])).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.model().refuse_logs = true;
    for fake in [&rig.hot, &rig.standby] {
        fake.drop_connections();
    }
    let mut at = None;
    for offset in 1..=60_u64 {
        let logs = match offset {
            5 => vec![Spec::transfer(43_005, wallet(46), sender, TOKEN, 1_000)],
            10 => vec![Spec::transfer(43_010, sender, receiver, TOKEN, 500)],
            _ => Vec::new(),
        };
        let n = rig.model().mine(logs);
        if offset == 10 {
            at = Some(n);
        }
        second(&mut rig).await;
        second(&mut rig).await;
    }
    let at = at.unwrap();
    assert!(
        rig.cursor() >= at,
        "finality passes the transfer at {at}: {} for {}",
        rig.cursor(),
        rig.model().finalized()
    );
    assert_eq!(size(&rig, sender), 500, "the transfers reached the ledger");
    assert_eq!(size(&rig, receiver), 500, "the transfer reached the ledger");
    let book = rig.book();
    assert!(book.stalled.is_empty(), "stalled: {:?}", book.stalled);
    assert!(book.unordered.is_empty(), "{:?}", book.unordered);
    assert!(book.after_final.is_empty(), "{:?}", book.after_final);
}

/// The sockets bring no head and `finalized` stands still at the cursor while the chain goes on:
/// no sweep finds anything new final, yet each reads the head first, so it is taken once it is
/// more than 400 blocks past the sockets' last one.
#[tokio::test]
async fn the_head_is_read_while_finalized_stands_at_the_cursor() {
    let followed = wallet(49);
    let mut rig = Rig::new(following(&[followed])).await;
    let shown = caught_up_then_stale(&mut rig).await;
    for _ in 0..450 {
        {
            let mut model = rig.model();
            model.finalized_lag += 1;
            model.mine(Vec::new());
        }
        second(&mut rig).await;
        second(&mut rig).await;
    }
    let finalized = rig.model().finalized();
    assert_eq!(
        rig.cursor(),
        finalized,
        "precondition: nothing new is final"
    );
    let stats = rig.stats();
    assert!(
        stats.head.is_some_and(|head| head.get() > shown + 400),
        "the head read over HTTPS far past the sockets' {shown} is taken: {stats:?} at {}",
        rig.model().head
    );
}

/// The heads a sweep reads over HTTPS while the sockets are stale count for the sweeps' order
/// even within 400 blocks of the sockets' last head: finality over 400 blocks behind the head
/// read sends the sweeps to the standby first, while the lag shown still counts from the
/// sockets' head and `finalized`.
#[tokio::test]
async fn the_sweeps_ask_the_standby_first_once_finality_lags_far_behind_the_head_read_over_https() {
    let followed = wallet(50);
    let mut rig = Rig::new(following(&[followed])).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.until_quiet("finality reaches finalized", 60, |rig| {
        rig.cursor() == rig.model().finalized()
    })
    .await;
    for _ in 0..200 {
        rig.model().finalized_lag += 1;
        rig.block(Vec::new()).await;
    }
    rig.model().refuse_logs = true;
    for fake in [&rig.hot, &rig.standby] {
        fake.drop_connections();
    }
    for _ in 0..300 {
        {
            let mut model = rig.model();
            model.finalized_lag += 1;
            model.mine(Vec::new());
        }
        second(&mut rig).await;
        second(&mut rig).await;
    }
    let (hot_from, standby_from) = (rig.hot.calls().len(), rig.standby.calls().len());
    for _ in 0..30 {
        {
            let mut model = rig.model();
            model.finalized_lag += 1;
            model.mine(Vec::new());
        }
        second(&mut rig).await;
        second(&mut rig).await;
    }
    let finalized_reads = |calls: &[polyzing_testkit::fake_rpc::RpcCall]| {
        calls
            .iter()
            .filter(|call| call.method == "eth_getBlockByNumber" && call.params[0] == "finalized")
            .count()
    };
    let (hot, standby) = (
        finalized_reads(&rig.hot.calls()[hot_from..]),
        finalized_reads(&rig.standby.calls()[standby_from..]),
    );
    assert!(
        standby > 0 && hot == 0,
        "the sweeps ask the standby first: hot {hot}, standby {standby}; {:?}",
        rig.stats()
    );
    let stats = rig.stats();
    assert!(
        stats.finality_lag_blocks.is_some_and(|lag| lag < 400),
        "the lag counts from the sockets' head and finalized: {stats:?}"
    );
}

/// Starts the rig live, waits until finality reached `finalized`, then refuses every log
/// subscription and closes the sockets, so no head comes. Returns the last head they brought.
async fn caught_up_then_stale(rig: &mut Rig) -> u64 {
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.until_quiet("finality reaches finalized", 60, |rig| {
        rig.cursor() == rig.model().finalized()
    })
    .await;
    rig.model().refuse_logs = true;
    for fake in [&rig.hot, &rig.standby] {
        fake.drop_connections();
    }
    rig.stats().head.map_or(0, |head| head.get())
}

/// A drained wallet whose feed gap is still open, its backfill failing, gets a live transfer
/// above one that no sweep or backfill delivered yet: the drain paused it again, so the transfer
/// waits, and the ledger takes the pair's transfers in block order.
#[tokio::test]
async fn a_drained_wallet_is_paused_again_until_its_backfill_delivers() {
    let followed = wallet(45);
    let token = TokenId::from_be_bytes(word(TOKEN));
    let mut rig = Rig::new(interest(&[SourcePart::WalletActivity], &[followed])).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.model().refuse_logs = true;
    for fake in [&rig.hot, &rig.standby] {
        fake.drop_connections();
    }
    for offset in 1..=60_u64 {
        let logs = if offset == 10 {
            vec![Spec::transfer(
                41_000 + offset,
                wallet(46),
                followed,
                TOKEN,
                1_000,
            )]
        } else {
            Vec::new()
        };
        rig.block_with(logs, false).await;
    }
    rig.model().fail_backfill_of = Some(followed);
    rig.block_with(
        vec![Spec::transfer(42_001, wallet(46), followed, TOKEN, 7)],
        false,
    )
    .await;
    rig.model().refuse_logs = false;
    let mut live = false;
    for _ in 0..180 {
        live = [&rig.hot, &rig.standby].iter().any(|fake| {
            fake.subscriptions()
                .iter()
                .filter(|params| super::is_logs(params) && !super::is_trades(params))
                .count()
                >= 3
        });
        if live {
            break;
        }
        second(&mut rig).await;
    }
    assert!(
        live,
        "precondition: the wallet's subscriptions are live again"
    );
    for _ in 0..3 {
        second(&mut rig).await;
    }
    let last = rig
        .block(vec![Spec::transfer(42_002, followed, wallet(47), TOKEN, 3)])
        .await;
    rig.model().fail_backfill_of = None;
    rig.until("finality passes the last transfer", 200, |rig| {
        rig.cursor() >= last
    })
    .await;
    let trace = rig
        .book()
        .pair_trace
        .get(&(followed, token))
        .cloned()
        .unwrap_or_default();
    let mut sorted = trace.clone();
    sorted.sort_by_key(|(block, index, _)| (*block, *index));
    assert_eq!(trace, sorted, "the pair's transfers in block order");
    assert_eq!(size(&rig, followed), 1_000 + 7 - 3, "sizes are exact");
}

/// GPT's trace: a followed wallet's fill no socket brought lies in the first range a sweep
/// delivers, while a later fill of it, heard live on another token, went out already and lies
/// past that range; then the wallet's gap opens: what the sweep delivered goes out, the pause
/// holding back only what lies past it, and finality goes on.
#[tokio::test]
async fn a_paused_wallet_s_checked_blocks_go_out_whatever_it_had_past_them() {
    let followed = wallet(55);
    let mut rig = Rig::new(following(&[followed])).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.until_quiet("finality reaches finalized", 60, |rig| {
        rig.cursor() == rig.model().finalized()
    })
    .await;
    let c = rig.cursor();
    rig.model().fail_sweeps = true;
    let mut unheard = None;
    let mut heard = None;
    while rig.model().head < c + 320 {
        let next = rig.model().head + 1;
        if next == c + 5 {
            let fill = Spec::fill(45_005, followed, Some(wallet(56)), 7, 2_000_000);
            rig.block_with(vec![fill.clone()], false).await;
            unheard = Some(fill);
        } else if next == c + 315 {
            let fill = Spec::fill(45_315, followed, Some(wallet(56)), 8, 1_000_000);
            rig.block(vec![fill.clone()]).await;
            heard = Some(fill);
        } else {
            rig.block(Vec::new()).await;
        }
    }
    let (unheard, heard) = (unheard.unwrap(), heard.unwrap());
    assert_eq!(rig.alerts(&heard.leg()), 1, "precondition: heard live");
    assert_eq!(rig.alerts(&unheard.leg()), 0, "precondition: not heard");
    assert_eq!(rig.cursor(), c, "precondition: no sweep went through");
    rig.model().refuse_logs = true;
    for fake in [&rig.hot, &rig.standby] {
        fake.drop_connections();
    }
    rig.model().fail_sweeps = false;
    for _ in 0..120 {
        second(&mut rig).await;
    }
    assert!(
        rig.cursor() >= c + 5,
        "finality passes the fill at {}: {}",
        c + 5,
        rig.cursor()
    );
    assert_eq!(rig.alerts(&unheard.leg()), 1, "the fill the sweep found");
    assert_eq!(rig.alerts(&heard.leg()), 1, "the fill heard live");
    let book = rig.book();
    assert!(book.unordered.is_empty(), "{:?}", book.unordered);
    assert!(book.after_final.is_empty(), "{:?}", book.after_final);
}
