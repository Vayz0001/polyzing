//! U31 (milestone 2): restarts and crashes: replay from the cursor, kill -9 during a backfill, a
//! reorg while down, a long outage, and a wallet added while a sweep is out.
//!
//! Every restart opens SQLite again from disk (see the rig's docs); the positions the ledger
//! restarts from are the rows the finality steps carried, as the durability of non-empty
//! position rows is U33's gate.
#![cfg(test)]

use std::collections::BTreeMap;

use polyzing_core::clock::Clock as _;
use polyzing_core::ids::{BlockHash, BlockNumber, TokenId, Wallet};
use polyzing_core::rules::interest::{SourceInterest, SourcePart};
use polyzing_core::seams::{ChainFilter, PositionState, UnknownReason};
use polyzing_sources::chain::finality::PENDING_CAP_BLOCKS;
use polyzing_sources::chain::sequencer::LogKey;
use polyzing_store::chain::{Fill, FillState, GapReason};
use polyzing_testkit::fake_rpc::FakeRpc;

use crate::u31_pipeline::{
    DEPTH, Down, Moved, PATIENCE, Rig, Spec, asked_header, eventually, following, interest,
    is_heads, is_logs, matches, ranges_of, trades, wallet,
};

fn token(n: u64) -> TokenId {
    let mut word = [0; 32];
    word[24..].copy_from_slice(&n.to_be_bytes());
    TokenId::from_be_bytes(word)
}

fn size(rig: &Rig, holder: polyzing_core::ids::Wallet, token_id: u64) -> i64 {
    rig.book()
        .positions
        .get(&(holder, token(token_id)))
        .map_or(0, |position| position.size.as_micros())
}

async fn covered_from(rig: &Rig, filter: ChainFilter) -> Option<BlockNumber> {
    rig.covered_from(filter).await
}

#[tokio::test]
async fn a_restart_replays_from_the_cursor_with_no_new_alerts() {
    let followed = wallet(20);
    let mut rig = Rig::new(interest(
        &[SourcePart::TakerTrades, SourcePart::WalletActivity],
        &[followed],
    ))
    .await;
    rig.start_live().await;
    let mut fills = Vec::new();
    for tx in 200_u64..206 {
        let fill = if tx.is_multiple_of(2) {
            Spec::fill(tx, wallet(21), None, 7, 2_000_000)
        } else {
            Spec::fill(tx, followed, Some(wallet(22)), 7, 2_000_000)
        };
        fills.push(fill.clone());
        rig.block(vec![fill]).await;
    }
    let last = rig.block(Vec::new()).await;
    assert!(fills.iter().all(|fill| rig.alerts(&fill.leg()) == 1));
    rig.stop().await;
    let cursor = rig.cursor();
    assert!(cursor < last, "some blocks are still pending at the stop");
    let alerts = rig.book().alerts.clone();
    rig.down(vec![Vec::new(); 5]);

    let restarted = rig.clock.now();
    rig.start_live().await;
    rig.until("finality catches up", 30, |rig| rig.cursor() >= last)
        .await;
    assert_eq!(rig.book().alerts, alerts, "a replay alerts nothing new");
    assert!(
        fills
            .iter()
            .all(|fill| rig.book().finals.contains(&fill.leg()))
    );
    let replayed = rig
        .hot
        .calls()
        .iter()
        .chain(rig.standby.calls().iter())
        .any(|call| {
            call.at >= restarted
                && call.method == "eth_getLogs"
                && call.params[0]["fromBlock"] == format!("{:#x}", cursor + 1)
        });
    assert!(replayed, "the sweep starts after the cursor");
}

#[tokio::test]
async fn a_restart_replays_a_revised_leg_at_a_revision_the_engine_takes() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    // Two fills of one taker leg: S1 releases each at once, so the second makes revision 1.
    let first = Spec::fill(700, wallet(70), None, 7, 2_000_000);
    let second = Spec::fill(700, wallet(70), None, 7, 4_000_000);
    let n = rig.block(vec![first.clone(), second]).await;
    let leg = first.leg();
    assert_eq!(rig.book().revisions.get(&leg), Some(&1));
    assert_eq!(rig.alerts(&leg), 1);
    rig.kill().await;
    assert!(rig.cursor() < n, "the leg is still pending");

    rig.start_live().await;
    rig.until("finality passes the leg", 30, |rig| rig.cursor() >= n)
        .await;
    assert!(rig.book().stale.is_empty(), "{:?}", rig.book().stale);
    assert!(
        rig.book().finals.contains(&leg),
        "the replay confirms it final"
    );
    assert_eq!(rig.alerts(&leg), 1);
}

#[tokio::test]
async fn a_recorded_fill_only_another_provider_returns_is_confirmed_and_reaches_the_ledger() {
    let followed = wallet(71);
    let mut rig = Rig::new(following(&[followed])).await;
    rig.start_live().await;
    let fill = Spec::fill(710, followed, Some(wallet(72)), 7, 2_000_000);
    let n = rig.block(vec![fill.clone()]).await;
    // The wallet's group closes on the next head.
    rig.block(Vec::new()).await;
    assert_eq!(rig.alerts(&fill.leg()), 1);
    rig.kill().await;
    assert!(rig.cursor() < n, "the fill is still pending");

    // After the restart the hot provider's backfill and sweep leave the fill out; the standby,
    // asked for its block again, has it.
    rig.model().hot_omit.insert(710);
    rig.book().ledger_legs.clear();
    rig.start_live().await;
    rig.until("finality passes the fill", 30, |rig| rig.cursor() >= n)
        .await;
    assert!(rig.book().finals.contains(&fill.leg()), "confirmed final");
    assert!(
        rig.book().ledger_legs.contains(&fill.leg()),
        "the ledger gets it before the step"
    );
    assert_eq!(rig.stats().sweep_missing_total, 0);
    assert_eq!(rig.retractions(&fill.leg()), 0);
    assert!(rig.book().stale.is_empty(), "{:?}", rig.book().stale);
}

#[tokio::test]
async fn overlapping_wallet_recovery_is_ordered_counts_each_transfer_once_and_is_exact() {
    // 110 wallets make two chunks: the first and the last are in different ones, so a transfer
    // between them matches two transfer subscriptions.
    let wallets: Vec<_> = (1..=110).map(wallet).collect();
    let (a, b) = (wallets[0], wallets[109]);
    let outside = wallet(200);
    let mut rig = Rig::new(following(&wallets)).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.kill().await;

    // 500 blocks while down: transfers between the two below the sequencer's 400-block floor at
    // the restart, then fills and transfers interleaved in the range only the sweep delivers
    // (below the restart backfill's 200 blocks) and in the backfill's own range.
    let mut expected: BTreeMap<_, i64> = BTreeMap::new();
    let mut tx = 800;
    let blocks: Vec<Vec<Spec>> = (1..=500_u64)
        .map(|offset| {
            tx += 3;
            let amount = 1_000 + offset;
            let signed = i64::try_from(amount).unwrap();
            match offset {
                1 => {
                    *expected.entry(a).or_default() += 1_000_000;
                    vec![Spec::transfer(tx, outside, a, 14, 1_000_000)]
                }
                1..=40 if offset.is_multiple_of(4) => {
                    *expected.entry(a).or_default() -= signed;
                    *expected.entry(b).or_default() += signed;
                    vec![Spec::transfer(tx, a, b, 14, amount)]
                }
                150 | 170 | 400 | 420 => {
                    *expected.entry(a).or_default() += signed;
                    vec![
                        Spec::transfer(tx, outside, a, 14, amount),
                        Spec::fill(tx + 1, a, Some(outside), 14, 2_000_000),
                    ]
                }
                160 | 410 => vec![Spec::fill(tx + 1, a, Some(outside), 14, 2_000_000)],
                _ => Vec::new(),
            }
        })
        .collect();
    rig.down(blocks);
    let last = rig.model().head;

    rig.start_live().await;
    rig.until("finality catches up", 60, |rig| rig.cursor() >= last)
        .await;
    for (holder, size_of) in &expected {
        assert_eq!(size(&rig, *holder, 14), *size_of, "exact for {holder:?}");
    }
    assert!(
        rig.book().unordered.is_empty(),
        "{:?}",
        rig.book().unordered
    );
    assert!(
        rig.book().after_final.is_empty(),
        "{:?}",
        rig.book().after_final
    );
}

#[tokio::test]
async fn a_crash_between_two_batches_of_a_range_leaves_cursor_and_positions_consistent() {
    let followed = wallet(23);
    let mut rig = Rig::new(following(&[followed])).await;
    // The engine takes the facts of every range but only one finality step: the crash falls
    // between a range's facts and its step.
    rig.start_with(Some(1)).await;
    rig.until("the chain task subscribes", 20, Rig::subscribed_logs)
        .await;
    let mut tx = 300;
    let mut minted = Vec::new();
    while !rig.task_ended() {
        tx += 1;
        let amount = tx * 1_000;
        // The engine stops after one finality step and the task ends, maybe in this block.
        let n = rig
            .block_or_end(vec![Spec::transfer(tx, wallet(24), followed, 11, amount)])
            .await;
        minted.push((n, i64::try_from(amount).unwrap()));
        assert!(tx < 400, "the engine never stopped");
    }
    rig.ended().await;
    let first = rig.cursor();
    let at_first: i64 = minted
        .iter()
        .filter(|(n, _)| *n <= first)
        .map(|(_, amount)| amount)
        .sum();
    assert_eq!(
        size(&rig, followed, 11),
        at_first,
        "positions match the cursor after the crash"
    );
    let last = minted.last().unwrap().0;

    rig.start_live().await;
    rig.until("finality passes every transfer", 30, |rig| {
        rig.cursor() >= last
    })
    .await;
    let total: i64 = minted.iter().map(|(_, amount)| amount).sum();
    assert_eq!(size(&rig, followed, 11), total, "as an uninterrupted run");
}

#[tokio::test]
async fn kill_during_a_new_wallets_backfill_with_a_sweep_between_alerts_each_held_fact_once() {
    let kept = wallet(30);
    let added = wallet(31);
    let mut rig = Rig::new(following(&[kept])).await;
    rig.start_live().await;
    rig.model().fail_backfill_of = Some(added);
    rig.set_interest(following(&[kept, added]));
    rig.until("the new wallet is covered", 10, |rig| {
        rig.stats().subscriptions == 3
    })
    .await;
    let cursor_at_add = rig.cursor();
    let mut fills = Vec::new();
    let mut received = 0;
    for tx in (400..416).step_by(2) {
        let fill = Spec::fill(tx, added, Some(wallet(32)), 12, 2_000_000);
        fills.push(fill.clone());
        received += i64::try_from(tx).unwrap() * 1_000;
        let transfer = Spec::transfer(tx + 1, wallet(32), added, 12, tx * 1_000);
        rig.block(vec![fill, transfer]).await;
    }
    assert!(
        rig.cursor() > cursor_at_add,
        "a sweep ran while the backfill failed"
    );
    assert!(
        fills.iter().all(|fill| rig.alerts(&fill.leg()) == 0),
        "held while the backfill runs"
    );
    rig.kill().await;

    rig.model().fail_backfill_of = None;
    rig.start_live().await;
    let last = rig.model().head;
    rig.until("finality passes the wallet's blocks", 30, |rig| {
        rig.cursor() >= last
    })
    .await;
    for fill in &fills {
        assert_eq!(rig.alerts(&fill.leg()), 1, "{fill:?}");
    }
    assert_eq!(size(&rig, added, 12), received, "sizes are exact");
}

#[tokio::test]
async fn a_reorg_while_down_without_a_removed_notification_retracts_after_restart() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    let fill = Spec::fill(500, wallet(40), None, 7, 2_000_000);
    let n = rig.block(vec![fill.clone()]).await;
    assert_eq!(rig.alerts(&fill.leg()), 1);
    rig.kill().await;
    assert!(rig.cursor() < n, "the alert is still pending");

    rig.model().reorg(n, &[500]);
    rig.down(vec![Vec::new(); 3]);
    rig.start_live().await;
    rig.until("finality passes the reorged block", 30, |rig| {
        rig.cursor() >= n
    })
    .await;
    assert_eq!(rig.retractions(&fill.leg()), 1);
}

#[tokio::test]
async fn a_followed_leg_reorged_while_down_is_no_stored_fill_after_restart() {
    let followed = wallet(41);
    let mut rig = Rig::new(following(&[followed])).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    let fill = Spec::fill(501, followed, Some(wallet(42)), 7, 2_000_000);
    let n = rig.block(vec![fill.clone()]).await;
    // The block's group closes on the next head.
    rig.block(Vec::new()).await;
    assert_eq!(rig.alerts(&fill.leg()), 1);
    assert_eq!(rig.stored_fills(followed).await.len(), 1);
    rig.kill().await;
    assert!(rig.cursor() < n, "the leg is still pending");

    rig.model().reorg(n, &[501]);
    rig.down(vec![Vec::new(); 3]);
    rig.start_live().await;
    rig.until("finality passes the reorged block", 30, |rig| {
        rig.cursor() >= n
    })
    .await;
    assert_eq!(rig.retractions(&fill.leg()), 1);
    assert_eq!(rig.stored_fills(followed).await, Vec::new());
}

#[tokio::test]
async fn a_three_hour_outage_backfills_s1_for_an_hour_and_records_a_gap_while_s2_is_complete() {
    let followed = wallet(41);
    let mut rig = Rig::new(interest(
        &[SourcePart::TakerTrades, SourcePart::WalletActivity],
        &[followed],
    ))
    .await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.kill().await;
    let cursor = rig.cursor();
    let start = rig.model().head;

    // Three hours of blocks: a taker trade every 100 blocks, the wallet's fill between them.
    let mut taker = Vec::new();
    let mut wallet_fills = Vec::new();
    let blocks: Vec<Vec<Spec>> = (1..=5_400_u64)
        .map(|offset| {
            let n = start + offset;
            if offset.is_multiple_of(100) {
                let fill = Spec::fill(10_000 + offset, wallet(42), None, 7, 2_000_000);
                taker.push((n, fill.clone()));
                vec![fill]
            } else if offset % 100 == 50 {
                let fill = Spec::fill(10_000 + offset, followed, Some(wallet(43)), 7, 2_000_000);
                wallet_fills.push(fill.clone());
                vec![fill]
            } else {
                Vec::new()
            }
        })
        .collect();
    rig.down(blocks);

    rig.start_live().await;
    let last = start + 5_400;
    rig.until("finality catches up", 60, |rig| rig.cursor() >= last)
        .await;
    let gaps = rig.gap_reasons().await;
    let capped: Vec<_> = gaps
        .iter()
        .filter(|(reason, ..)| *reason == GapReason::BackfillCap)
        .collect();
    assert_eq!(capped.len(), 1, "{gaps:?}");
    let (_, from, through) = *capped[0];
    assert_eq!(from, cursor + 1);
    assert!(
        (last - 1_801..=last - 1_780).contains(&through),
        "an hour back from the head at the restart: {through} for {last}"
    );
    for (n, fill) in &taker {
        let expected = u32::from(*n > through);
        assert_eq!(
            rig.alerts(&fill.leg()),
            expected,
            "S1 at {n}, gap through {through}"
        );
    }
    assert!(
        wallet_fills.iter().all(|fill| rig.alerts(&fill.leg()) == 1),
        "S2 is complete"
    );
    let covered = covered_from(&rig, ChainFilter::Trades).await.unwrap();
    assert_eq!(covered.get(), through + 1);
}

/// How the providers come back after an in-process outage.
#[derive(Clone, Copy, Debug)]
enum Recovery {
    /// Both at once.
    Together,
    /// The hot provider first: its heads come before it takes any log subscription, and a sweep
    /// runs in between.
    HotFirst,
    /// The standby first, taking the feed over while the hot provider stays down; the hot one
    /// then comes back and takes the feed back.
    StandbyFirst,
    /// The standby alone: the hot provider never comes back.
    StandbyOnly,
    /// The hot provider first, carrying every subscription before its socket brings any head,
    /// while sweeps run, reading the head over HTTPS.
    LiveAtAStaleHead,
}

/// Whether `fake` carries the heads and every log subscription the chain task wants.
fn carries_all(rig: &Rig, fake: &FakeRpc) -> bool {
    let live = fake.subscriptions();
    live.iter().any(is_heads)
        && live.iter().filter(|params| is_logs(params)).count() >= rig.stats().subscriptions
}

/// Brings the providers back after [`Rig::outage`] as `recovery` says.
async fn recover(rig: &mut Rig, recovery: Recovery) {
    match recovery {
        Recovery::Together => {}
        Recovery::HotFirst => {
            {
                let mut model = rig.model();
                model.down = Down::Standby;
                model.refuse_logs = true;
            }
            rig.until("the hot provider's heads are read", 60, |rig| {
                rig.hot.subscriptions().iter().any(is_heads)
                    && rig.stats().head == Some(BlockNumber::new(rig.model().head))
            })
            .await;
            for _ in 0..6 {
                rig.block(Vec::new()).await;
            }
            rig.model().refuse_logs = false;
            rig.until("the hot provider carries the feed", 60, |rig| {
                carries_all(rig, &rig.hot)
            })
            .await;
            rig.model().down = Down::Neither;
        }
        Recovery::StandbyFirst | Recovery::StandbyOnly => {
            rig.model().down = Down::Hot;
            rig.until("the standby carries the feed", 60, |rig| {
                carries_all(rig, &rig.standby)
            })
            .await;
            if matches!(recovery, Recovery::StandbyFirst) {
                for _ in 0..6 {
                    rig.block(Vec::new()).await;
                }
                rig.model().down = Down::Neither;
                rig.until("the hot provider carries the feed again", 60, |rig| {
                    carries_all(rig, &rig.hot) && !rig.standby.subscriptions().iter().any(is_logs)
                })
                .await;
            }
        }
        Recovery::LiveAtAStaleHead => {
            rig.model().down = Down::Standby;
            rig.until_quiet("the hot provider carries the feed", 60, |rig| {
                carries_all(rig, &rig.hot)
            })
            .await;
            for _ in 0..22 {
                rig.second().await;
            }
            // No socket sent a head: only a sweep's HTTPS read tells the chain task where it is.
            assert_eq!(
                rig.stats().head,
                Some(BlockNumber::new(rig.model().head)),
                "the sweeps read the head"
            );
            rig.model().down = Down::Neither;
        }
    }
}

/// Three hours of blocks while both providers are down, with the chain task running; they come
/// back as `recovery` says. S1 is capped once, at an hour below a head from after the outage, and
/// S2 is complete and exact.
async fn a_three_hour_outage_in_process(recovery: Recovery) {
    let followed = wallet(45);
    let mut rig = Rig::new(interest(
        &[SourcePart::TakerTrades, SourcePart::WalletActivity],
        &[followed],
    ))
    .await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    let start = rig.model().head;

    // Three hours: a taker trade every 100 blocks, the wallet's fill and a transfer to it between.
    let mut taker = Vec::new();
    let mut wallet_fills = Vec::new();
    let mut received = 0;
    let blocks: Vec<Vec<Spec>> = (1..=5_400_u64)
        .map(|offset| {
            let n = start + offset;
            if offset.is_multiple_of(100) {
                let fill = Spec::fill(20_000 + offset, wallet(46), None, 7, 2_000_000);
                taker.push((n, fill.clone()));
                vec![fill]
            } else if offset % 100 == 50 {
                let fill = Spec::fill(20_000 + offset, followed, Some(wallet(47)), 7, 2_000_000);
                wallet_fills.push(fill.clone());
                received += i64::try_from(offset).unwrap();
                let transfer = Spec::transfer(30_000 + offset, wallet(47), followed, 13, offset);
                vec![fill, transfer]
            } else {
                Vec::new()
            }
        })
        .collect();
    rig.outage(blocks).await;
    let cursor = rig.cursor();
    assert!(
        cursor <= start,
        "no sweep ran while the providers were down"
    );
    recover(&mut rig, recovery).await;

    let last = start + 5_400;
    rig.until("finality catches up", 120, |rig| rig.cursor() >= last)
        .await;
    let gaps = rig.gap_reasons().await;
    let capped: Vec<_> = gaps
        .iter()
        .filter(|(reason, ..)| *reason == GapReason::BackfillCap)
        .collect();
    assert_eq!(capped.len(), 1, "{gaps:?}");
    let (_, from, through) = *capped[0];
    assert_eq!(from, cursor + 1);
    assert!(
        (last - 1_801..=last - 1_780).contains(&through),
        "an hour back from the head S1 came back at: {through} for {last}"
    );
    for (n, fill) in &taker {
        let expected = u32::from(*n > through);
        assert_eq!(
            rig.alerts(&fill.leg()),
            expected,
            "S1 at {n}, gap through {through}"
        );
    }
    assert!(
        wallet_fills.iter().all(|fill| rig.alerts(&fill.leg()) == 1),
        "S2 is complete"
    );
    assert_eq!(size(&rig, followed, 13), received, "sizes are exact");
    assert!(
        rig.book().after_final.is_empty(),
        "{:?}",
        rig.book().after_final
    );
    let covered = covered_from(&rig, ChainFilter::Trades).await.unwrap();
    assert_eq!(covered.get(), through + 1);
}

#[tokio::test]
async fn a_three_hour_outage_in_process_caps_s1_at_an_hour_and_keeps_s2_complete_and_exact() {
    a_three_hour_outage_in_process(Recovery::Together).await;
}

#[tokio::test]
async fn an_outage_the_hot_provider_recovers_from_first_caps_s1_once() {
    a_three_hour_outage_in_process(Recovery::HotFirst).await;
}

#[tokio::test]
async fn an_outage_the_standby_recovers_from_first_caps_s1_once_also_across_the_fail_back() {
    a_three_hour_outage_in_process(Recovery::StandbyFirst).await;
}

#[tokio::test]
async fn an_outage_the_hot_provider_never_recovers_from_caps_s1_once() {
    a_three_hour_outage_in_process(Recovery::StandbyOnly).await;
}

#[tokio::test]
async fn an_outage_whose_s1_is_live_again_before_any_new_head_caps_s1_once_at_a_new_head() {
    a_three_hour_outage_in_process(Recovery::LiveAtAStaleHead).await;
}

/// U31i: three hours of blocks while both providers are down, with only a followed wallet's
/// filters running; the hot provider comes back first, carrying every subscription before its
/// socket brings any head, while the sweeps run. No S1 gap makes the sweeps read the head, yet the
/// sockets' head is three hours old: the sweeps read it over HTTPS all the same, so what they
/// deliver from that far back is late, as it is once the sockets' heads come. S2 is complete and
/// exact, and the wallet is not stalled.
#[tokio::test]
async fn an_outage_whose_wallet_is_live_again_before_any_new_head_keeps_s2_complete_and_exact() {
    let followed = wallet(45);
    let mut rig = Rig::new(following(&[followed])).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    let start = rig.model().head;
    let mut wallet_fills = Vec::new();
    let mut received = 0;
    let blocks: Vec<Vec<Spec>> = (1..=5_400_u64)
        .map(|offset| {
            if offset % 100 == 50 {
                let fill = Spec::fill(20_000 + offset, followed, Some(wallet(47)), 7, 2_000_000);
                wallet_fills.push(fill.clone());
                received += i64::try_from(offset).unwrap();
                let transfer = Spec::transfer(30_000 + offset, wallet(47), followed, 13, offset);
                vec![fill, transfer]
            } else {
                Vec::new()
            }
        })
        .collect();
    rig.outage(blocks).await;
    rig.model().down = Down::Standby;
    rig.until_quiet("the hot provider carries the feed", 60, |rig| {
        carries_all(rig, &rig.hot)
    })
    .await;
    for _ in 0..22 {
        rig.second().await;
    }
    // No socket sent a head: only a sweep's HTTPS read tells the chain task where it is.
    assert_eq!(
        rig.stats().head,
        Some(BlockNumber::new(rig.model().head)),
        "the sweeps read the head"
    );
    rig.model().down = Down::Neither;
    let last = start + 5_400;
    rig.until("finality catches up", 120, |rig| rig.cursor() >= last)
        .await;
    assert!(
        wallet_fills.iter().all(|fill| rig.alerts(&fill.leg()) == 1),
        "S2 is complete"
    );
    assert_eq!(size(&rig, followed, 13), received, "sizes are exact");
    let book = rig.book();
    assert!(book.stalled.is_empty(), "stalled: {:?}", book.stalled);
    assert!(book.after_final.is_empty(), "{:?}", book.after_final);
}

/// The one S1 cap row: its first and last block.
async fn the_one_cap(rig: &Rig) -> (u64, u64) {
    let gaps = rig.gap_reasons().await;
    let capped: Vec<_> = gaps
        .iter()
        .filter(|(reason, ..)| *reason == GapReason::BackfillCap)
        .collect();
    assert_eq!(capped.len(), 1, "{gaps:?}");
    (capped[0].1, capped[0].2)
}

/// S1 is refused live while every sweep fails for two hours, with fresh heads all along: the
/// first sweep that succeeds caps S1 once, at an hour below the head, and no older S1 trade
/// alerts.
#[tokio::test]
async fn two_hours_of_failing_sweeps_while_s1_is_refused_cap_s1_once() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    {
        let mut model = rig.model();
        model.refuse_logs = true;
        model.fail_sweeps = true;
    }
    for fake in [&rig.hot, &rig.standby] {
        fake.drop_connections();
    }
    let mut taker = Vec::new();
    for offset in 1..=3_600_u64 {
        if offset.is_multiple_of(100) {
            let fill = Spec::fill(40_000 + offset, wallet(46), None, 7, 2_000_000);
            let n = rig.block(vec![fill.clone()]).await;
            taker.push((n, fill));
        } else {
            rig.block(Vec::new()).await;
        }
    }
    let cursor = rig.cursor();
    let last = rig.model().head;
    assert!(cursor + 3_000 < last, "the sweeps failed all along");
    {
        let mut model = rig.model();
        model.refuse_logs = false;
        model.fail_sweeps = false;
    }
    rig.until("finality catches up", 600, |rig| rig.cursor() >= last)
        .await;
    let (from, through) = the_one_cap(&rig).await;
    assert_eq!(from, cursor + 1);
    assert!(
        (last - 1_801..=last - 1_780).contains(&through),
        "an hour back from the head the sweeps came back at: {through} for {last}"
    );
    for (n, fill) in &taker {
        assert_eq!(
            rig.alerts(&fill.leg()),
            u32::from(*n > through),
            "S1 at {n}, gap through {through}"
        );
    }
}

/// S1 refused live, and finality held below a fill the store refuses, for two hours while every
/// sweep's first phase succeeds. Once both clear, no S1 trade more than an hour behind the head
/// alerts for the first time: a sweep that read a head judged only what S1 it delivered.
#[tokio::test]
async fn a_cursor_held_two_hours_while_s1_is_refused_keeps_s1_capped() {
    let followed = wallet(45);
    let mut rig = Rig::new(interest(
        &[SourcePart::TakerTrades, SourcePart::WalletActivity],
        &[followed],
    ))
    .await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.model().refuse_trades = true;
    for fake in [&rig.hot, &rig.standby] {
        fake.drop_connections();
    }
    rig.faults().record_fills = true;
    let fill = Spec::fill(90_000, followed, Some(wallet(63)), 7, 2_000_000);
    rig.block(vec![fill]).await;
    let mut taker = Vec::new();
    for offset in 1..=3_600_u64 {
        if offset.is_multiple_of(100) {
            let trade = Spec::fill(90_000 + offset, wallet(46), None, 7, 2_000_000);
            let n = rig.block(vec![trade.clone()]).await;
            taker.push((n, trade));
        } else {
            rig.block(Vec::new()).await;
        }
    }
    let cursor = rig.cursor();
    let last = rig.model().head;
    assert!(
        cursor + 3_000 < last,
        "precondition: finality was held all along"
    );
    let early: Vec<u64> = taker
        .iter()
        .filter(|(_, trade)| rig.alerts(&trade.leg()) > 0)
        .map(|(n, _)| *n)
        .collect();
    rig.faults().record_fills = false;
    rig.model().refuse_trades = false;
    rig.until("finality catches up", 600, |rig| rig.cursor() >= last)
        .await;
    let stale: Vec<u64> = taker
        .iter()
        .filter(|(n, trade)| {
            !early.contains(n) && *n + 1_800 < last && rig.alerts(&trade.leg()) > 0
        })
        .map(|(n, _)| *n)
        .collect();
    assert!(
        stale.is_empty(),
        "S1 trades more than an hour old first alerted after the hold: {stale:?}; gaps {:?}",
        rig.gap_reasons().await
    );
}

/// After a three-hour outage both providers refuse S1 `eth_getLogs` from more than an hour below
/// the head (-32005), history the cap leaves out anyway. Finality still catches up, and S1 is
/// capped once: no sweep asks S1 for what its cap leaves out.
#[tokio::test]
async fn providers_refusing_s1_below_the_cap_floor_stall_nothing() {
    let followed = wallet(45);
    let mut rig = Rig::new(interest(
        &[SourcePart::TakerTrades, SourcePart::WalletActivity],
        &[followed],
    ))
    .await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.outage((0..5_400).map(|_| Vec::new()).collect()).await;
    let last = rig.model().head;
    rig.model().refuse_s1_below = Some(last - 1_850);
    rig.until("finality catches up", 120, |rig| rig.cursor() >= last)
        .await;
    let gaps = rig.gap_reasons().await;
    let capped = gaps
        .iter()
        .filter(|(reason, ..)| *reason == GapReason::BackfillCap)
        .count();
    assert_eq!(
        capped,
        1,
        "{gaps:?}; S1 ranges refused: {}",
        rig.model().refused_s1
    );
}

/// Blocks in the 2 h the engine remembers a fact it saw: a fact sent again later alerts again,
/// so nothing confirms an alert final once finality reaches its block that much later.
const ENGINE_MEMORY_BLOCKS: u64 = 3_600;

/// Taker trades S1 alone matches, with the head each first alerted at and the head finality
/// first passed each at.
#[derive(Default)]
struct Watched {
    taker: Vec<(u64, Spec)>,
    first: BTreeMap<u64, u64>,
    passed: BTreeMap<u64, u64>,
}

impl Watched {
    /// Mines `count` blocks, a taker trade every `every` of them, txs from `tx` on.
    async fn blocks(&mut self, rig: &mut Rig, count: u64, every: u64, tx: u64) {
        for offset in 1..=count {
            if offset.is_multiple_of(every) {
                let trade = Spec::fill(tx + offset, wallet(46), None, 7, 2_000_000);
                let n = rig.block(vec![trade.clone()]).await;
                self.taker.push((n, trade));
            } else {
                rig.block(Vec::new()).await;
            }
            self.note(rig);
        }
    }

    /// Notes the head of each trade's first alert, and of finality first passing it.
    fn note(&mut self, rig: &Rig) {
        let head = rig.model().head;
        let cursor = rig.cursor();
        for (n, trade) in &self.taker {
            if !self.first.contains_key(n) && rig.alerts(&trade.leg()) > 0 {
                self.first.insert(*n, head);
            }
            if cursor >= *n {
                self.passed.entry(*n).or_insert(head);
            }
        }
    }

    /// As [`Rig::until`], noting first alerts after each block.
    async fn until(
        &mut self,
        rig: &mut Rig,
        what: &str,
        blocks: u32,
        check: impl Fn(&Rig) -> bool,
    ) {
        for _ in 0..blocks {
            if check(rig) {
                return;
            }
            rig.block(Vec::new()).await;
            self.note(rig);
        }
        assert!(check(rig), "never: {what}; {:?}", rig.stats());
    }

    /// The unit's invariant: each trade alerted once, at most an hour below the head it first
    /// alerted at, or it lies in a recorded `BackfillCap` gap.
    async fn assert_capped(&self, rig: &Rig) {
        let gaps = rig.gap_reasons().await;
        let capped = |n: u64| {
            gaps.iter().any(|(reason, from, through)| {
                *reason == GapReason::BackfillCap && (*from..=*through).contains(&n)
            })
        };
        for (n, trade) in &self.taker {
            match self.first.get(n) {
                Some(head) => {
                    assert_eq!(rig.alerts(&trade.leg()), 1, "S1 at {n}; gaps {gaps:?}");
                    // One S1 delivered live, pending, before a later cap passed its block is
                    // confirmed final all the same: a cap gap is no finality outcome. Unless a
                    // cap passed it and finality reached it after the engine forgot it (a few
                    // blocks' leeway for when each was noted): sent again then, it would alert
                    // again.
                    let forgotten = self
                        .passed
                        .get(n)
                        .is_some_and(|passed| *passed + 10 >= *head + ENGINE_MEMORY_BLOCKS);
                    assert!(
                        (forgotten && capped(*n)) || rig.book().finals.contains(&trade.leg()),
                        "S1 at {n} alerted, never final; gaps {gaps:?}"
                    );
                    assert!(
                        *head <= n + 1_800,
                        "S1 at {n} first alerted at head {head}, over an hour late; gaps {gaps:?}"
                    );
                }
                None => assert!(
                    capped(*n),
                    "S1 at {n} neither alerted nor lies in a cap gap; gaps {gaps:?}"
                ),
            }
        }
    }
}

/// S1 refused and every sweep failing; S1 comes back live and one sweep succeeds, short of where
/// S1 went live again; then the sweeps fail for two hours. What S1 missed past that sweep's range
/// is capped, never sent over an hour late.
#[tokio::test]
async fn what_s1_missed_past_a_judged_range_stays_capped_after_it_is_live_again() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    {
        let mut model = rig.model();
        model.refuse_logs = true;
        model.fail_sweeps = true;
    }
    for fake in [&rig.hot, &rig.standby] {
        fake.drop_connections();
    }
    let mut s1 = Watched::default();
    s1.blocks(&mut rig, 1_000, 50, 50_000).await;
    rig.model().refuse_logs = false;
    let newest = s1.taker.last().unwrap().1.leg();
    s1.until(
        &mut rig,
        "S1's gap backfill sends the newest trade",
        60,
        |rig| rig.alerts(&newest) > 0,
    )
    .await;
    rig.model().fail_sweeps = false;
    let cursor = rig.cursor();
    for _ in 0..30 {
        rig.second().await;
        if rig.cursor() > cursor {
            break;
        }
    }
    s1.note(&rig);
    assert!(rig.cursor() > cursor, "precondition: one sweep succeeded");
    assert!(
        rig.cursor() + 600 < rig.model().head,
        "precondition: its range is short of where S1 went live again"
    );
    rig.model().fail_sweeps = true;
    // S1 is live again: what it hears live meanwhile is not what this is about.
    for _ in 0..3_600 {
        rig.block(Vec::new()).await;
        s1.note(&rig);
    }
    rig.model().fail_sweeps = false;
    let last = rig.model().head;
    s1.until(&mut rig, "finality catches up", 600, |rig| {
        rig.cursor() >= last
    })
    .await;
    s1.assert_capped(&rig).await;
}

/// S1 refused and the sweeps failing for 100 minutes, a followed wallet's fill the store refuses
/// holding finality below it; then the sweeps succeed, the first capping S1 while the wallet
/// keeps the range far below S1's capped start, and finality stays held for two hours more. No
/// S1 trade goes out more than an hour late.
#[tokio::test]
async fn a_cap_judged_while_finality_is_held_keeps_s1_capped() {
    let followed = wallet(45);
    let mut rig = Rig::new(interest(
        &[SourcePart::TakerTrades, SourcePart::WalletActivity],
        &[followed],
    ))
    .await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    {
        let mut model = rig.model();
        model.refuse_trades = true;
        model.fail_sweeps = true;
    }
    for fake in [&rig.hot, &rig.standby] {
        fake.drop_connections();
    }
    rig.faults().record_fills = true;
    rig.block(vec![Spec::fill(
        60_000,
        followed,
        Some(wallet(63)),
        7,
        2_000_000,
    )])
    .await;
    let mut s1 = Watched::default();
    s1.blocks(&mut rig, 3_000, 100, 60_000).await;
    rig.model().fail_sweeps = false;
    s1.blocks(&mut rig, 3_600, 100, 64_000).await;
    let last = rig.model().head;
    assert!(
        rig.cursor() + 6_000 < last,
        "precondition: finality was held all along"
    );
    rig.faults().record_fills = false;
    rig.model().refuse_trades = false;
    s1.until(&mut rig, "finality catches up", 600, |rig| {
        rig.cursor() >= last
    })
    .await;
    s1.assert_capped(&rig).await;
}

/// Finality held more than a sweep's range below where S1's feed gap opens, S1 live before it;
/// over half an hour later both providers refuse S1 `eth_getLogs` from more than an hour below
/// the head. S1 is never asked below the start its cap sets, so finality catches up.
#[tokio::test]
async fn s1_missed_past_the_first_sweeps_range_is_never_asked_below_its_cap() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.model().fail_sweeps = true;
    let mut s1 = Watched::default();
    s1.blocks(&mut rig, 400, 50, 70_000).await;
    rig.model().refuse_logs = true;
    for fake in [&rig.hot, &rig.standby] {
        fake.drop_connections();
    }
    s1.blocks(&mut rig, 2_000, 50, 71_000).await;
    let last = rig.model().head;
    assert!(
        rig.cursor() + 2_000 < last,
        "precondition: finality was held all along"
    );
    {
        let mut model = rig.model();
        model.refuse_s1_below = Some(last - 1_850);
        model.fail_sweeps = false;
        model.refuse_logs = false;
    }
    s1.until(&mut rig, "finality catches up", 120, |rig| {
        rig.cursor() >= last
    })
    .await;
    s1.assert_capped(&rig).await;
}

/// S1 refused and the sweeps failing for 80 minutes; then a sweep is out, its range's last header
/// held back, while S1 is stopped and started again at the head. The sweep judged S1's cap on the
/// coverage S1 had before, so its range is dropped: S1 alerts nothing from before it started
/// again.
#[tokio::test]
async fn a_sweep_judged_on_coverage_s1_lost_while_it_was_out_is_swept_again() {
    let followed = wallet(45);
    let both = || {
        interest(
            &[SourcePart::TakerTrades, SourcePart::WalletActivity],
            &[followed],
        )
    };
    let mut rig = Rig::new(both()).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    {
        let mut model = rig.model();
        model.refuse_trades = true;
        model.fail_sweeps = true;
    }
    for fake in [&rig.hot, &rig.standby] {
        fake.drop_connections();
    }
    let mut s1 = Watched::default();
    s1.blocks(&mut rig, 2_400, 100, 80_000).await;
    let gated = rig.cursor() + 300;
    let (hot_from, standby_from) = (rig.hot.calls().len(), rig.standby.calls().len());
    {
        let mut model = rig.model();
        model.hang_headers.insert(gated);
        model.fail_sweeps = false;
    }
    let asked = |rig: &Rig| {
        asked_header(&rig.hot, hot_from, gated) || asked_header(&rig.standby, standby_from, gated)
    };
    for _ in 0..30 {
        if asked(&rig) {
            break;
        }
        rig.tick_alive().await;
    }
    assert!(
        asked(&rig),
        "precondition: the sweep's read of block {gated} is out"
    );
    rig.set_interest(interest(&[SourcePart::WalletActivity], &[followed]));
    rig.tick_alive().await;
    rig.set_interest(both());
    rig.tick_alive().await;
    // S1 starts again no earlier than the head it was asked at.
    let restarted = rig.model().head;
    // Released, the hung read times out and the other provider answers.
    rig.model().hang_headers.clear();
    for _ in 0..120 {
        if rig.stats().jobs == 0 {
            break;
        }
        rig.tick_alive().await;
    }
    let last = rig.model().head;
    s1.until(&mut rig, "finality catches up", 120, |rig| {
        rig.cursor() >= last
    })
    .await;
    let alerted: Vec<u64> = s1
        .taker
        .iter()
        .filter(|(n, trade)| *n < restarted && rig.alerts(&trade.leg()) > 0)
        .map(|(n, _)| *n)
        .collect();
    assert!(
        alerted.is_empty(),
        "S1 alerted trades from before it started again at {restarted}: {alerted:?}; gaps {:?}",
        rig.gap_reasons().await
    );
}

/// S1 refused and the sweeps failing for 80 minutes; when they succeed again the providers'
/// `finalized` is more than an hour behind the head, so nothing S1 missed within the hour is
/// final yet. S1 is still capped, never fetched below its cap, and finality passes what the cap
/// leaves out.
#[tokio::test]
async fn s1_is_capped_while_finalized_is_more_than_an_hour_behind_the_head() {
    let followed = wallet(45);
    let mut rig = Rig::new(interest(
        &[SourcePart::TakerTrades, SourcePart::WalletActivity],
        &[followed],
    ))
    .await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    {
        let mut model = rig.model();
        model.refuse_trades = true;
        model.fail_sweeps = true;
    }
    for fake in [&rig.hot, &rig.standby] {
        fake.drop_connections();
    }
    let mut s1 = Watched::default();
    s1.blocks(&mut rig, 2_400, 100, 100_000).await;
    let cursor = rig.cursor();
    {
        let mut model = rig.model();
        model.finalized_lag = 1_900;
        model.refuse_s1_below = Some(model.head - 1_850);
        model.fail_sweeps = false;
    }
    s1.until(
        &mut rig,
        "finality passes what the cap leaves out",
        30,
        |rig| rig.cursor() > cursor + 300,
    )
    .await;
    rig.model().finalized_lag = 0;
    rig.model().refuse_trades = false;
    let last = rig.model().head;
    s1.until(&mut rig, "finality catches up", 120, |rig| {
        rig.cursor() >= last
    })
    .await;
    s1.assert_capped(&rig).await;
}

/// S1 refused and the sweeps failing for 80 minutes; then the sweep that caps S1 has its check
/// out, the header of a trade its window fetched held back, while S1 is stopped and started
/// again at the head. Nothing from before S1 started again alerts.
#[tokio::test]
async fn a_round_out_while_s1_starts_again_sends_none_of_its_older_trades() {
    let followed = wallet(45);
    let both = || {
        interest(
            &[SourcePart::TakerTrades, SourcePart::WalletActivity],
            &[followed],
        )
    };
    let mut rig = Rig::new(both()).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    {
        let mut model = rig.model();
        model.refuse_trades = true;
        model.fail_sweeps = true;
    }
    for fake in [&rig.hot, &rig.standby] {
        fake.drop_connections();
    }
    let mut s1 = Watched::default();
    s1.blocks(&mut rig, 2_400, 100, 110_000).await;
    let head = rig.model().head;
    let gated = s1
        .taker
        .iter()
        .map(|(n, _)| *n)
        .find(|n| *n >= head - 1_800)
        .unwrap();
    let (hot_from, standby_from) = (rig.hot.calls().len(), rig.standby.calls().len());
    {
        let mut model = rig.model();
        model.hang_headers.insert(gated);
        model.fail_sweeps = false;
    }
    let asked = |rig: &Rig| {
        asked_header(&rig.hot, hot_from, gated) || asked_header(&rig.standby, standby_from, gated)
    };
    for _ in 0..30 {
        if asked(&rig) {
            break;
        }
        rig.tick_alive().await;
    }
    assert!(
        asked(&rig),
        "precondition: the check of trade block {gated} is out"
    );
    rig.set_interest(interest(&[SourcePart::WalletActivity], &[followed]));
    rig.tick_alive().await;
    rig.set_interest(both());
    rig.tick_alive().await;
    // S1 starts again no earlier than the head it was asked at.
    let restarted = rig.model().head;
    rig.model().hang_headers.clear();
    for _ in 0..120 {
        if rig.stats().jobs == 0 {
            break;
        }
        rig.tick_alive().await;
    }
    let last = rig.model().head;
    s1.until(&mut rig, "finality catches up", 120, |rig| {
        rig.cursor() >= last
    })
    .await;
    let alerted: Vec<u64> = s1
        .taker
        .iter()
        .filter(|(n, trade)| *n < restarted && rig.alerts(&trade.leg()) > 0)
        .map(|(n, _)| *n)
        .collect();
    assert!(
        alerted.is_empty(),
        "S1 alerted trades from before it started again at {restarted}: {alerted:?}; gaps {:?}",
        rig.gap_reasons().await
    );
}

/// S1 refused and the sweeps failing for 100 minutes, a followed wallet's fill the store refuses
/// holding finality below it; the sweep that caps S1 then fails in its check, the headers of the
/// trades its window fetched held back on both providers, and finality stays held for two hours
/// more. What that window fetched is judged only once a round delivers it: none of it goes out
/// more than an hour late.
#[tokio::test]
async fn a_capping_round_whose_check_fails_judges_nothing_it_fetched() {
    let followed = wallet(45);
    let mut rig = Rig::new(interest(
        &[SourcePart::TakerTrades, SourcePart::WalletActivity],
        &[followed],
    ))
    .await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    {
        let mut model = rig.model();
        model.refuse_trades = true;
        model.fail_sweeps = true;
    }
    for fake in [&rig.hot, &rig.standby] {
        fake.drop_connections();
    }
    rig.faults().record_fills = true;
    rig.block(vec![Spec::fill(
        120_000,
        followed,
        Some(wallet(63)),
        7,
        2_000_000,
    )])
    .await;
    let mut s1 = Watched::default();
    s1.blocks(&mut rig, 3_000, 100, 120_000).await;
    let head = rig.model().head;
    let window: Vec<u64> = s1
        .taker
        .iter()
        .map(|(n, _)| *n)
        .filter(|n| (head - 1_800..=head - 1_501).contains(n))
        .collect();
    let (hot_from, standby_from) = (rig.hot.calls().len(), rig.standby.calls().len());
    {
        let mut model = rig.model();
        model.hang_headers.extend(window.iter().copied());
        model.fail_sweeps = false;
    }
    let asked = |rig: &Rig| {
        window.iter().any(|n| {
            asked_header(&rig.hot, hot_from, *n) || asked_header(&rig.standby, standby_from, *n)
        })
    };
    for _ in 0..120 {
        if asked(&rig) {
            break;
        }
        rig.tick_alive().await;
    }
    assert!(
        asked(&rig),
        "precondition: the capping round's check is out"
    );
    // Held on both providers, the check times out and the round is dropped.
    for _ in 0..120 {
        if rig.stats().jobs == 0 {
            break;
        }
        rig.tick_alive().await;
    }
    rig.model().hang_headers.clear();
    s1.blocks(&mut rig, 3_600, 100, 124_000).await;
    let last = rig.model().head;
    assert!(
        rig.cursor() + 6_000 < last,
        "precondition: finality was held all along"
    );
    rig.faults().record_fills = false;
    rig.model().refuse_trades = false;
    s1.until(&mut rig, "finality catches up", 600, |rig| {
        rig.cursor() >= last
    })
    .await;
    s1.assert_capped(&rig).await;
}

/// S1 refused and the sweeps failing for 80 minutes; the sweep that caps S1 then delivers its
/// window while recorded revisions cannot be read, for two hours. What that window fetched is
/// judged only once it went out: none of it goes out more than an hour late.
#[tokio::test]
async fn a_capping_round_whose_trades_wait_on_their_revisions_judges_none_of_them() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    {
        let mut model = rig.model();
        model.refuse_trades = true;
        model.fail_sweeps = true;
    }
    for fake in [&rig.hot, &rig.standby] {
        fake.drop_connections();
    }
    let mut s1 = Watched::default();
    s1.blocks(&mut rig, 2_400, 100, 130_000).await;
    rig.faults().lookup = true;
    rig.model().fail_sweeps = false;
    s1.blocks(&mut rig, 3_600, 100, 134_000).await;
    rig.faults().lookup = false;
    rig.model().refuse_trades = false;
    let last = rig.model().head;
    s1.until(&mut rig, "finality catches up", 600, |rig| {
        rig.cursor() >= last
    })
    .await;
    s1.assert_capped(&rig).await;
}

/// S1 refused and the sweeps failing for 80 minutes, then S1 live again for 50 minutes before the
/// sweep that caps it; that sweep hands on what S1 missed in its window while recorded revisions
/// cannot be read, for two hours. None of it goes out more than an hour late.
#[tokio::test]
async fn a_capping_round_whose_trades_wait_on_their_revisions_after_s1_is_live_again_judges_none_of_them()
 {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    {
        let mut model = rig.model();
        model.refuse_trades = true;
        model.fail_sweeps = true;
    }
    for fake in [&rig.hot, &rig.standby] {
        fake.drop_connections();
    }
    let mut s1 = Watched::default();
    s1.blocks(&mut rig, 2_400, 100, 140_000).await;
    rig.model().refuse_trades = false;
    s1.blocks(&mut rig, 1_600, 100_000, 0).await;
    rig.faults().lookup = true;
    rig.model().fail_sweeps = false;
    s1.blocks(&mut rig, 3_600, 100_000, 0).await;
    rig.faults().lookup = false;
    let last = rig.model().head;
    s1.until(&mut rig, "finality catches up", 600, |rig| {
        rig.cursor() >= last
    })
    .await;
    s1.assert_capped(&rig).await;
}

/// A trade S1 alerted live is removed live, though its block stays canonical; the sweep of its
/// block has its check out, the header of the block held back, while S1 is stopped and started
/// again at the head. The trade is from before S1 started again: it is not included again.
#[tokio::test]
async fn a_trade_removed_live_is_not_included_again_once_s1_started_again_while_its_check_was_out()
{
    let followed = wallet(45);
    let both = || {
        interest(
            &[SourcePart::TakerTrades, SourcePart::WalletActivity],
            &[followed],
        )
    };
    let mut rig = Rig::new(both()).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.model().fail_sweeps = true;
    let trade = Spec::fill(150_000, wallet(46), None, 7, 2_000_000);
    let n = rig.block(vec![trade.clone()]).await;
    rig.block(Vec::new()).await;
    assert_eq!(rig.alerts(&trade.leg()), 1, "precondition: alerted live");
    let hash = rig.model().hash_of(n);
    rig.removed(n, &hash, std::slice::from_ref(&trade)).await;
    assert_eq!(
        rig.retractions(&trade.leg()),
        1,
        "precondition: removed live"
    );
    for _ in 0..DEPTH + 2 {
        rig.block(Vec::new()).await;
    }
    let (hot_from, standby_from) = (rig.hot.calls().len(), rig.standby.calls().len());
    {
        let mut model = rig.model();
        model.hang_headers.insert(n);
        model.fail_sweeps = false;
    }
    let asked = |rig: &Rig| {
        asked_header(&rig.hot, hot_from, n) || asked_header(&rig.standby, standby_from, n)
    };
    for _ in 0..60 {
        if asked(&rig) {
            break;
        }
        rig.tick_alive().await;
    }
    assert!(asked(&rig), "precondition: the check of block {n} is out");
    rig.set_interest(interest(&[SourcePart::WalletActivity], &[followed]));
    rig.tick_alive().await;
    rig.set_interest(both());
    rig.tick_alive().await;
    rig.model().hang_headers.clear();
    for _ in 0..120 {
        if rig.stats().jobs == 0 {
            break;
        }
        rig.tick_alive().await;
    }
    rig.until("finality passes the trade", 60, |rig| rig.cursor() >= n)
        .await;
    assert_eq!(
        rig.alerts(&trade.leg()),
        1,
        "the trade went out again after S1 started again past it"
    );
}

/// A followed wallet's fill the store refuses holds finality back while S1, refused for a while,
/// is live again with its feed gap still open, so its sweeps fetch it past their range. A trade
/// S1 alerted live there is removed live though its block stays canonical; the sweep that
/// fetches it includes it again once its header shows its hash. S1 then stops, the wallet still
/// followed, while finality stays held for over 400 heads: the trade was included again final.
#[tokio::test]
async fn a_trade_included_again_past_the_range_once_its_header_is_checked_goes_out_final() {
    let followed = wallet(45);
    let both = || {
        interest(
            &[SourcePart::TakerTrades, SourcePart::WalletActivity],
            &[followed],
        )
    };
    let mut rig = Rig::new(both()).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.faults().record_fills = true;
    rig.block(vec![Spec::fill(
        160_000,
        followed,
        Some(wallet(63)),
        7,
        2_000_000,
    )])
    .await;
    // Past the 300 blocks of the range the wallet holds finality at.
    for _ in 0..320 {
        rig.block(Vec::new()).await;
    }
    rig.model().refuse_trades = true;
    for fake in [&rig.hot, &rig.standby] {
        fake.drop_connections();
    }
    for _ in 0..30 {
        rig.block(Vec::new()).await;
    }
    // The sweeps fail while S1 is live again, so none judges what S1 missed up to where it went
    // live before the trade.
    {
        let mut model = rig.model();
        model.fail_sweeps = true;
        model.refuse_trades = false;
    }
    for tx in 0..20 {
        let fill = Spec::fill(160_100 + tx, wallet(46), None, 7, 2_000_000);
        rig.block(vec![fill.clone()]).await;
        rig.block(Vec::new()).await;
        if rig.alerts(&fill.leg()) == 1 {
            break;
        }
        assert!(tx < 19, "precondition: S1 is live again");
    }
    let trade = Spec::fill(160_001, wallet(46), None, 7, 2_000_000);
    let b = rig.block(vec![trade.clone()]).await;
    rig.block(Vec::new()).await;
    assert_eq!(rig.alerts(&trade.leg()), 1, "precondition: alerted live");
    let hash = rig.model().hash_of(b);
    rig.removed(b, &hash, std::slice::from_ref(&trade)).await;
    assert_eq!(
        rig.retractions(&trade.leg()),
        1,
        "precondition: removed live"
    );
    rig.model().fail_sweeps = false;
    rig.until("the trade is included again", 400, |rig| {
        rig.alerts(&trade.leg()) == 2
    })
    .await;
    assert!(
        rig.cursor() < b,
        "precondition: finality is held below the trade"
    );
    rig.set_interest(interest(&[SourcePart::WalletActivity], &[followed]));
    for _ in 0..450 {
        rig.block(Vec::new()).await;
    }
    assert!(
        rig.cursor() < b,
        "precondition: finality was held all along"
    );
    rig.faults().record_fills = false;
    let last = rig.model().head;
    rig.until("finality catches up", 120, |rig| rig.cursor() >= last)
        .await;
    assert!(
        rig.book().finals.contains(&trade.leg()),
        "the trade included again stayed pending"
    );
}

/// As [`a_trade_included_again_past_the_range_once_its_header_is_checked_goes_out_final`], but
/// first both providers answer the trade's block asked for by number with a header numbered one
/// higher, under its hash, while its time is known from when it went out live. That is no header
/// of the trade's block: it is not included again, final or not, until one is.
#[tokio::test]
async fn a_header_answered_under_another_number_includes_nothing_again() {
    let followed = wallet(45);
    let both = || {
        interest(
            &[SourcePart::TakerTrades, SourcePart::WalletActivity],
            &[followed],
        )
    };
    let mut rig = Rig::new(both()).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.faults().record_fills = true;
    rig.block(vec![Spec::fill(
        160_000,
        followed,
        Some(wallet(63)),
        7,
        2_000_000,
    )])
    .await;
    // Past the 300 blocks of the range the wallet holds finality at.
    for _ in 0..320 {
        rig.block(Vec::new()).await;
    }
    rig.model().refuse_trades = true;
    for fake in [&rig.hot, &rig.standby] {
        fake.drop_connections();
    }
    for _ in 0..30 {
        rig.block(Vec::new()).await;
    }
    // The sweeps fail while S1 is live again, so none judges what S1 missed up to where it went
    // live before the trade.
    {
        let mut model = rig.model();
        model.fail_sweeps = true;
        model.refuse_trades = false;
    }
    for tx in 0..20 {
        let fill = Spec::fill(160_100 + tx, wallet(46), None, 7, 2_000_000);
        rig.block(vec![fill.clone()]).await;
        rig.block(Vec::new()).await;
        if rig.alerts(&fill.leg()) == 1 {
            break;
        }
        assert!(tx < 19, "precondition: S1 is live again");
    }
    let trade = Spec::fill(160_001, wallet(46), None, 7, 2_000_000);
    let b = rig.block(vec![trade.clone()]).await;
    rig.block(Vec::new()).await;
    assert_eq!(rig.alerts(&trade.leg()), 1, "precondition: alerted live");
    let hash = rig.model().hash_of(b);
    rig.removed(b, &hash, std::slice::from_ref(&trade)).await;
    assert_eq!(
        rig.retractions(&trade.leg()),
        1,
        "precondition: removed live"
    );
    let (hot_from, standby_from) = (rig.hot.calls().len(), rig.standby.calls().len());
    {
        let mut model = rig.model();
        model.misnumber_headers.insert(b);
        model.fail_sweeps = false;
    }
    let asked = |rig: &Rig| {
        asked_header(&rig.hot, hot_from, b) || asked_header(&rig.standby, standby_from, b)
    };
    rig.until("the trade's header is asked for", 400, |rig| asked(rig))
        .await;
    for _ in 0..20 {
        rig.block(Vec::new()).await;
    }
    assert_eq!(
        rig.alerts(&trade.leg()),
        1,
        "the trade was included again on a header numbered {}",
        b + 1
    );
    assert!(!rig.book().finals.contains(&trade.leg()));
    rig.model().misnumber_headers.clear();
    rig.until("the trade is included again", 400, |rig| {
        rig.alerts(&trade.leg()) == 2
    })
    .await;
    assert!(
        rig.cursor() < b,
        "precondition: finality is held below the trade"
    );
    rig.set_interest(interest(&[SourcePart::WalletActivity], &[followed]));
    for _ in 0..450 {
        rig.block(Vec::new()).await;
    }
    assert!(
        rig.cursor() < b,
        "precondition: finality was held all along"
    );
    rig.faults().record_fills = false;
    let last = rig.model().head;
    rig.until("finality catches up", 120, |rig| rig.cursor() >= last)
        .await;
    assert!(
        rig.book().finals.contains(&trade.leg()),
        "the trade included again stayed pending"
    );
}

/// An outage while S1's feed gap is open, S1 refused since before it: the gap absorbs the
/// outage, and S1 is still capped once, at an hour below the head after it.
#[tokio::test]
async fn an_outage_an_open_s1_gap_absorbs_caps_s1_once() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.model().refuse_logs = true;
    for fake in [&rig.hot, &rig.standby] {
        fake.drop_connections();
    }
    for _ in 0..30 {
        rig.block(Vec::new()).await;
    }
    let start = rig.model().head;
    let mut taker = Vec::new();
    let blocks: Vec<Vec<Spec>> = (1..=5_400_u64)
        .map(|offset| {
            if offset.is_multiple_of(100) {
                let fill = Spec::fill(20_000 + offset, wallet(46), None, 7, 2_000_000);
                taker.push((start + offset, fill.clone()));
                vec![fill]
            } else {
                Vec::new()
            }
        })
        .collect();
    rig.outage(blocks).await;
    let cursor = rig.cursor();
    let back = start + 5_400;
    for _ in 0..30 {
        rig.block(Vec::new()).await;
    }
    rig.model().refuse_logs = false;
    let last = rig.model().head;
    rig.until("finality catches up", 600, |rig| rig.cursor() >= last)
        .await;
    let (from, through) = the_one_cap(&rig).await;
    assert_eq!(from, cursor + 1);
    assert!(
        (back - 1_801..=back - 1_780).contains(&through),
        "an hour back from the head after the outage: {through} for {back}"
    );
    for (n, fill) in &taker {
        assert_eq!(
            rig.alerts(&fill.leg()),
            u32::from(*n > through),
            "S1 at {n}, gap through {through}"
        );
    }
}

/// Heads stop reaching the chain task for ten minutes, its sockets dropped once, while HTTPS
/// answers: the sweeps go on, so finality follows the HTTPS `finalized` block and a followed
/// wallet's fill nobody sent live alerts.
#[tokio::test]
async fn ten_minutes_without_heads_hold_back_neither_the_sweeps_nor_finality() {
    let followed = wallet(45);
    let mut rig = Rig::new(interest(
        &[SourcePart::TakerTrades, SourcePart::WalletActivity],
        &[followed],
    ))
    .await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    for fake in [&rig.hot, &rig.standby] {
        fake.drop_connections();
    }
    let fill = Spec::fill(777, followed, Some(wallet(47)), 7, 2_000_000);
    for block in 0..300 {
        let logs = if block == 30 {
            vec![fill.clone()]
        } else {
            Vec::new()
        };
        rig.model().mine(logs);
        rig.tick().await;
        rig.tick().await;
    }
    let (cursor, finalized) = (rig.cursor(), rig.model().finalized());
    assert!(
        cursor + 100 >= finalized,
        "finality follows the HTTPS finalized block: {cursor} for {finalized}"
    );
    assert_eq!(rig.alerts(&fill.leg()), 1, "the sweeps deliver the fill");
}

/// Heads stop reaching the chain task for 600 blocks while a followed wallet's logs still arrive
/// live, some lost on sockets that close for want of heads, and HTTPS answers: finality follows
/// the HTTPS `finalized` block, and every fill it passes alerted once.
#[tokio::test]
async fn live_logs_without_heads_reach_finality_over_https() {
    let followed = wallet(45);
    let mut rig = Rig::new(interest(
        &[SourcePart::TakerTrades, SourcePart::WalletActivity],
        &[followed],
    ))
    .await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    let mut fills = Vec::new();
    for block in 0..600_u64 {
        if block.is_multiple_of(10) {
            let fill = Spec::fill(
                50_000 + block,
                followed,
                Some(wallet(47)),
                7,
                1_000_000 + block,
            );
            let n = rig.block_without_head(vec![fill.clone()]).await;
            fills.push((n, fill));
        } else {
            rig.block_without_head(Vec::new()).await;
        }
    }
    let (cursor, finalized) = (rig.cursor(), rig.model().finalized());
    assert!(
        cursor + 100 >= finalized,
        "finality follows the HTTPS finalized block: {cursor} for {finalized}"
    );
    for (n, fill) in fills.iter().filter(|(n, _)| *n <= cursor) {
        assert_eq!(rig.alerts(&fill.leg()), 1, "the fill at {n}");
    }
}

#[tokio::test]
async fn a_wallet_added_during_a_sweep_and_restarted_before_resubscription_alerts_nothing_older() {
    let kept = wallet(50);
    let added = wallet(51);
    let mut rig = Rig::new(following(&[kept])).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    // The wallet trades before it is followed, and those blocks become final.
    let mut older = Vec::new();
    for tx in 600..603 {
        let fill = Spec::fill(tx, added, Some(wallet(52)), 7, 2_000_000);
        older.push(fill.clone());
        rig.block(vec![fill]).await;
    }
    for _ in 0..DEPTH {
        rig.block(Vec::new()).await;
    }
    // A sweep goes out and hangs on frozen providers; the wallet is added meanwhile.
    for fake in [&rig.hot, &rig.standby] {
        fake.freeze();
    }
    for _ in 0..12 {
        if rig.stats().jobs > 0 {
            break;
        }
        rig.tick().await;
    }
    assert_eq!(rig.stats().jobs, 1, "a sweep is out");
    rig.set_interest(following(&[kept, added]));
    rig.tick().await;
    // The sweep then fails, so finality stays behind the older trades.
    rig.model().fail_logs = true;
    for fake in [&rig.hot, &rig.standby] {
        fake.thaw();
    }
    let seeded = tokio::time::timeout(PATIENCE, async {
        loop {
            if let Some(from) = covered_from(&rig, ChainFilter::Wallet(added)).await {
                return from;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the added wallet's coverage is stored");
    rig.kill().await;
    assert!(rig.cursor() < seeded.get());

    rig.model().fail_logs = false;
    rig.start_live().await;
    let newer = Spec::fill(610, added, Some(wallet(52)), 7, 2_000_000);
    let n = rig.block(vec![newer.clone()]).await;
    rig.until("finality passes the new trade", 30, |rig| rig.cursor() >= n)
        .await;
    assert_eq!(
        covered_from(&rig, ChainFilter::Wallet(added)).await,
        Some(seeded)
    );
    for fill in &older {
        assert_eq!(
            rig.alerts(&fill.leg()),
            0,
            "older than the seeding block: {fill:?}"
        );
    }
    assert_eq!(rig.alerts(&newer.leg()), 1);
}

#[tokio::test]
async fn a_final_transfer_replayed_live_right_after_a_restart_arrives_late() {
    let followed = wallet(90);
    let mut rig = Rig::new(following(&[followed])).await;
    rig.start_live().await;
    let transfer = Spec::transfer(900, wallet(91), followed, 9, 3_000_000);
    let m = rig.block(vec![transfer.clone()]).await;
    rig.until("finality reaches the finalized block", 30, |rig| {
        rig.cursor() >= m && rig.cursor() == rig.model().finalized()
    })
    .await;
    assert_eq!(size(&rig, followed, 9), 3_000_000);
    let hash = rig.model().hash_of(m);
    let traced = |rig: &Rig| {
        rig.book()
            .ledger_trace
            .iter()
            .filter(|key| key.block_hash.to_string() == hash)
            .count()
    };
    assert_eq!(traced(&rig), 1);
    rig.stop().await;
    assert_eq!(
        rig.cursor(),
        rig.model().finalized(),
        "SQLite kept the cursor"
    );

    // No block is mined, so the restarted task takes no finality step before the replay.
    let cursor = rig.cursor();
    rig.start().await;
    let carries = |rig: &Rig| {
        rig.hot
            .subscriptions()
            .iter()
            .any(|params| is_logs(params) && matches(&params[1], &transfer))
    };
    rig.until_quiet("the wallet's transfers are subscribed", 20, carries)
        .await;
    let note = rig.model().log_json(m, 0, &transfer, false, &hash);
    let sent = rig.hot.notify(
        |params| is_logs(params) && matches(&params[1], &transfer),
        note,
    );
    assert_eq!(sent, 1);
    for _ in 0..5 {
        rig.second().await;
    }
    assert_eq!(rig.cursor(), cursor, "no finality step yet");
    for _ in 0..DEPTH + 2 {
        rig.block(Vec::new()).await;
    }
    rig.until("finality passes the new blocks", 30, |rig| {
        rig.cursor() == rig.model().finalized()
    })
    .await;
    assert_eq!(traced(&rig), 1, "the ledger took the transfer once");
    assert_eq!(size(&rig, followed, 9), 3_000_000);
    assert_eq!(rig.book().late_arrivals, vec![(m, 0)]);
}

#[tokio::test]
async fn a_fill_retraction_the_store_refused_before_a_crash_is_stored_after_restart() {
    let followed = wallet(92);
    let mut rig = Rig::new(following(&[followed])).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    let fill = Spec::fill(920, followed, Some(wallet(93)), 7, 2_000_000);
    let n = rig.block(vec![fill.clone()]).await;
    // The block's group closes on the next head.
    rig.block(Vec::new()).await;
    assert_eq!(rig.stored_fills(followed).await.len(), 1);
    // A reorg drops the fill: the engine commits its retraction, the store refuses the row's.
    rig.faults().record_fills = true;
    let old = rig.model().hash_of(n);
    rig.model().reorg(n, &[920]);
    rig.removed(n, &old, std::slice::from_ref(&fill)).await;
    assert_eq!(rig.retractions(&fill.leg()), 1);
    assert_eq!(rig.stored_fills(followed).await.len(), 1, "refused");
    rig.kill().await;
    assert!(rig.cursor() < n, "finality stayed below the refused row");

    rig.faults().record_fills = false;
    rig.start_live().await;
    rig.until("finality passes the reorged block", 30, |rig| {
        rig.cursor() >= n
    })
    .await;
    assert_eq!(rig.stored_fills(followed).await, Vec::new());
    assert_eq!(rig.retractions(&fill.leg()), 1);
}

#[tokio::test]
async fn a_replay_that_lacks_one_fill_of_a_recorded_leg_never_replaces_it() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    // Two fills of one taker leg: the engine records it with one fill, then with both.
    let first = Spec::fill(940, wallet(94), None, 7, 2_000_000);
    let second = Spec::fill(940, wallet(94), None, 7, 4_000_000);
    let n = rig.block(vec![first.clone(), second]).await;
    let leg = first.leg();
    assert_eq!(rig.book().leg_fills.get(&leg), Some(&vec![1, 2]));
    rig.kill().await;
    assert!(rig.cursor() < n, "the leg is still pending");

    // The hot provider, asked first, now leaves the second fill out.
    rig.model().hot_omit_logs.insert((n, 1));
    rig.start_live().await;
    rig.until("finality passes the leg", 30, |rig| rig.cursor() >= n)
        .await;
    assert_eq!(
        rig.book().leg_fills.get(&leg),
        Some(&vec![1, 2]),
        "the complete leg is never replaced"
    );
    assert!(rig.book().stale.is_empty(), "{:?}", rig.book().stale);
    assert!(rig.book().finals.contains(&leg));
    assert_eq!(rig.alerts(&leg), 1);
}

#[tokio::test]
async fn a_recovering_wallet_takes_its_transfers_in_block_order_across_late_and_released_logs() {
    let followed = wallet(96);
    let outside = wallet(97);
    let mut rig = Rig::new(following(&[followed])).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.kill().await;
    let start = rig.model().head;

    // 460 blocks while down. At the restart the sequencer's floor is 400 blocks back and the
    // backfill reaches 200: the transfer in is late, the first transfer out only a sweep
    // delivers, and the second one is the backfill's. Out of order the balance goes negative.
    let blocks: Vec<Vec<Spec>> = (1..=460_u64)
        .map(|offset| match offset {
            10 => vec![Spec::transfer(960, outside, followed, 16, 1_000_000)],
            100 => vec![Spec::transfer(961, followed, outside, 16, 600_000)],
            300 => vec![Spec::transfer(962, followed, outside, 16, 400_000)],
            _ => Vec::new(),
        })
        .collect();
    rig.down(blocks);
    let last = rig.model().head;

    // The sweeps fail at first, so the backfill delivers before them.
    rig.model().fail_sweeps = true;
    rig.start_live().await;
    for _ in 0..30 {
        rig.tick().await;
    }
    rig.model().fail_sweeps = false;
    rig.until("finality catches up", 60, |rig| rig.cursor() >= last)
        .await;
    let trace = rig.book().pair_trace[&(followed, token(16))].clone();
    let order: Vec<(u64, u64)> = trace
        .iter()
        .map(|(block, index, _)| (*block, *index))
        .collect();
    assert_eq!(
        order,
        vec![(start + 10, 0), (start + 100, 0), (start + 300, 0)],
        "{trace:?}"
    );
    assert!(trace.iter().all(|(.., balance)| *balance >= 0), "{trace:?}");
    assert_eq!(size(&rig, followed, 16), 0);
}

#[tokio::test]
async fn a_wallet_whose_backfill_is_given_up_waits_for_the_sweeps_before_its_live_logs() {
    let followed = wallet(98);
    let outside = wallet(99);
    let mut rig = Rig::new(following(&[followed])).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.kill().await;
    let start = rig.model().head;
    let blocks: Vec<Vec<Spec>> = (1..=100_u64)
        .map(|offset| match offset {
            10 => vec![Spec::transfer(980, outside, followed, 17, 1_000_000)],
            90 => vec![Spec::transfer(981, followed, outside, 17, 600_000)],
            _ => Vec::new(),
        })
        .collect();
    rig.down(blocks);

    // The wallet's backfill fails until it is given up, and the sweeps fail meanwhile: the
    // transfers while down come only from the sweeps, after a newer live one.
    {
        let mut model = rig.model();
        model.fail_sweeps = true;
        model.fail_backfill_of = Some(followed);
    }
    rig.start_live().await;
    for _ in 0..40 {
        rig.second().await;
    }
    let live = Spec::transfer(982, followed, outside, 17, 400_000);
    let n = rig.block(vec![live]).await;
    {
        let mut model = rig.model();
        model.fail_sweeps = false;
        model.fail_backfill_of = None;
    }
    rig.until("finality passes the live transfer", 60, |rig| {
        rig.cursor() >= n
    })
    .await;
    let trace = rig.book().pair_trace[&(followed, token(17))].clone();
    let order: Vec<(u64, u64)> = trace
        .iter()
        .map(|(block, index, _)| (*block, *index))
        .collect();
    assert_eq!(
        order,
        vec![(start + 10, 0), (start + 90, 0), (n, 0)],
        "{trace:?}"
    );
    assert!(trace.iter().all(|(.., balance)| *balance >= 0), "{trace:?}");
    assert_eq!(size(&rig, followed, 17), 0);
}

#[tokio::test]
async fn late_transfers_between_chunks_reach_the_ledger_once_also_when_their_range_is_swept_again()
{
    // 110 wallets make two chunks: a transfer between the first and the last matches a transfer
    // subscription of each.
    let wallets: Vec<_> = (1..=110).map(wallet).collect();
    let (a, b) = (wallets[0], wallets[109]);
    let outside = wallet(200);
    let mut rig = Rig::new(following(&wallets)).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.kill().await;
    let start = rig.model().head;

    // 500 blocks while down: a fill of a's, then transfers to a and from a to b, all below the
    // floor of a sequencer that has heard the head.
    let blocks: Vec<Vec<Spec>> = (1..=500_u64)
        .map(|offset| match offset {
            2 => vec![Spec::fill(990, a, Some(outside), 18, 2_000_000)],
            4 => vec![Spec::transfer(991, outside, a, 18, 1_000_000)],
            6 | 8 | 10 => vec![Spec::transfer(990 + offset, a, b, 18, 100_000)],
            _ => Vec::new(),
        })
        .collect();
    rig.down(blocks);
    let last = rig.model().head;

    // The sweeps wait until the feed's heads are in, so what they bring is late; the store
    // refuses the fill's row, so the finality step stops below it and the next sweeps bring the
    // range again.
    rig.model().fail_sweeps = true;
    rig.faults().record_fills = true;
    rig.start_live().await;
    rig.model().fail_sweeps = false;
    let again = |rig: &Rig| {
        rig.model()
            .swept
            .iter()
            .any(|(from, to)| *from == start + 2 && *to >= start + 10)
    };
    rig.until_quiet("a sweep brings the late range again", 60, again)
        .await;
    rig.settle().await;
    assert_eq!(rig.cursor(), start + 1, "below the refused row");
    let took = |rig: &Rig, holder| {
        rig.book()
            .pair_trace
            .get(&(holder, token(18)))
            .map_or(0, Vec::len)
    };
    assert_eq!(took(&rig, a), 4, "{:?}", rig.book().pair_trace);
    assert_eq!(took(&rig, b), 3, "{:?}", rig.book().pair_trace);

    rig.faults().record_fills = false;
    rig.until("finality catches up", 60, |rig| rig.cursor() >= last)
        .await;
    assert_eq!(took(&rig, a), 4);
    assert_eq!(took(&rig, b), 3);
    assert_eq!(size(&rig, a, 18), 700_000);
    assert_eq!(size(&rig, b, 18), 300_000);
}

#[tokio::test]
async fn s1_is_not_capped_while_its_gap_cannot_be_recorded() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.kill().await;
    let cursor = rig.cursor();
    let start = rig.model().head;

    // 2,000 blocks while down: a taker trade more than an hour back from the head, one within.
    let old = Spec::fill(995, wallet(95), None, 7, 2_000_000);
    let recent = Spec::fill(996, wallet(95), None, 7, 2_000_000);
    let blocks: Vec<Vec<Spec>> = (1..=2_000_u64)
        .map(|offset| match offset {
            100 => vec![old.clone()],
            1_900 => vec![recent.clone()],
            _ => Vec::new(),
        })
        .collect();
    rig.down(blocks);
    let last = rig.model().head;

    rig.faults().record_gap = true;
    rig.start_live().await;
    for _ in 0..30 {
        rig.second().await;
    }
    assert!(rig.gap_reasons().await.is_empty());
    assert_eq!(rig.cursor(), cursor, "no sweep without the cap's gap");
    assert_eq!(rig.alerts(&old.leg()), 0);

    rig.faults().record_gap = false;
    rig.until("finality catches up", 60, |rig| rig.cursor() >= last)
        .await;
    let gaps = rig.gap_reasons().await;
    let capped: Vec<_> = gaps
        .iter()
        .filter(|(reason, ..)| *reason == GapReason::BackfillCap)
        .collect();
    assert_eq!(capped.len(), 1, "{gaps:?}");
    assert_eq!(capped[0].1, cursor + 1);
    assert!(capped[0].2 > start + 100, "{gaps:?}");
    assert_eq!(rig.alerts(&old.leg()), 0, "in the gap");
    assert_eq!(rig.alerts(&recent.leg()), 1);
}

/// Records a followed wallet's two-fill leg, kills the task before finality reaches it and keeps
/// it down 450 blocks, so the restart's sweep hands the leg's block as late logs; `omit` shapes
/// what the providers return. Returns the leg's block and key.
async fn replay_a_recorded_leg_below_the_floor(
    rig: &mut Rig,
    followed: polyzing_core::ids::Wallet,
    omit: impl FnOnce(&mut crate::u31_pipeline::Model, u64),
) -> (u64, polyzing_core::event::fact::FactKey) {
    rig.start_live().await;
    let first = Spec::fill(970, followed, Some(wallet(71)), 7, 2_000_000);
    let second = Spec::fill(970, followed, Some(wallet(71)), 7, 4_000_000);
    let n = rig.block(vec![first.clone(), second]).await;
    // The block's group closes on the next head, with both fills.
    rig.block(Vec::new()).await;
    let leg = first.leg();
    assert_eq!(rig.book().leg_fills.get(&leg), Some(&vec![2]));
    rig.kill().await;
    assert!(rig.cursor() < n, "the leg is still pending");
    rig.down((0..450).map(|_| Vec::new()).collect());
    {
        let mut model = rig.model();
        omit(&mut model, n);
        // The sweeps wait for the feed's heads, so the leg's block is below the floor.
        model.fail_sweeps = true;
    }
    rig.start_live().await;
    for _ in 0..30 {
        rig.tick().await;
    }
    rig.model().fail_sweeps = false;
    rig.until("finality passes the leg", 60, |rig| rig.cursor() >= n)
        .await;
    (n, leg)
}

/// The followed wallet's stored row: its shares, fill count and revision.
async fn stored_leg(rig: &Rig, followed: polyzing_core::ids::Wallet) -> Vec<(i64, u16, u16)> {
    rig.stored_fills(followed)
        .await
        .into_iter()
        .map(|fill| (fill.shares.as_micros(), fill.fill_count, fill.revision))
        .collect()
}

#[tokio::test]
async fn a_late_replay_that_lacks_one_fill_of_a_recorded_leg_never_replaces_it() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    let first = Spec::fill(940, wallet(94), None, 7, 2_000_000);
    let second = Spec::fill(940, wallet(94), None, 7, 4_000_000);
    let n = rig.block(vec![first.clone(), second]).await;
    let leg = first.leg();
    assert_eq!(rig.book().leg_fills.get(&leg), Some(&vec![1, 2]));
    rig.kill().await;
    assert!(rig.cursor() < n, "the leg is still pending");
    // 450 blocks while down: block n is more than 400 below the head at the restart, so the
    // sweep hands its logs as late ones.
    rig.down((0..450).map(|_| Vec::new()).collect());
    {
        let mut model = rig.model();
        model.range_omit_logs.insert((n, 1));
        model.fail_sweeps = true;
    }
    rig.start_live().await;
    for _ in 0..30 {
        rig.tick().await;
    }
    rig.model().fail_sweeps = false;
    rig.until("finality passes the leg", 60, |rig| rig.cursor() >= n)
        .await;
    assert_eq!(
        rig.book().leg_fills.get(&leg),
        Some(&vec![1, 2]),
        "the complete leg is never replaced"
    );
}

#[tokio::test]
async fn a_late_replay_both_providers_leave_a_fill_out_of_keeps_the_recorded_leg() {
    let followed = wallet(72);
    let mut rig = Rig::new(following(&[followed])).await;
    let (_, leg) = replay_a_recorded_leg_below_the_floor(&mut rig, followed, |model, n| {
        model.omit_logs.insert((n, 1));
    })
    .await;
    assert_eq!(rig.book().leg_fills.get(&leg), Some(&vec![2]));
    assert!(rig.book().stale.is_empty(), "{:?}", rig.book().stale);
    assert_eq!(stored_leg(&rig, followed).await, vec![(6_000_000, 2, 0)]);
}

#[tokio::test]
async fn a_late_replay_the_standby_answers_whole_keeps_the_recorded_leg_at_its_revision() {
    let followed = wallet(73);
    let mut rig = Rig::new(following(&[followed])).await;
    let (_, leg) = replay_a_recorded_leg_below_the_floor(&mut rig, followed, |model, n| {
        // Every sweep lacks the fill; only the standby has it by block hash.
        model.range_omit_logs.insert((n, 1));
        model.hot_omit_logs.insert((n, 1));
    })
    .await;
    assert_eq!(rig.book().leg_fills.get(&leg), Some(&vec![2]));
    assert!(rig.book().stale.is_empty(), "{:?}", rig.book().stale);
    assert!(rig.book().finals.contains(&leg));
    assert_eq!(stored_leg(&rig, followed).await, vec![(6_000_000, 2, 0)]);
}

#[tokio::test]
async fn a_late_replay_that_adds_a_fill_to_a_recorded_leg_revises_it() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    // Two fills of one taker leg, of which the feed delivers only the first.
    let first = Spec::fill(941, wallet(95), None, 7, 2_000_000);
    let second = Spec::fill(941, wallet(95), None, 7, 4_000_000);
    let n = rig.block_with(vec![first.clone(), second], false).await;
    let note = {
        let model = rig.model();
        model.log_json(n, 0, &first, false, &model.hash_of(n))
    };
    let sent = rig.hot.notify(
        |params| is_logs(params) && matches(&params[1], &first),
        note,
    );
    assert_eq!(sent, 1);
    let leg = first.leg();
    rig.until_quiet("the first fill is recorded", 10, |rig| {
        rig.book().leg_fills.contains_key(&leg)
    })
    .await;
    assert_eq!(rig.book().leg_fills.get(&leg), Some(&vec![1]));
    rig.kill().await;
    assert!(rig.cursor() < n, "the leg is still pending");
    rig.down((0..450).map(|_| Vec::new()).collect());
    rig.model().fail_sweeps = true;
    rig.start_live().await;
    for _ in 0..30 {
        rig.tick().await;
    }
    rig.model().fail_sweeps = false;
    rig.until("finality passes the leg", 60, |rig| rig.cursor() >= n)
        .await;
    assert_eq!(
        rig.book().leg_fills.get(&leg),
        Some(&vec![1, 2]),
        "the replay revises the leg with the fill it adds"
    );
    assert!(rig.book().stale.is_empty(), "{:?}", rig.book().stale);
    assert!(rig.book().finals.contains(&leg));
}

#[tokio::test]
async fn a_row_an_identical_replay_rewrote_is_retracted_by_a_reorg_while_down() {
    let followed = wallet(74);
    let mut rig = Rig::new(following(&[followed])).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    let fill = Spec::fill(974, followed, Some(wallet(75)), 7, 2_000_000);
    let n = rig.block(vec![fill.clone()]).await;
    rig.block(Vec::new()).await;
    assert_eq!(stored_leg(&rig, followed).await, vec![(2_000_000, 1, 0)]);
    rig.kill().await;
    assert!(rig.cursor() < n, "the leg is still pending");

    // The restart's backfill replays the leg as it was; the sweeps wait, so finality stays
    // below it until the next stop.
    rig.model().fail_sweeps = true;
    rig.start_live().await;
    for _ in 0..30 {
        rig.second().await;
    }
    assert!(rig.cursor() < n);
    let replayed: Vec<(i64, u16)> = stored_leg(&rig, followed)
        .await
        .into_iter()
        .map(|(shares, fills, _)| (shares, fills))
        .collect();
    assert_eq!(replayed, vec![(2_000_000, 1)]);
    rig.kill().await;

    // A reorg drops the fill while the task is down.
    rig.model().reorg(n, &[974]);
    rig.model().fail_sweeps = false;
    rig.start_live().await;
    rig.until("finality passes the reorged block", 60, |rig| {
        rig.cursor() >= n
    })
    .await;
    assert_eq!(rig.stored_fills(followed).await, Vec::new());
    assert_eq!(rig.retractions(&fill.leg()), 1);
}

/// Stores `row` again, current at `revision`, as a write the engine never committed before a
/// crash would have left it.
async fn store_uncommitted(rig: &Rig, row: Fill, revision: u16) {
    use polyzing_store::chain::ChainStore as _;
    let row = Fill {
        revision,
        state: FillState::Current,
        ..row
    };
    rig.store.record_fills(vec![row]).await.unwrap();
}

#[tokio::test]
async fn a_row_newer_than_the_engines_record_is_retracted_by_a_reorg_while_down() {
    let followed = wallet(76);
    let mut rig = Rig::new(following(&[followed])).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    let fill = Spec::fill(976, followed, Some(wallet(77)), 7, 2_000_000);
    let n = rig.block(vec![fill.clone()]).await;
    rig.block(Vec::new()).await;
    let row = rig.stored_fills(followed).await.remove(0);
    rig.kill().await;
    assert!(rig.cursor() < n, "the leg is still pending");
    store_uncommitted(&rig, row, 3).await;

    rig.model().reorg(n, &[976]);
    rig.start_live().await;
    rig.until("finality passes the reorged block", 60, |rig| {
        rig.cursor() >= n
    })
    .await;
    assert_eq!(rig.stored_fills(followed).await, Vec::new());
    assert_eq!(rig.retractions(&fill.leg()), 1);
}

#[tokio::test]
async fn a_row_back_at_a_hash_the_engine_holds_retracted_is_retracted_once_that_hash_is_gone() {
    let followed = wallet(78);
    let mut rig = Rig::new(following(&[followed])).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    let fill = Spec::fill(978, followed, Some(wallet(79)), 7, 2_000_000);
    let n = rig.block(vec![fill.clone()]).await;
    rig.block(Vec::new()).await;
    let row = rig.stored_fills(followed).await.remove(0);
    // A removal the engine records, then a reinstatement of the row at the same hash that it
    // never committed, and a reorg while the task is down.
    let old = rig.model().hash_of(n);
    rig.removed(n, &old, std::slice::from_ref(&fill)).await;
    assert_eq!(rig.retractions(&fill.leg()), 1);
    assert_eq!(rig.stored_fills(followed).await, Vec::new());
    rig.kill().await;
    assert!(rig.cursor() < n, "the leg's block is not final yet");
    store_uncommitted(&rig, row, 2).await;
    rig.model().reorg(n, &[978]);

    rig.start_live().await;
    rig.until("finality passes the reorged block", 60, |rig| {
        rig.cursor() >= n
    })
    .await;
    assert_eq!(rig.stored_fills(followed).await, Vec::new());
}

#[tokio::test]
async fn a_live_removal_after_a_restart_retracts_a_row_newer_than_the_replay() {
    let followed = wallet(80);
    let mut rig = Rig::new(following(&[followed])).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    let fill = Spec::fill(980, followed, Some(wallet(81)), 7, 2_000_000);
    let n = rig.block(vec![fill.clone()]).await;
    rig.block(Vec::new()).await;
    let row = rig.stored_fills(followed).await.remove(0);
    rig.kill().await;
    assert!(rig.cursor() < n, "the leg is still pending");
    store_uncommitted(&rig, row, 3).await;

    // The restart replays the leg; the sweeps wait, so it stays pending until its block is
    // removed live.
    rig.model().fail_sweeps = true;
    rig.start_live().await;
    let old = rig.model().hash_of(n);
    rig.model().reorg(n, &[980]);
    rig.removed(n, &old, std::slice::from_ref(&fill)).await;
    assert_eq!(rig.retractions(&fill.leg()), 1);
    assert_eq!(rig.stored_fills(followed).await, Vec::new());

    rig.model().fail_sweeps = false;
    rig.until("finality passes the reorged block", 60, |rig| {
        rig.cursor() >= n
    })
    .await;
    assert_eq!(rig.stored_fills(followed).await, Vec::new());
}

/// Kills the task once finality has stepped, mines `blocks` and then 450 empty ones while it is
/// down, and starts it again, so the restart's first sweep hands the logs of `blocks` on as late
/// ones. Block `gated`'s header, which the sweep's second phase reads, stays out until the test
/// releases it. Returns the first of `blocks` once that read is out.
async fn a_late_round_with_its_check_out(
    rig: &mut Rig,
    blocks: Vec<Vec<Spec>>,
    gated: usize,
) -> u64 {
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.kill().await;
    let first = rig.model().head + 1;
    let gated = first + u64::try_from(gated).unwrap();
    let mut blocks = blocks;
    blocks.extend((0..450).map(|_| Vec::new()));
    rig.down(blocks);
    {
        let mut model = rig.model();
        model.hang_headers.insert(gated);
        model.fail_sweeps = true;
    }
    rig.start_live().await;
    // The fakes keep sending the head, so no socket closes while the round's check is out: what
    // is sent to its subscriptions meanwhile would be lost, and time passing until another
    // carries them lets the hung check time out on both providers.
    for _ in 0..30 {
        rig.tick_alive().await;
    }
    let (hot_from, standby_from) = (rig.hot.calls().len(), rig.standby.calls().len());
    rig.model().fail_sweeps = false;
    let asked = |rig: &Rig| {
        asked_header(&rig.hot, hot_from, gated) || asked_header(&rig.standby, standby_from, gated)
    };
    for _ in 0..60 {
        if asked(rig) {
            break;
        }
        rig.tick_alive().await;
    }
    assert!(asked(rig), "the round's check of block {gated} is out");
    // The sweeps after this round fail until the test lets them run.
    rig.model().fail_sweeps = true;
    first
}

/// How many logs the ledger took at `hash`.
fn ledger_at(rig: &Rig, hash: &str) -> usize {
    rig.book()
        .ledger_trace
        .iter()
        .filter(|key| key.block_hash.to_string() == hash)
        .count()
}

#[tokio::test]
async fn a_removal_while_a_rounds_checks_are_out_keeps_its_late_logs_out_and_finality_below() {
    let followed = wallet(82);
    let mut rig = Rig::new(following(&[followed])).await;
    // A fill of the followed wallet in block c, whose header the round reads, and a transfer to
    // it in block b after it, whose header it does not.
    let fill = Spec::fill(983, followed, Some(wallet(83)), 7, 2_000_000);
    let transfer = Spec::transfer(982, wallet(83), followed, 9, 3_000_000);
    let c = a_late_round_with_its_check_out(
        &mut rig,
        vec![vec![fill.clone()], vec![transfer.clone()]],
        0,
    )
    .await;
    let b = c + 1;

    // While the check is out, a reorg moves block b's transfer to a new hash, and its removal
    // arrives.
    let old_b = rig.model().hash_of(b);
    rig.model().reorg(b, &[]);
    let read = rig.stats().logs_read;
    let removal = rig.model().log_json(b, 0, &transfer, true, &old_b);
    // The restart's subscriptions may not all be in place yet.
    rig.notify_until(
        "the removal is read",
        |params| is_logs(params) && matches(&params[1], &transfer),
        &removal,
        |stats| stats.logs_read > read,
    )
    .await;
    // Released, the check's hung request times out, the other provider answers, and the round
    // ends with a finality step.
    rig.model().hang_headers.clear();
    let before = rig.cursor();
    for _ in 0..120 {
        if rig.cursor() > before {
            break;
        }
        rig.tick().await;
    }
    assert_eq!(rig.cursor(), c, "finality stays below the removed block");
    assert_eq!(
        ledger_at(&rig, &old_b),
        0,
        "the ledger took nothing at the removed hash"
    );
    assert_eq!(rig.alerts(&fill.leg()), 1, "block c's fill is final");
    assert_eq!(size(&rig, followed, 9), 0);

    // A canonical sweep takes the transfer once, at its new hash.
    rig.model().fail_sweeps = false;
    rig.until("finality passes block b", 60, |rig| rig.cursor() >= b)
        .await;
    let new_b = rig.model().hash_of(b);
    assert_eq!((ledger_at(&rig, &old_b), ledger_at(&rig, &new_b)), (0, 1));
    assert_eq!(size(&rig, followed, 9), 3_000_000);
    assert_eq!(rig.alerts(&fill.leg()), 1);
}

#[tokio::test]
async fn a_late_log_whose_checked_header_shows_another_hash_waits_for_a_canonical_sweep() {
    let followed = wallet(84);
    let mut rig = Rig::new(following(&[followed])).await;
    let fill = Spec::fill(984, followed, Some(wallet(85)), 7, 2_000_000);
    let transfer = Spec::transfer(985, wallet(85), followed, 9, 3_000_000);
    let d = a_late_round_with_its_check_out(&mut rig, vec![vec![fill.clone(), transfer]], 0).await;
    // While the check is out, a reorg moves block d's logs to a new hash; no removal arrives,
    // and the header the round reads shows the new hash.
    let old = rig.model().hash_of(d);
    rig.model().reorg(d, &[]);
    let (hot_from, standby_from) = (rig.hot.calls().len(), rig.standby.calls().len());
    rig.model().hang_headers.clear();
    for _ in 0..120 {
        if asked_header(&rig.hot, hot_from, d) || asked_header(&rig.standby, standby_from, d) {
            break;
        }
        rig.tick().await;
    }
    rig.settle().await;
    assert_eq!(
        ledger_at(&rig, &old),
        0,
        "the ledger took nothing at the old hash"
    );
    assert_eq!(rig.book().leg_fills.get(&fill.leg()), None, "no envelope");
    assert_eq!(rig.stored_fills(followed).await, Vec::new());
    assert!(rig.cursor() < d, "finality stays below the block");

    rig.model().fail_sweeps = false;
    rig.until("finality passes the block", 60, |rig| rig.cursor() >= d)
        .await;
    let new = rig.model().hash_of(d);
    assert_eq!((ledger_at(&rig, &old), ledger_at(&rig, &new)), (0, 2));
    assert_eq!(rig.alerts(&fill.leg()), 1);
    let stored = rig.stored_fills(followed).await;
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].block_hash.to_string(), new);
    assert_eq!(size(&rig, followed, 9), 3_000_000);
}

#[tokio::test]
async fn a_retried_gap_backfill_keeps_the_start_it_owes_so_the_sweeps_deliver_first() {
    let followed = wallet(86);
    let outside = wallet(87);
    let mut rig = Rig::new(following(&[followed])).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    let start = rig.model().head;
    // The log subscriptions drop and are refused for 300 blocks while the heads come in. The
    // gap's backfill then reaches 200 blocks back: the first two transfers are the sweeps' to
    // deliver, the third is the backfill's. Out of order the balance goes negative. The sweeps
    // wait throughout, and the gap's first backfill fails.
    {
        let mut model = rig.model();
        model.fail_sweeps = true;
        model.refuse_logs = true;
        model.fail_backfill_of = Some(followed);
    }
    for fake in [&rig.hot, &rig.standby] {
        fake.drop_connections();
    }
    for offset in 1..=300_u64 {
        let logs = match offset {
            10 => vec![Spec::transfer(986, outside, followed, 19, 1_000_000)],
            50 => vec![Spec::transfer(987, followed, outside, 19, 600_000)],
            250 => vec![Spec::transfer(988, followed, outside, 19, 400_000)],
            _ => Vec::new(),
        };
        rig.block_with(logs, false).await;
    }
    let (hot_from, standby_from) = (rig.hot.calls().len(), rig.standby.calls().len());
    rig.model().refuse_logs = false;
    // The backfill of each of the three subscriptions, clamped to the window, fails on one
    // provider and then the other.
    let failed = |rig: &Rig| {
        ranges_of(&rig.hot, hot_from, followed, start + 50) >= 3
            && ranges_of(&rig.standby, standby_from, followed, start + 50) >= 3
    };
    for _ in 0..60 {
        if failed(&rig) {
            break;
        }
        rig.tick().await;
    }
    assert!(failed(&rig), "the gap's backfill failed");
    rig.tick().await;
    rig.model().fail_backfill_of = None;
    // Its retry succeeds while the sweeps still wait.
    for _ in 0..30 {
        rig.tick().await;
    }
    rig.model().fail_sweeps = false;
    let last = rig.model().head;
    rig.until("finality catches up", 60, |rig| rig.cursor() >= last)
        .await;
    let trace = rig.book().pair_trace[&(followed, token(19))].clone();
    let order: Vec<(u64, u64)> = trace
        .iter()
        .map(|(block, index, _)| (*block, *index))
        .collect();
    assert_eq!(
        order,
        vec![(start + 10, 0), (start + 50, 0), (start + 250, 0)],
        "{trace:?}"
    );
    assert!(trace.iter().all(|(.., balance)| *balance >= 0), "{trace:?}");
    assert_eq!(size(&rig, followed, 19), 0);
}

/// Records a followed wallet's two-fill leg and replays it 450 blocks later, below the floor,
/// with every sweep lacking its second fill and the standby failing every read by block hash:
/// the leg is in doubt, and only one provider can check it. Returns the leg's block and key.
async fn a_leg_in_doubt_one_provider_cannot_check(
    rig: &mut Rig,
    followed: polyzing_core::ids::Wallet,
) -> (u64, polyzing_core::event::fact::FactKey) {
    rig.start_live().await;
    let first = Spec::fill(974, followed, Some(wallet(71)), 7, 2_000_000);
    let second = Spec::fill(974, followed, Some(wallet(71)), 7, 4_000_000);
    let n = rig.block(vec![first.clone(), second]).await;
    rig.block(Vec::new()).await;
    let leg = first.leg();
    assert_eq!(rig.book().leg_fills.get(&leg), Some(&vec![2]));
    rig.kill().await;
    assert!(rig.cursor() < n, "the leg is still pending");
    rig.down((0..450).map(|_| Vec::new()).collect());
    {
        let mut model = rig.model();
        model.range_omit_logs.insert((n, 1));
        model.standby_fails_logs_at = true;
        model.fail_sweeps = true;
    }
    rig.start_live().await;
    for _ in 0..30 {
        rig.tick().await;
    }
    rig.model().fail_sweeps = false;
    for _ in 0..30 {
        rig.block(Vec::new()).await;
    }
    assert!(rig.cursor() < n, "finality waits below the leg in doubt");
    (n, leg)
}

#[tokio::test]
async fn a_leg_in_doubt_one_provider_cannot_check_holds_finality_only_up_to_the_cap() {
    let followed = wallet(74);
    let mut rig = Rig::new(following(&[followed])).await;
    let (n, leg) = a_leg_in_doubt_one_provider_cannot_check(&mut rig, followed).await;
    // 400 blocks of the head after the leg went in doubt, at the restart, it is given up.
    let from = rig.model().head;
    rig.until("finality passes the leg", 420, |rig| rig.cursor() >= n)
        .await;
    let held = rig.model().head - from;
    assert!((340..=400).contains(&held), "held {held} more blocks");
    assert_eq!(rig.book().leg_fills.get(&leg), Some(&vec![2]));
    assert!(rig.book().stale.is_empty(), "{:?}", rig.book().stale);
    assert_eq!(stored_leg(&rig, followed).await, vec![(6_000_000, 2, 0)]);
}

#[tokio::test]
async fn a_leg_in_doubt_whose_wallet_is_no_longer_followed_stops_holding_finality() {
    let followed = wallet(75);
    let kept = wallet(76);
    let mut rig = Rig::new(following(&[followed, kept])).await;
    let (n, leg) = a_leg_in_doubt_one_provider_cannot_check(&mut rig, followed).await;
    rig.set_interest(following(&[kept]));
    rig.until("finality passes the leg", 30, |rig| rig.cursor() >= n)
        .await;
    assert_eq!(rig.book().leg_fills.get(&leg), Some(&vec![2]));
    assert!(rig.book().stale.is_empty(), "{:?}", rig.book().stale);
    assert_eq!(stored_leg(&rig, followed).await, vec![(6_000_000, 2, 0)]);
}

#[tokio::test]
async fn a_final_logs_removal_replayed_after_the_chain_went_idle_arrives_late() {
    let followed = wallet(78);
    let mut rig = Rig::new(following(&[followed])).await;
    rig.start_live().await;
    let transfer = Spec::transfer(978, wallet(79), followed, 19, 3_000_000);
    let m = rig.block(vec![transfer.clone()]).await;
    rig.until("finality reaches the finalized block", 30, |rig| {
        rig.cursor() >= m && rig.cursor() == rig.model().finalized()
    })
    .await;
    assert_eq!(size(&rig, followed, 19), 3_000_000);
    let hash = rig.model().hash_of(m);
    // No rule needs the chain for a while, so the task drops its sequencer, then a rule needs
    // the wallet again.
    rig.set_interest(SourceInterest::default());
    rig.until_quiet("the feed closes", 10, |rig| !rig.stats().connected)
        .await;
    eventually("the sockets close", || rig.hot.subscriptions().is_empty()).await;
    rig.set_interest(following(&[followed]));
    let carries = |rig: &Rig| {
        rig.hot
            .subscriptions()
            .iter()
            .any(|params| is_logs(params) && matches(&params[1], &transfer))
    };
    rig.until_quiet("the wallet's transfers are subscribed", 20, carries)
        .await;
    // A provider replays the final log's removal: it is late, never a reorg of a final block.
    let note = rig.model().log_json(m, 0, &transfer, true, &hash);
    let sent = rig.hot.notify(
        |params| is_logs(params) && matches(&params[1], &transfer),
        note,
    );
    assert_eq!(sent, 1);
    rig.until("the removal arrives", 10, |rig| {
        !rig.book().late_arrivals.is_empty()
    })
    .await;
    assert_eq!(rig.book().late_arrivals, vec![(m, 0)]);
    assert_eq!(size(&rig, followed, 19), 3_000_000);
}

#[tokio::test]
async fn a_wallet_whose_held_log_lapses_stays_exact_as_the_sweep_hands_the_log_late() {
    let followed = wallet(86);
    let outside = wallet(87);
    let mut rig = Rig::new(following(&[followed])).await;
    rig.start_live().await;
    let earlier = Spec::transfer(986, outside, followed, 18, 1_000_000);
    let m = rig.block(vec![earlier]).await;
    rig.until("finality passes the first transfer", 30, |rig| {
        rig.cursor() >= m
    })
    .await;
    assert_eq!(size(&rig, followed, 18), 1_000_000);
    rig.kill().await;
    rig.down((0..100).map(|_| Vec::new()).collect());
    // The wallet's backfill fails until it is given up, and the sweeps fail: the wallet waits
    // for them, its live logs held and none released.
    {
        let mut model = rig.model();
        model.fail_sweeps = true;
        model.fail_backfill_of = Some(followed);
    }
    rig.start_live().await;
    for _ in 0..40 {
        rig.second().await;
    }
    let held = Spec::transfer(987, followed, outside, 18, 400_000);
    let n = rig.block(vec![held]).await;
    // 400 blocks on, the sequencer lets the held log lapse.
    for _ in 0..410 {
        rig.block(Vec::new()).await;
    }
    assert!(rig.cursor() < n, "finality waited for the sweeps");
    {
        let mut model = rig.model();
        model.fail_sweeps = false;
        model.fail_backfill_of = None;
    }
    rig.until("finality passes the held transfer", 120, |rig| {
        rig.cursor() >= n
    })
    .await;
    // The sweep that finality waited for handed the lapsed log to the ledger as a late one, once
    // and in order: the position is exact, not `Unknown(finality_stalled)`.
    assert_eq!(size(&rig, followed, 18), 600_000);
    let book = rig.book();
    assert!(book.stalled.is_empty(), "{:?}", book.stalled);
    assert_eq!(
        book.positions
            .get(&(followed, token(18)))
            .map(|position| &position.state),
        Some(&PositionState::Known)
    );
    assert_eq!(
        book.pair_trace.get(&(followed, token(18))),
        Some(&vec![(m, 0, 1_000_000), (n, 0, 600_000)])
    );
    assert!(book.unordered.is_empty(), "{:?}", book.unordered);
}

/// `followed` holds 1,000,000 of token 18 from a transfer from `wallet(87)` final at `m`. After a
/// restart its backfill and the sweeps fail, so its live logs are held: block `n` holds `held`
/// alone. Returns `(m, n)`.
async fn held_after_a_restart(rig: &mut Rig, followed: Wallet, held: Vec<Spec>) -> (u64, u64) {
    rig.start_live().await;
    let earlier = Spec::transfer(held[0].tx + 1_000, wallet(87), followed, 18, 1_000_000);
    let m = rig.block(vec![earlier]).await;
    rig.until("finality passes the first transfer", 30, |rig| {
        rig.cursor() >= m
    })
    .await;
    assert_eq!(size(rig, followed, 18), 1_000_000);
    rig.kill().await;
    rig.down((0..100).map(|_| Vec::new()).collect());
    {
        let mut model = rig.model();
        model.fail_sweeps = true;
        model.fail_backfill_of = Some(followed);
    }
    rig.start_live().await;
    // The backfill is given up meanwhile; the heads keep the sockets open.
    for _ in 0..40 {
        rig.tick_alive().await;
    }
    let n = rig.block(held).await;
    (m, n)
}

/// As [`held_after_a_restart`]; then 400 blocks on the sequencer has let `held` lapse, `fault`
/// is applied to the model, and the sweeps and the backfill work again. Returns `(m, n)`.
async fn a_held_log_lapses(
    rig: &mut Rig,
    followed: Wallet,
    held: Vec<Spec>,
    fault: impl FnOnce(&Rig, u64),
) -> (u64, u64) {
    let (m, n) = lapsed_while_sweeps_fail(rig, followed, held).await;
    fault(rig, n);
    sweeps_work_again(rig);
    (m, n)
}

/// As [`held_after_a_restart`]; then 400 blocks on, the sweeps still failing, the sequencer has
/// let `held` lapse. Returns `(m, n)`.
async fn lapsed_while_sweeps_fail(rig: &mut Rig, followed: Wallet, held: Vec<Spec>) -> (u64, u64) {
    let (m, n) = held_after_a_restart(rig, followed, held).await;
    for _ in 0..400 {
        rig.block(Vec::new()).await;
    }
    rig.until("the held log lapses", 30, |rig| {
        rig.book().lapsed.contains(&(n, followed))
    })
    .await;
    assert!(rig.cursor() < n, "finality waited for the sweeps");
    (m, n)
}

fn sweeps_work_again(rig: &Rig) {
    let mut model = rig.model();
    model.fail_sweeps = false;
    model.fail_backfill_of = None;
}

/// A lapsed held log the range leaves out is asked for by its block's hash, and reaches the ledger
/// late, once and in order, before finality passes its block: the position stays exact.
#[tokio::test]
async fn a_held_log_that_lapses_where_the_range_omits_it_is_recovered() {
    let followed = wallet(88);
    let mut rig = Rig::new(following(&[followed])).await;
    let held = Spec::transfer(988, followed, wallet(87), 18, 400_000);
    let (m, n) = a_held_log_lapses(&mut rig, followed, vec![held], |rig, n| {
        rig.model().range_omit_logs.insert((n, 0));
    })
    .await;
    rig.until("finality passes the held transfer", 120, |rig| {
        rig.cursor() >= n
    })
    .await;
    assert_eq!(size(&rig, followed, 18), 600_000);
    let book = rig.book();
    assert!(book.stalled.is_empty(), "{:?}", book.stalled);
    assert_eq!(
        book.positions
            .get(&(followed, token(18)))
            .map(|position| &position.state),
        Some(&PositionState::Known)
    );
    assert_eq!(
        book.pair_trace.get(&(followed, token(18))),
        Some(&vec![(m, 0, 1_000_000), (n, 0, 600_000)])
    );
    assert!(book.unordered.is_empty(), "{:?}", book.unordered);
}

/// A lapsed held log no provider returns, by range or by its canonical block's hash, stalls its
/// wallet, and finality goes on: the position is never left `Known` and wrong.
#[tokio::test]
async fn a_held_log_that_lapses_where_no_provider_returns_it_stalls_its_wallet() {
    let followed = wallet(89);
    let mut rig = Rig::new(following(&[followed])).await;
    let held = Spec::transfer(989, followed, wallet(87), 18, 400_000);
    let (m, n) = a_held_log_lapses(&mut rig, followed, vec![held], |rig, n| {
        rig.model().omit_logs.insert((n, 0));
    })
    .await;
    rig.until("finality passes the held transfer", 120, |rig| {
        rig.cursor() >= n
    })
    .await;
    let book = rig.book();
    assert!(book.stalled.contains(&followed), "{:?}", book.stalled);
    assert_eq!(
        book.positions
            .get(&(followed, token(18)))
            .map(|position| &position.state),
        Some(&PositionState::Unknown(UnknownReason::FinalityStalled))
    );
    assert_eq!(
        book.pair_trace.get(&(followed, token(18))),
        Some(&vec![(m, 0, 1_000_000)])
    );
}

/// A followed wallet's fill, held until it lapsed and left out of the range, is asked for by its
/// block's hash: its leg alerts once, before finality passes its block.
#[tokio::test]
async fn a_held_fill_that_lapses_where_the_range_omits_it_alerts_its_leg() {
    let followed = wallet(91);
    let mut rig = Rig::new(following(&[followed])).await;
    let fill = Spec::fill(991, followed, Some(wallet(87)), 18, 2_000_000);
    let (_, n) = a_held_log_lapses(&mut rig, followed, vec![fill.clone()], |rig, n| {
        rig.model().range_omit_logs.insert((n, 0));
    })
    .await;
    rig.until("finality passes the held fill", 120, |rig| {
        rig.cursor() >= n
    })
    .await;
    assert_eq!(rig.alerts(&fill.leg()), 1);
    let book = rig.book();
    assert!(book.stalled.is_empty(), "{:?}", book.stalled);
    assert!(
        book.ledger_legs.contains(&fill.leg()),
        "{:?}",
        book.ledger_legs
    );
}

/// A lapsed held log whose block a reorg replaced is owed no more: the canonical block lacks it,
/// nothing is stalled and finality goes on.
#[tokio::test]
async fn a_held_log_that_lapses_in_a_block_a_reorg_replaced_is_owed_no_more() {
    let followed = wallet(89);
    let mut rig = Rig::new(following(&[followed])).await;
    let held = Spec::transfer(990, followed, wallet(87), 18, 400_000);
    let (m, n) = a_held_log_lapses(&mut rig, followed, vec![held], |rig, n| {
        rig.model().reorg(n, &[990]);
    })
    .await;
    rig.until("finality passes the reorged block", 120, |rig| {
        rig.cursor() >= n
    })
    .await;
    assert_eq!(size(&rig, followed, 18), 1_000_000);
    let book = rig.book();
    assert!(book.stalled.is_empty(), "{:?}", book.stalled);
    assert_eq!(
        book.positions
            .get(&(followed, token(18)))
            .map(|position| &position.state),
        Some(&PositionState::Known)
    );
    assert_eq!(
        book.pair_trace.get(&(followed, token(18))),
        Some(&vec![(m, 0, 1_000_000)])
    );
}

/// Two transfers of one held block lapse; the range returns the second and leaves the first out,
/// whose block is asked for by hash, `first_answer_omits` making the first by-hash answer leave
/// it out too. Returns `(m, n)` once finality passed the block.
async fn two_lapse_and_the_range_omits_the_first(
    rig: &mut Rig,
    followed: Wallet,
    first_answer_omits: bool,
) -> (u64, u64) {
    let held = vec![
        Spec::transfer(992, followed, wallet(87), 18, 400_000),
        Spec::transfer(993, followed, wallet(87), 18, 100_000),
    ];
    let (m, n) = a_held_log_lapses(rig, followed, held, |rig, n| {
        let mut model = rig.model();
        model.range_omit_logs.insert((n, 0));
        if first_answer_omits {
            model.hash_omit_once.insert((n, 0));
        }
    })
    .await;
    rig.until("finality passes the held transfers", 120, |rig| {
        rig.cursor() >= n
    })
    .await;
    (m, n)
}

/// Asserts that `followed`'s two lapsed transfers at `n` reached the ledger once each, in order,
/// after the one at `m`, with nothing stalled.
fn both_once_in_order(rig: &Rig, followed: Wallet, m: u64, n: u64) {
    assert_eq!(size(rig, followed, 18), 500_000);
    let book = rig.book();
    assert!(book.stalled.is_empty(), "{:?}", book.stalled);
    assert_eq!(
        book.pair_trace.get(&(followed, token(18))),
        Some(&vec![(m, 0, 1_000_000), (n, 0, 600_000), (n, 1, 500_000)])
    );
    assert!(book.unordered.is_empty(), "{:?}", book.unordered);
    assert!(book.after_final.is_empty(), "{:?}", book.after_final);
}

/// The range returns one lapsed log and leaves out another of the same block, whose by-hash ask
/// returns both: each reaches the ledger once.
#[tokio::test]
async fn a_lapsed_log_the_range_omits_beside_one_it_returns_reaches_the_ledger_once() {
    let followed = wallet(92);
    let mut rig = Rig::new(following(&[followed])).await;
    let (m, n) = two_lapse_and_the_range_omits_the_first(&mut rig, followed, false).await;
    both_once_in_order(&rig, followed, m, n);
}

/// A by-hash answer that brings another log of the block but not the lapsed one is no proof the
/// lapsed one is missing: the next provider is asked, and both reach the ledger once.
#[tokio::test]
async fn a_lapsed_log_one_by_hash_answer_leaves_out_is_asked_of_the_next_provider() {
    let followed = wallet(93);
    let mut rig = Rig::new(following(&[followed])).await;
    let (m, n) = two_lapse_and_the_range_omits_the_first(&mut rig, followed, true).await;
    assert!(
        rig.model().hash_omit_once.is_empty(),
        "precondition: a by-hash answer left the lapsed log out"
    );
    both_once_in_order(&rig, followed, m, n);
}

/// One provider answers a lapsed log's block by hash with the log marked removed under its
/// canonical hash: no recovery, so the next provider is asked, and the log reaches the ledger
/// once, in order.
#[tokio::test]
async fn a_lapsed_log_one_by_hash_answer_marks_removed_is_asked_of_the_next_provider() {
    let followed = wallet(88);
    let mut rig = Rig::new(following(&[followed])).await;
    let held = vec![
        Spec::transfer(992, followed, wallet(87), 18, 400_000),
        Spec::transfer(993, followed, wallet(87), 18, 100_000),
    ];
    let (m, n) = a_held_log_lapses(&mut rig, followed, held, |rig, n| {
        let mut model = rig.model();
        model.range_omit_logs.insert((n, 0));
        model.hot_hash_removed.insert((n, 0));
    })
    .await;
    rig.until("finality passes the held transfers", 120, |rig| {
        rig.cursor() >= n
    })
    .await;
    both_once_in_order(&rig, followed, m, n);
}

/// `followed`'s held logs `held` at `n` lapse, the first a transfer the range leaves out, and
/// so do `next` at `n + 1`, sent live unless `next_live` is false: then the sweep finds them
/// below the late floor. While block `n` is asked for by hash, a removal names its hash for every
/// log of it, so the round takes them from no one. `then_missing` leaves the first out of every
/// answer after. Returns `(m, n)` once that round is done.
async fn a_removal_defers_a_lapsed_transfer(
    rig: &mut Rig,
    followed: Wallet,
    held: Vec<Spec>,
    next: Vec<Spec>,
    next_live: bool,
    then_missing: bool,
) -> (u64, u64) {
    let (m, n) = held_after_a_restart(rig, followed, held.clone()).await;
    let later = rig.block_with(next, next_live).await;
    assert_eq!(later, n + 1);
    // Past the late floor: what the sweep finds at `n + 1` is late.
    while rig.model().head <= later + 400 {
        rig.block(Vec::new()).await;
    }
    rig.until("the held logs lapse", 30, |rig| {
        let book = rig.book();
        book.lapsed.contains(&(n, followed))
            && (!next_live || book.lapsed.contains(&(later, followed)))
    })
    .await;
    assert!(
        rig.cursor() < n,
        "precondition: finality waited for the sweeps"
    );
    let (hot_from, standby_from) = (rig.hot.calls().len(), rig.standby.calls().len());
    {
        let mut model = rig.model();
        model.range_omit_logs.insert((n, 0));
        model.hang_headers.insert(n);
        model.fail_sweeps = false;
        model.fail_backfill_of = None;
    }
    let asked = |rig: &Rig| {
        asked_header(&rig.hot, hot_from, n) || asked_header(&rig.standby, standby_from, n)
    };
    for _ in 0..60 {
        if asked(rig) {
            break;
        }
        rig.tick_alive().await;
    }
    assert!(asked(rig), "precondition: the check of block {n} is out");
    let hash = rig.model().hash_of(n);
    let removed: Vec<(usize, Spec)> = held.into_iter().enumerate().collect();
    rig.removed_quietly(n, &hash, &removed).await;
    // Released before the hung read times out, the other provider answers the check.
    rig.model().hang_headers.clear();
    for _ in 0..120 {
        if rig.stats().jobs == 0 {
            break;
        }
        rig.tick_alive().await;
    }
    assert_eq!(rig.stats().jobs, 0, "precondition: the round is done");
    if then_missing {
        rig.model().omit_logs.insert((n, 0));
    }
    (m, n)
}

/// As [`a_removal_defers_a_lapsed_transfer`] with transfers of one pair of `followed`'s, one at
/// `n` and one held at `n + 1`; returns `(m, n)` once finality passed both.
async fn a_removal_defers_the_earlier_of_two_lapsed(
    rig: &mut Rig,
    followed: Wallet,
    then_missing: bool,
) -> (u64, u64) {
    let first = Spec::transfer(970, wallet(87), followed, 18, 400_000);
    let second = Spec::transfer(971, followed, wallet(87), 18, 100_000);
    let (m, n) = a_removal_defers_a_lapsed_transfer(
        rig,
        followed,
        vec![first],
        vec![second],
        true,
        then_missing,
    )
    .await;
    rig.until("finality passes both transfers", 120, |rig| {
        rig.cursor() > n
    })
    .await;
    (m, n)
}

/// The ledger keys of the logs of block `n` it took, in order.
fn taken_at(rig: &Rig, n: u64) -> Vec<LogKey> {
    let hash: BlockHash = rig.model().hash_of(n).parse().unwrap();
    rig.book()
        .ledger_trace
        .iter()
        .filter(|key| key.block_hash == hash)
        .copied()
        .collect()
}

/// The later of two lapsed transfers of one pair comes late while a removal defers the earlier:
/// the later reaches the ledger at once, and the earlier, which can no longer come in order, is
/// given up with the wallet stalled. The ledger never takes the earlier after the later, nothing
/// waits for it and finality passes both.
#[tokio::test]
async fn a_lapsed_transfer_a_later_one_of_its_pair_passes_is_given_up_with_its_wallet_stalled() {
    let followed = wallet(89);
    let mut rig = Rig::new(following(&[followed])).await;
    let (_, n) = a_removal_defers_the_earlier_of_two_lapsed(&mut rig, followed, false).await;
    assert_eq!(rig.stats().lapsed_owed, 0);
    assert!(taken_at(&rig, n).is_empty(), "{:?}", taken_at(&rig, n));
    assert_eq!(taken_at(&rig, n + 1).len(), 1);
    let book = rig.book();
    assert!(book.stalled.contains(&followed), "{:?}", book.stalled);
    assert!(book.unordered.is_empty(), "{:?}", book.unordered);
    assert!(book.after_final.is_empty(), "{:?}", book.after_final);
}

/// The earlier lapsed transfer a removal deferred is missing from the next round's answers too:
/// it stalls the wallet and holds the later one of its pair back no more, so finality passes
/// both.
#[tokio::test]
async fn a_deferred_lapsed_transfer_found_missing_lets_the_later_one_of_its_pair_go() {
    let followed = wallet(86);
    let mut rig = Rig::new(following(&[followed])).await;
    let (_, n) = a_removal_defers_the_earlier_of_two_lapsed(&mut rig, followed, true).await;
    assert_eq!(rig.stats().lapsed_owed, 0);
    let book = rig.book();
    assert!(book.stalled.contains(&followed), "{:?}", book.stalled);
    assert!(
        !book
            .pair_trace
            .get(&(followed, token(18)))
            .is_some_and(|trace| trace.iter().any(|(block, ..)| *block == n)),
        "{:?}",
        book.pair_trace
    );
    assert!(book.unordered.is_empty(), "{:?}", book.unordered);
}

/// The later transfer of a pair goes to the ledger past an earlier lapsed one, given up, while
/// another lapsed log of the deferred block keeps finality below both; then a removal names the
/// later one's block, at a head that stays where it is. The next sweep finds it canonical again:
/// the ledger took it once, and finality passes it.
#[tokio::test]
async fn a_later_transfer_a_removal_names_after_it_passed_a_given_up_lapse_is_taken_once() {
    let followed = wallet(84);
    let mut rig = Rig::new(following(&[followed])).await;
    let first = Spec::transfer(970, wallet(87), followed, 18, 400_000);
    let beside = Spec::transfer(972, followed, wallet(87), 19, 50_000);
    let second = Spec::transfer(971, followed, wallet(87), 18, 100_000);
    let (_, n) = a_removal_defers_a_lapsed_transfer(
        &mut rig,
        followed,
        vec![first, beside],
        vec![second.clone()],
        true,
        false,
    )
    .await;
    let later = n + 1;
    assert!(
        rig.cursor() < n,
        "precondition: the deferred transfer beside keeps finality below block {n}"
    );
    assert!(
        rig.book().stalled.contains(&followed),
        "precondition: the earlier transfer was given up"
    );
    assert_eq!(
        taken_at(&rig, later).len(),
        1,
        "precondition: the later one was taken"
    );
    let head = rig.model().head;
    let hash = rig.model().hash_of(later);
    rig.removed_quietly(later, &hash, &[(0, second)]).await;
    for _ in 0..120 {
        if rig.cursor() > later && rig.stats().jobs == 0 {
            break;
        }
        rig.tick_alive().await;
    }
    assert_eq!(rig.model().head, head, "the head stayed where it was");
    assert!(
        rig.cursor() > later,
        "finality passed the later transfer: {}",
        rig.cursor()
    );
    assert_eq!(taken_at(&rig, later).len(), 1);
    assert_eq!(rig.stats().lapsed_owed, 0);
    let book = rig.book();
    assert!(book.unordered.is_empty(), "{:?}", book.unordered);
    assert!(book.after_final.is_empty(), "{:?}", book.after_final);
}

/// The earlier transfer of a pair, given up once the later one went to the ledger past it, comes
/// back canonical in the next sweep's range while a sibling lapsed log of its block keeps finality
/// below both. The ledger then takes it after the later one, on a wallet already stalled: the
/// position stays unknown, each transfer is taken once, and finality passes both.
#[tokio::test]
async fn a_given_up_lapse_a_later_sweep_returns_after_the_later_transfer_leaves_the_position_unknown()
 {
    let followed = wallet(81);
    let mut rig = Rig::new(following(&[followed])).await;
    let first = Spec::transfer(970, wallet(87), followed, 18, 400_000);
    let beside = Spec::transfer(972, followed, wallet(87), 19, 50_000);
    let second = Spec::transfer(971, followed, wallet(87), 18, 100_000);
    let (_, n) = a_removal_defers_a_lapsed_transfer(
        &mut rig,
        followed,
        vec![first, beside],
        vec![second],
        true,
        false,
    )
    .await;
    let later = n + 1;
    assert!(
        rig.cursor() < n,
        "precondition: the deferred transfer beside keeps finality below block {n}"
    );
    assert!(
        rig.book().stalled.contains(&followed),
        "precondition: the earlier transfer was given up"
    );
    assert!(
        taken_at(&rig, n).is_empty(),
        "precondition: the earlier one was not taken"
    );
    assert_eq!(
        taken_at(&rig, later).len(),
        1,
        "precondition: the later one was taken"
    );
    let head = rig.model().head;
    let stalled_size = size(&rig, followed, 18);
    rig.model().range_omit_logs.clear();
    for _ in 0..120 {
        if rig.cursor() > later && rig.stats().jobs == 0 {
            break;
        }
        rig.tick_alive().await;
    }
    assert_eq!(rig.model().head, head, "the head stayed where it was");
    assert!(
        rig.cursor() > later,
        "finality passed both transfers: {}",
        rig.cursor()
    );
    assert_eq!(
        size(&rig, followed, 18),
        stalled_size,
        "the stalled position counts neither transfer again"
    );
    let earlier: Vec<LogKey> = taken_at(&rig, n)
        .into_iter()
        .filter(|key| key.log_index == 0)
        .collect();
    assert_eq!(
        earlier.len(),
        1,
        "precondition: the range returned the earlier transfer and the ledger took it once"
    );
    let taken_later = taken_at(&rig, later);
    assert_eq!(taken_later.len(), 1, "the later transfer was taken once");
    let book = rig.book();
    let at = |wanted: LogKey| book.ledger_trace.iter().position(|key| *key == wanted);
    assert!(
        at(taken_later[0]) < at(earlier[0]),
        "precondition: the ledger took the earlier transfer after the later one"
    );
    assert_eq!(
        book.positions
            .get(&(followed, token(18)))
            .map(|position| &position.state),
        Some(&PositionState::Unknown(UnknownReason::FinalityStalled)),
        "{:?}",
        book.positions.get(&(followed, token(18)))
    );
    assert_eq!(rig.stats().lapsed_owed, 0);
    assert!(book.unordered.is_empty(), "{:?}", book.unordered);
}

/// Block `n` holds `received`, sent live, and `sent`, missed live, both followed transfers; the
/// block's refetch fails on both providers and is given up, so the sweep hands `sent` to the
/// ledger late while block `n` is still retained. A fill of the followed `holder`'s in the
/// block before, whose row the store refuses, keeps finality below `n` until the test lets the
/// store work. Returns `n` and the key of `sent`.
async fn handed_late_inside_retention(
    rig: &mut Rig,
    holder: Wallet,
    received: &Spec,
    sent: &Spec,
) -> (u64, LogKey) {
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.faults().record_fills = true;
    let fill = Spec::fill(received.tx + 100, holder, Some(wallet(13)), 12, 1_000_000);
    rig.block(vec![fill]).await;
    {
        let mut model = rig.model();
        model.hot_fails_logs_at = true;
        model.standby_fails_logs_at = true;
    }
    let n = rig
        .block_picked(vec![received.clone(), sent.clone()], |spec| {
            spec.tx == received.tx
        })
        .await;
    // No next head comes: the fallback timer closes the block's group, and its refetch fails.
    for _ in 0..10 {
        if !taken_at(rig, n).is_empty() {
            break;
        }
        rig.second().await;
    }
    assert_eq!(
        taken_at(rig, n).len(),
        1,
        "precondition: the received transfer went out once its block's refetch was given up"
    );
    {
        let mut model = rig.model();
        model.hot_fails_logs_at = false;
        model.standby_fails_logs_at = false;
    }
    rig.until(
        "a sweep hands the transfer missed live on late",
        30,
        |rig| taken_at(rig, n).len() == 2,
    )
    .await;
    assert!(
        rig.cursor() < n,
        "precondition: the refused fill row keeps finality below block {n}"
    );
    let late = taken_at(rig, n)
        .into_iter()
        .find(|key| key.log_index == 1)
        .expect("precondition: the transfer missed live was taken");
    assert_eq!(
        rig.book().late_arrivals,
        Vec::new(),
        "precondition: no copy of it came live"
    );
    (n, late)
}

/// How many copies of the transaction of `key` the ledger held after each log of it it took
/// and each removal of one it was told of, in order.
fn copies_held(rig: &Rig, key: LogKey) -> Vec<i32> {
    let mut held = 0;
    rig.book()
        .ledger_moves
        .iter()
        .filter_map(|moved| match moved {
            Moved::Took(took) if took.tx == key.tx => {
                held += 1;
                Some(held)
            }
            Moved::Removed(removed) if removed.tx == key.tx => {
                held -= 1;
                Some(held)
            }
            Moved::Took(_) | Moved::Removed(_) => None,
        })
        .collect()
}

/// A transfer handed to the ledger late inside the retention window, because its block's
/// refetch was given up before it was seen, is removed at a head that stays where it is, and
/// the next sweep finds it canonical again: the ledger is told of the removal before it takes
/// the transfer again, so it never holds two copies, the position counts it once, and finality
/// passes it.
#[tokio::test]
async fn a_late_transfer_removed_and_included_again_inside_retention_is_held_once() {
    let followed = wallet(76);
    let mut rig = Rig::new(following(&[followed])).await;
    let received = Spec::transfer(960, wallet(87), followed, 18, 1_000_000);
    let sent = Spec::transfer(961, followed, wallet(87), 18, 400_000);
    let (n, late) = handed_late_inside_retention(&mut rig, followed, &received, &sent).await;
    let head = rig.model().head;
    let hash = rig.model().hash_of(n);
    rig.removed_quietly(n, &hash, &[(1, sent)]).await;
    rig.faults().record_fills = false;
    for _ in 0..120 {
        if rig.cursor() > n && rig.stats().jobs == 0 {
            break;
        }
        rig.tick_alive().await;
    }
    assert_eq!(rig.model().head, head, "the head stayed where it was");
    assert!(
        rig.cursor() > n,
        "finality passed the transfer: {}",
        rig.cursor()
    );
    assert_eq!(
        copies_held(&rig, late),
        vec![1, 0, 1],
        "{:?}",
        rig.book().ledger_moves
    );
    assert_eq!(size(&rig, followed, 18), 600_000);
    let book = rig.book();
    assert!(book.stalled.is_empty(), "{:?}", book.stalled);
    assert!(book.unordered.is_empty(), "{:?}", book.unordered);
    assert!(book.after_final.is_empty(), "{:?}", book.after_final);
}

/// A transfer handed to the ledger late inside the retention window is moved by a reorg to a
/// later block: the ledger is told of its removal before it takes it at its new block, never
/// holds two copies, and the position counts it once.
#[tokio::test]
async fn a_late_transfer_a_reorg_moves_to_another_block_is_removed_before_it_is_taken_again() {
    let followed = wallet(77);
    let mut rig = Rig::new(following(&[followed])).await;
    let received = Spec::transfer(962, wallet(87), followed, 18, 1_000_000);
    let sent = Spec::transfer(963, followed, wallet(87), 18, 400_000);
    let (n, late) = handed_late_inside_retention(&mut rig, followed, &received, &sent).await;
    let old = rig.model().hash_of(n);
    rig.model().reorg(n, &[sent.tx]);
    rig.removed_quietly(n, &old, &[(0, received.clone()), (1, sent.clone())])
        .await;
    let moved = rig.block(vec![sent]).await;
    rig.faults().record_fills = false;
    rig.until("finality passes the moved transfer", 60, |rig| {
        rig.cursor() >= moved
    })
    .await;
    assert_eq!(
        copies_held(&rig, late),
        vec![1, 0, 1],
        "{:?}",
        rig.book().ledger_moves
    );
    let book = rig.book();
    let removed = book
        .ledger_moves
        .iter()
        .position(|moved| *moved == Moved::Removed(late));
    let again = book.ledger_moves.iter().position(
        |moved| matches!(moved, Moved::Took(took) if took.tx == late.tx && *took != late),
    );
    assert!(
        removed.is_some() && removed < again,
        "the removal before the new inclusion: {:?}",
        book.ledger_moves
    );
    assert!(book.stalled.is_empty(), "{:?}", book.stalled);
    assert!(book.unordered.is_empty(), "{:?}", book.unordered);
    drop(book);
    assert_eq!(size(&rig, followed, 18), 600_000);
}

/// A transfer handed to the ledger late inside the retention window is moved to a new hash of
/// its block by a reorg no provider sends a removal for: the sweep that finds the block's new
/// hash takes it from the ledger at its old one, and the position counts it once.
#[tokio::test]
async fn a_late_transfer_a_silent_reorg_moves_is_removed_at_its_old_hash() {
    let followed = wallet(78);
    let mut rig = Rig::new(following(&[followed])).await;
    let received = Spec::transfer(964, wallet(87), followed, 18, 1_000_000);
    let sent = Spec::transfer(965, followed, wallet(87), 18, 400_000);
    let (n, late) = handed_late_inside_retention(&mut rig, followed, &received, &sent).await;
    rig.model().reorg(n, &[]);
    rig.faults().record_fills = false;
    rig.until("finality passes the reorged block", 60, |rig| {
        rig.cursor() >= n
    })
    .await;
    assert_eq!(
        copies_held(&rig, late).last(),
        Some(&1),
        "{:?}",
        rig.book().ledger_moves
    );
    let book = rig.book();
    assert!(
        book.ledger_moves.contains(&Moved::Removed(late)),
        "{:?}",
        book.ledger_moves
    );
    assert!(book.stalled.is_empty(), "{:?}", book.stalled);
    drop(book);
    assert_eq!(size(&rig, followed, 18), 600_000);
}

/// A transfer handed to the ledger late inside the retention window is removed; before any sweep
/// includes it again, the late floor passes its block, so the sequencer forgets its key, and the
/// next sweep returns it canonical under its own hash, late. The ledger, told of the removal,
/// takes it again: the position counts it once and finality passes it. An unrelated wallet's
/// refused fill row holds finality meanwhile, so the pending cap stalls only that wallet.
#[tokio::test]
async fn a_late_transfer_removed_then_passed_by_the_floor_comes_late_again_and_is_held_once() {
    let followed = wallet(73);
    let holder = wallet(74);
    let mut rig = Rig::new(following(&[followed, holder])).await;
    let received = Spec::transfer(966, wallet(87), holder, 19, 1_000_000);
    let sent = Spec::transfer(967, wallet(87), followed, 19, 400_000);
    let (n, late) = handed_late_inside_retention(&mut rig, holder, &received, &sent).await;
    let hash = rig.model().hash_of(n);
    rig.model().range_omit_logs.insert((n, 1));
    rig.removed_quietly(n, &hash, &[(1, sent)]).await;
    for _ in 0..402 {
        rig.block(Vec::new()).await;
    }
    assert!(
        rig.model().head > n + 400,
        "precondition: the late floor passed block {n}"
    );
    assert!(
        rig.cursor() < n,
        "precondition: the refused fill row kept finality below block {n}"
    );
    assert_eq!(
        copies_held(&rig, late),
        vec![1, 0],
        "precondition: no sweep included it again"
    );
    rig.model().range_omit_logs.clear();
    rig.faults().record_fills = false;
    rig.until("finality passes the transfer", 60, |rig| rig.cursor() >= n)
        .await;
    assert_eq!(
        copies_held(&rig, late),
        vec![1, 0, 1],
        "{:?}",
        rig.book().ledger_moves
    );
    assert_eq!(size(&rig, followed, 19), 400_000);
    let book = rig.book();
    assert!(!book.stalled.contains(&followed), "{:?}", book.stalled);
    assert_eq!(
        book.positions
            .get(&(followed, token(19)))
            .map(|position| &position.state),
        Some(&PositionState::Known)
    );
}

/// One trade leg's two fills with a transfer between them, all of one transaction, were missed
/// live and come late below the floor while an earlier lapsed transfer of the transferring
/// wallet's is deferred: that transfer is given up and its wallet stalled, and the leg goes out
/// once, whole.
#[tokio::test]
async fn a_late_leg_split_by_a_transfer_that_passes_a_lapse_goes_out_whole() {
    let sender = wallet(83);
    let maker = wallet(82);
    let mut rig = Rig::new(following(&[sender, maker])).await;
    let first = Spec::transfer(970, wallet(87), sender, 7, 400_000);
    let fills = (
        Spec::fill(975, maker, Some(wallet(62)), 7, 1_000_000),
        Spec::fill(975, maker, Some(wallet(63)), 7, 3_000_000),
    );
    let next = vec![
        fills.0.clone(),
        Spec::transfer(975, sender, maker, 7, 100_000),
        fills.1,
    ];
    let (_, n) =
        a_removal_defers_a_lapsed_transfer(&mut rig, sender, vec![first], next, false, false).await;
    rig.until("finality passes the leg", 120, |rig| rig.cursor() > n + 1)
        .await;
    let book = rig.book();
    assert_eq!(
        book.leg_fills.get(&fills.0.leg()).cloned(),
        Some(vec![2]),
        "the leg goes out once, with both fills"
    );
    assert!(book.stalled.contains(&sender), "{:?}", book.stalled);
    assert!(book.unordered.is_empty(), "{:?}", book.unordered);
}

/// One provider answers a lapsed log's block by hash with a live copy of it that does not decode:
/// no recovery, so the next provider is asked, and the log reaches the ledger once, in order.
#[tokio::test]
async fn a_lapsed_log_one_by_hash_answer_cannot_decode_is_asked_of_the_next_provider() {
    let followed = wallet(85);
    let mut rig = Rig::new(following(&[followed])).await;
    let held = vec![
        Spec::transfer(992, followed, wallet(87), 18, 400_000),
        Spec::transfer(993, followed, wallet(87), 18, 100_000),
    ];
    let (m, n) = a_held_log_lapses(&mut rig, followed, held, |rig, n| {
        let mut model = rig.model();
        model.range_omit_logs.insert((n, 0));
        model.hot_hash_malformed.insert((n, 0));
    })
    .await;
    rig.until("finality passes the held transfers", 120, |rig| {
        rig.cursor() >= n
    })
    .await;
    both_once_in_order(&rig, followed, m, n);
}

/// A lapsed transfer to a wallet first followed after its block is missing everywhere: only the
/// wallet whose coverage held the block is stalled.
#[tokio::test]
async fn a_missing_lapsed_log_stalls_only_the_wallets_covered_at_its_block() {
    let followed = wallet(94);
    let later = wallet(95);
    let mut rig = Rig::new(following(&[followed])).await;
    let held = Spec::transfer(994, followed, later, 18, 400_000);
    let (_, n) = lapsed_while_sweeps_fail(&mut rig, followed, vec![held]).await;
    rig.model().omit_logs.insert((n, 0));
    rig.set_interest(following(&[followed, later]));
    let mut from = None;
    for _ in 0..60 {
        from = covered_from(&rig, ChainFilter::Wallet(later)).await;
        if from.is_some() {
            break;
        }
        rig.tick_alive().await;
    }
    assert!(
        from.is_some_and(|from| from.get() > n),
        "precondition: the later wallet is covered from after block {n}: {from:?}"
    );
    sweeps_work_again(&rig);
    rig.until("finality passes the held transfer", 120, |rig| {
        rig.cursor() >= n
    })
    .await;
    let book = rig.book();
    assert!(book.stalled.contains(&followed), "{:?}", book.stalled);
    assert!(!book.stalled.contains(&later), "{:?}", book.stalled);
}

/// A lapsed log of a wallet no longer followed holds finality back no more.
#[tokio::test]
async fn a_lapsed_log_of_a_wallet_no_longer_followed_holds_finality_no_more() {
    let followed = wallet(96);
    let other = wallet(97);
    let mut rig = Rig::new(following(&[followed])).await;
    let held = Spec::transfer(996, followed, wallet(87), 18, 400_000);
    let (_, n) = lapsed_while_sweeps_fail(&mut rig, followed, vec![held]).await;
    rig.model().omit_logs.insert((n, 0));
    rig.set_interest(following(&[other]));
    for _ in 0..60 {
        if covered_from(&rig, ChainFilter::Wallet(followed))
            .await
            .is_none()
        {
            break;
        }
        rig.tick_alive().await;
    }
    assert_eq!(
        covered_from(&rig, ChainFilter::Wallet(followed)).await,
        None,
        "precondition: the wallet is followed no more"
    );
    sweeps_work_again(&rig);
    rig.until("finality passes the held transfer", 120, |rig| {
        rig.cursor() >= n
    })
    .await;
    let book = rig.book();
    assert!(book.stalled.is_empty(), "{:?}", book.stalled);
}

/// While the sweeps keep failing, a paused wallet's held logs lapse block after block: what is
/// owed stays bounded, and what is given up stalls the wallet.
#[tokio::test]
async fn lapsed_logs_owed_through_a_long_sweep_outage_stay_bounded_and_stall_their_wallet() {
    let followed = wallet(99);
    let mut rig = Rig::new(following(&[followed])).await;
    let first = Spec::transfer(5_000, followed, wallet(87), 18, 1);
    let (_, n) = held_after_a_restart(&mut rig, followed, vec![first]).await;
    // A log sent while the feed fails back from the standby goes to both fakes and is read once.
    rig.until("the hot provider alone carries the feed", 60, |rig| {
        carries_all(rig, &rig.hot) && !rig.standby.subscriptions().iter().any(is_logs)
    })
    .await;
    let mut most = 0;
    for tx in 5_001..6_000 {
        rig.block(vec![Spec::transfer(tx, followed, wallet(87), 18, 1)])
            .await;
        most = most.max(rig.stats().lapsed_owed);
    }
    assert!(rig.cursor() < n, "precondition: finality stood still");
    assert!(
        rig.book().lapsed.len() > 1_000,
        "precondition: the held logs lapsed; {}",
        rig.book().lapsed.len()
    );
    let bound = usize::try_from(PENDING_CAP_BLOCKS).unwrap();
    assert!(most <= bound, "{most} lapsed logs owed at once");
    assert!(
        rig.book().stalled.contains(&followed),
        "{:?}",
        rig.book().stalled
    );
}

/// A held log lapses while a round whose range holds its block has its check out: that round's
/// step stays below the block, and the next round recovers the log the range leaves out.
#[tokio::test]
async fn a_log_that_lapses_while_a_rounds_check_is_out_holds_that_rounds_step() {
    let followed = wallet(98);
    let mut rig = Rig::new(following(&[followed])).await;
    let held = Spec::transfer(998, followed, wallet(87), 18, 400_000);
    let (m, n) = held_after_a_restart(&mut rig, followed, vec![held]).await;
    // The next head lapses the held transfer: its block falls more than RETAINED_BLOCKS behind.
    while rig.model().head < n + 400 {
        rig.block(Vec::new()).await;
    }
    assert!(
        rig.book().lapsed.is_empty(),
        "precondition: nothing lapsed yet"
    );
    let gated = n - 1;
    let (hot_from, standby_from) = (rig.hot.calls().len(), rig.standby.calls().len());
    {
        let mut model = rig.model();
        model.range_omit_logs.insert((n, 0));
        model.hang_headers.insert(gated);
        model.fail_sweeps = false;
        model.fail_backfill_of = None;
    }
    let asked = |rig: &Rig| {
        asked_header(&rig.hot, hot_from, gated) || asked_header(&rig.standby, standby_from, gated)
    };
    for _ in 0..60 {
        if asked(&rig) {
            break;
        }
        rig.tick_alive().await;
    }
    assert!(
        asked(&rig),
        "precondition: the check of block {gated} is out"
    );
    rig.block_quietly().await;
    assert!(
        rig.book().lapsed.contains(&(n, followed)),
        "precondition: the held transfer lapsed while the check was out"
    );
    assert!(
        rig.cursor() < n,
        "precondition: finality is below the block"
    );
    // Released before the hung read times out, the other provider answers the check.
    rig.model().hang_headers.clear();
    for _ in 0..120 {
        if rig.stats().jobs == 0 {
            break;
        }
        rig.tick_alive().await;
    }
    assert!(
        rig.cursor() < n,
        "the checked round stepped past the lapsed block: {}",
        rig.cursor()
    );
    rig.until("finality passes the held transfer", 120, |rig| {
        rig.cursor() >= n
    })
    .await;
    assert_eq!(size(&rig, followed, 18), 600_000);
    let book = rig.book();
    assert!(book.stalled.is_empty(), "{:?}", book.stalled);
    assert_eq!(
        book.pair_trace.get(&(followed, token(18))),
        Some(&vec![(m, 0, 1_000_000), (n, 0, 600_000)])
    );
}

/// S1 live while recorded revisions cannot be read, for two hours: its trades' batches wait, the
/// pending cap drops those it passes, and the sweeps hand their logs on late once revisions are
/// read again. None goes out more than an hour late.
#[tokio::test]
async fn s1_trades_the_pending_cap_drops_while_their_revisions_cannot_be_read_stay_capped() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.faults().lookup = true;
    let mut s1 = Watched::default();
    s1.blocks(&mut rig, 3_600, 100, 150_000).await;
    rig.faults().lookup = false;
    let last = rig.model().head;
    s1.until(&mut rig, "finality catches up", 600, |rig| {
        rig.cursor() >= last
    })
    .await;
    s1.assert_capped(&rig).await;
}

/// S1 refused and the sweeps failing for 80 minutes, then S1 live again, with no trade, for 50
/// minutes before a followed wallet's fill is heard live in a block whose head is lost and whose
/// header no provider serves for ten minutes. Its batch waits for the header, and the late S1
/// trades the capping sweep hands on wait behind it. None of them goes out more than an hour late.
#[tokio::test]
async fn late_s1_trades_queued_behind_a_batch_waiting_for_its_header_are_capped_again() {
    let followed = wallet(45);
    let mut rig = Rig::new(interest(
        &[SourcePart::TakerTrades, SourcePart::WalletActivity],
        &[followed],
    ))
    .await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    {
        let mut model = rig.model();
        model.refuse_trades = true;
        model.fail_sweeps = true;
    }
    for fake in [&rig.hot, &rig.standby] {
        fake.drop_connections();
    }
    let mut s1 = Watched::default();
    s1.blocks(&mut rig, 2_400, 100, 160_000).await;
    rig.model().refuse_trades = false;
    s1.blocks(&mut rig, 1_500, 100_000, 0).await;
    let fill = Spec::fill(165_000, followed, Some(wallet(63)), 7, 2_000_000);
    let hidden = rig.model().head + 1;
    rig.model().hide_headers.insert(hidden);
    assert_eq!(rig.block_without_head(vec![fill.clone()]).await, hidden);
    rig.model().fail_sweeps = false;
    s1.blocks(&mut rig, 300, 100_000, 0).await;
    rig.model().hide_headers.clear();
    let last = rig.model().head;
    s1.until(&mut rig, "finality catches up", 600, |rig| {
        rig.cursor() >= last
    })
    .await;
    s1.assert_capped(&rig).await;
    assert_eq!(rig.alerts(&fill.leg()), 1);
}

/// S1 live while recorded revisions cannot be read and the sweeps fail for 80 minutes, its trades
/// stopping 25 minutes before both recover: the pending cap dropped their batches, and nothing is
/// queued. Then both providers refuse S1 `eth_getLogs` from more than an hour below the head. S1
/// is never asked below the start its cap sets, so finality catches up.
#[tokio::test]
async fn s1_trades_the_pending_cap_dropped_are_never_asked_below_their_cap() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.faults().lookup = true;
    rig.model().fail_sweeps = true;
    let mut s1 = Watched::default();
    s1.blocks(&mut rig, 1_600, 100, 170_000).await;
    s1.blocks(&mut rig, 800, 100_000, 0).await;
    let last = rig.model().head;
    rig.faults().lookup = false;
    {
        let mut model = rig.model();
        model.refuse_s1_below = Some(last - 1_850);
        model.fail_sweeps = false;
    }
    s1.until(&mut rig, "finality catches up", 120, |rig| {
        rig.cursor() >= last
    })
    .await;
    s1.assert_capped(&rig).await;
    assert_eq!(rig.model().refused_s1, 0, "S1 was asked below its cap");
}

/// S1 live while recorded revisions cannot be read for 30 minutes and the sweeps fail for 90: the
/// pending cap drops the trades' batches, and the sweeps hand them on late once they succeed,
/// each late batch going at once. None goes out more than an hour late.
#[tokio::test]
async fn s1_trades_the_pending_cap_dropped_go_out_capped_when_sweeps_hand_them_on_at_once() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.faults().lookup = true;
    rig.model().fail_sweeps = true;
    let mut s1 = Watched::default();
    s1.blocks(&mut rig, 900, 100, 180_000).await;
    rig.faults().lookup = false;
    s1.blocks(&mut rig, 1_800, 100, 181_000).await;
    rig.model().fail_sweeps = false;
    let last = rig.model().head;
    s1.until(&mut rig, "finality catches up", 600, |rig| {
        rig.cursor() >= last
    })
    .await;
    s1.assert_capped(&rig).await;
}

/// S1 refused and the sweeps failing for 80 minutes, then S1 live again, with no trade, for 50
/// minutes before a followed wallet's fill whose recorded revisions cannot be read for ten
/// minutes. The late S1 trades the capping sweep hands on wait behind its batch without being
/// tried themselves. None of them goes out more than an hour late.
#[tokio::test]
async fn late_s1_trades_queued_behind_a_batch_waiting_for_its_revisions_are_capped_again() {
    let followed = wallet(45);
    let mut rig = Rig::new(interest(
        &[SourcePart::TakerTrades, SourcePart::WalletActivity],
        &[followed],
    ))
    .await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    {
        let mut model = rig.model();
        model.refuse_trades = true;
        model.fail_sweeps = true;
    }
    for fake in [&rig.hot, &rig.standby] {
        fake.drop_connections();
    }
    let mut s1 = Watched::default();
    s1.blocks(&mut rig, 2_400, 100, 190_000).await;
    rig.model().refuse_trades = false;
    s1.blocks(&mut rig, 1_500, 100_000, 0).await;
    rig.faults().lookup = true;
    let fill = Spec::fill(195_000, followed, Some(wallet(63)), 7, 2_000_000);
    rig.block(vec![fill.clone()]).await;
    rig.model().fail_sweeps = false;
    s1.blocks(&mut rig, 300, 100_000, 0).await;
    rig.faults().lookup = false;
    let last = rig.model().head;
    s1.until(&mut rig, "finality catches up", 600, |rig| {
        rig.cursor() >= last
    })
    .await;
    s1.assert_capped(&rig).await;
    assert_eq!(rig.alerts(&fill.leg()), 1);
}

/// S1 subscribed all along, but its socket never brings one trade, and the sweeps fail for 15
/// minutes, so the sweep that finds the trade hands it on late, behind a followed wallet's fill
/// that waits ten minutes for its header. It goes within the hour, so no cap applies: guard, it
/// goes out once, and no cap gap is recorded. One found over an hour late is capped like what S1
/// missed live (`a_trade_s1_s_socket_left_out_found_over_an_hour_late_is_capped`).
#[tokio::test]
async fn a_trade_s1_s_socket_left_out_goes_out_once_after_waiting_behind_a_header() {
    let followed = wallet(45);
    let mut rig = Rig::new(interest(
        &[SourcePart::TakerTrades, SourcePart::WalletActivity],
        &[followed],
    ))
    .await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.model().fail_sweeps = true;
    let trade = Spec::fill(200_000, wallet(46), None, 7, 2_000_000);
    rig.block_with(vec![trade.clone()], false).await;
    for _ in 0..450 {
        rig.block(Vec::new()).await;
    }
    let fill = Spec::fill(200_001, followed, Some(wallet(63)), 7, 2_000_000);
    let hidden = rig.model().head + 1;
    rig.model().hide_headers.insert(hidden);
    assert_eq!(rig.block_without_head(vec![fill.clone()]).await, hidden);
    rig.model().fail_sweeps = false;
    for _ in 0..300 {
        rig.block(Vec::new()).await;
    }
    assert_eq!(rig.alerts(&trade.leg()), 0, "it waits behind the header");
    rig.model().hide_headers.clear();
    let last = rig.model().head;
    rig.until("finality catches up", 600, |rig| rig.cursor() >= last)
        .await;
    assert_eq!(rig.alerts(&trade.leg()), 1);
    assert_eq!(rig.alerts(&fill.leg()), 1);
    let gaps = rig.gap_reasons().await;
    assert!(
        gaps.iter()
            .all(|(reason, ..)| *reason != GapReason::BackfillCap),
        "{gaps:?}"
    );
}

/// S1 live while recorded revisions cannot be read and the sweeps fail: the pending cap drops its
/// trades' batches. Five minutes before the lowest of them is an hour old, S1 is cut off, so what
/// it missed live starts later than what the pending cap dropped. Then both providers refuse S1
/// `eth_getLogs` from more than an hour below the head. S1's cap is judged from the lowest
/// dropped trade all the same: S1 is never asked below its cap, and none goes out over an hour
/// late.
#[tokio::test]
async fn s1_trades_the_pending_cap_dropped_before_a_feed_gap_are_capped_with_it() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.faults().lookup = true;
    rig.model().fail_sweeps = true;
    let mut s1 = Watched::default();
    s1.blocks(&mut rig, 1_600, 100, 210_000).await;
    s1.blocks(&mut rig, 250, 100_000, 0).await;
    rig.model().refuse_trades = true;
    for fake in [&rig.hot, &rig.standby] {
        fake.drop_connections();
    }
    s1.blocks(&mut rig, 150, 100_000, 0).await;
    let last = rig.model().head;
    rig.faults().lookup = false;
    {
        let mut model = rig.model();
        model.refuse_trades = false;
        model.refuse_s1_below = Some(last - 1_850);
        model.fail_sweeps = false;
    }
    s1.until(&mut rig, "finality catches up", 600, |rig| {
        rig.cursor() >= last
    })
    .await;
    s1.assert_capped(&rig).await;
    assert_eq!(rig.model().refused_s1, 0, "S1 was asked below its cap");
}

/// S1 live all along while recorded revisions cannot be read: the pending cap drops a trade's
/// batch, and a sweep hands the trade on late within the hour, where its batch waits again.
/// Revisions are read again as the trade turns an hour old, before another sweep starts. S1's
/// cap is judged again before it goes, so it does not go out over an hour late.
#[tokio::test]
async fn an_s1_trade_a_sweep_handed_on_within_the_hour_is_capped_once_it_waited_past_it() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.faults().lookup = true;
    let mut s1 = Watched::default();
    s1.blocks(&mut rig, 1, 1, 220_000).await;
    s1.blocks(&mut rig, 1_800, 100_000, 0).await;
    assert!(
        rig.model()
            .swept
            .iter()
            .any(|(from, _)| *from <= s1.taker[0].0),
        "precondition: a sweep handed the trade on within the hour"
    );
    rig.faults().lookup = false;
    let last = rig.model().head;
    s1.until(&mut rig, "finality catches up", 600, |rig| {
        rig.cursor() >= last
    })
    .await;
    s1.assert_capped(&rig).await;
}

/// As above, but the hot provider's socket loses the head that turns the trade an hour old, while
/// the standby's poll reads it: the newest head a provider shows is past the hour, and the head
/// the chain task took is not. Revisions are read again then, with the sweeps failing. S1's cap is
/// judged again at that newest head, the one the trade was judged old at, so it does not go out.
#[tokio::test]
async fn an_s1_trade_a_sweep_handed_on_within_the_hour_is_capped_at_the_newest_head_shown() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.faults().lookup = true;
    let mut s1 = Watched::default();
    s1.blocks(&mut rig, 1, 1, 230_000).await;
    s1.blocks(&mut rig, 1_800, 100_000, 0).await;
    let traded = s1.taker[0].0;
    assert!(
        rig.model()
            .swept
            .iter()
            .any(|(from, to)| *from <= traded && traded <= *to),
        "precondition: a sweep handed the trade on within the hour"
    );
    rig.model().fail_sweeps = true;
    let shown = rig.block_without_head(Vec::new()).await;
    until_standby_shows(&mut rig, shown).await;
    assert!(
        rig.health()
            .head
            .is_some_and(|head| head.number.get() >= shown),
        "precondition: the standby's poll shows the newest head; {:?}",
        rig.health()
    );
    assert!(
        rig.stats().head < Some(BlockNumber::new(shown)),
        "precondition: the chain task took no head past the hour"
    );
    rig.faults().lookup = false;
    rig.tick().await;
    s1.note(&rig);
    rig.model().fail_sweeps = false;
    let last = rig.model().head;
    s1.until(&mut rig, "finality catches up", 600, |rig| {
        rig.cursor() >= last
    })
    .await;
    s1.assert_capped(&rig).await;
}

/// U31k (1): S1 refused and the sweeps failing, then S1 live again and a trade alerted live,
/// pending, while the sweeps go on failing for over an hour. The sweep that caps S1 passes the
/// trade's block, which S1 is no longer swept at; S1 alone runs, so the range starts past it.
/// The trade still needs a finality outcome: its checked header shows its hash, so it is
/// confirmed final, once, and not alerted again.
#[tokio::test]
async fn an_s1_trade_alerted_live_that_a_later_cap_passes_is_confirmed_final() {
    let mut rig = Rig::new(trades()).await;
    let (trade, n) = live_trade_a_cap_passes(&mut rig, 250_000, CapPassed::default()).await;
    assert_eq!(rig.alerts(&trade.leg()), 1);
    assert_eq!(rig.retractions(&trade.leg()), 0);
    assert!(
        rig.book().finals.contains(&trade.leg()),
        "S1 at {n} alerted live stayed pending after a cap passed it"
    );
}

/// As above, but the one ask for the trade's block's logs by hash, the other provider's, fails
/// once. The leg is no less owed its outcome: confirmed final on a later ask.
#[tokio::test]
async fn an_s1_trade_alerted_live_a_cap_passed_is_confirmed_after_an_ask_for_its_logs_failed() {
    let mut rig = Rig::new(trades()).await;
    let (trade, n) = live_trade_a_cap_passes(
        &mut rig,
        252_500,
        CapPassed {
            ask_fails: true,
            ..CapPassed::default()
        },
    )
    .await;
    assert_eq!(rig.alerts(&trade.leg()), 1);
    assert_eq!(rig.retractions(&trade.leg()), 0);
    assert!(
        rig.book().finals.contains(&trade.leg()),
        "S1 at {n} alerted live stayed pending after one failed ask for its logs"
    );
}

/// As above, but the sweeps failed from the start: the round that caps S1 and fails to confirm
/// the trade commits no finality step, so there is no cursor to read seen facts from again. The
/// next round still reads the trade's seen fact, and confirms it.
#[tokio::test]
async fn an_s1_trade_alerted_live_before_any_step_is_confirmed_after_an_ask_for_its_logs_failed() {
    let mut rig = Rig::new(trades()).await;
    let (trade, n) = live_trade_a_cap_passes(
        &mut rig,
        252_700,
        CapPassed {
            ask_fails: true,
            before_first_step: true,
            ..CapPassed::default()
        },
    )
    .await;
    assert_eq!(rig.alerts(&trade.leg()), 1);
    assert!(
        rig.book().finals.contains(&trade.leg()),
        "S1 at {n} alerted live before any step stayed pending after one failed ask for its logs"
    );
}

/// As above, but the other provider fails every ask for the trade's block's logs by hash. The
/// provider whose sweep left the trade out is asked by hash too, so the leg is still confirmed
/// final rather than held until its seen fact is pruned.
#[tokio::test]
async fn an_s1_trade_alerted_live_a_cap_passed_is_confirmed_by_the_sweeping_provider() {
    let mut rig = Rig::new(trades()).await;
    let (trade, n) = live_trade_a_cap_passes(
        &mut rig,
        252_900,
        CapPassed {
            hot_never_answers: true,
            ..CapPassed::default()
        },
    )
    .await;
    assert_eq!(rig.alerts(&trade.leg()), 1);
    assert_eq!(rig.retractions(&trade.leg()), 0);
    assert!(
        rig.book().finals.contains(&trade.leg()),
        "S1 at {n} alerted live stayed pending while the other provider failed every ask"
    );
}

/// As above, but the other provider answers every ask for the trade's block's logs by hash with
/// none: an empty answer is no confirmation either, so the sweeping provider is asked too.
#[tokio::test]
async fn an_s1_trade_alerted_live_a_cap_passed_is_confirmed_past_an_empty_answer() {
    let mut rig = Rig::new(trades()).await;
    let (trade, n) = live_trade_a_cap_passes(
        &mut rig,
        253_200,
        CapPassed {
            hot_answers_none: true,
            ..CapPassed::default()
        },
    )
    .await;
    assert_eq!(rig.alerts(&trade.leg()), 1);
    assert_eq!(rig.retractions(&trade.leg()), 0);
    assert!(
        rig.book().finals.contains(&trade.leg()),
        "S1 at {n} alerted live stayed pending while the other provider answered with no logs"
    );
}

/// As above, but both providers fail the header of the trade's block in the round that caps S1,
/// before any step: the round is not finished, so it leaves no leg owed a confirmation. The
/// next round still reads the trade's seen fact below the capped coverage, and confirms it.
#[tokio::test]
async fn an_s1_trade_alerted_live_before_any_step_is_confirmed_after_its_header_failed() {
    let mut rig = Rig::new(trades()).await;
    let (trade, n) = live_trade_a_cap_passes(
        &mut rig,
        253_100,
        CapPassed {
            header_fails: true,
            before_first_step: true,
            ..CapPassed::default()
        },
    )
    .await;
    assert_eq!(rig.alerts(&trade.leg()), 1);
    assert_eq!(rig.retractions(&trade.leg()), 0);
    assert!(
        rig.book().finals.contains(&trade.leg()),
        "S1 at {n} alerted live before any step stayed pending after its header failed once"
    );
}

/// As above, but the trade's leg has a second fill in its block that no socket sent: the leg the
/// confirmation finds is not the one alerted. Over an hour late, only what the engine holds goes
/// out again, unchanged; a revision would be a new fact for every rule without an alert on it.
#[tokio::test]
async fn an_s1_leg_alerted_live_a_cap_passed_goes_out_revised_never() {
    let mut rig = Rig::new(trades()).await;
    let (trade, n) = live_trade_a_cap_passes(
        &mut rig,
        253_500,
        CapPassed {
            second_fill: true,
            ..CapPassed::default()
        },
    )
    .await;
    assert_eq!(rig.alerts(&trade.leg()), 1);
    assert_eq!(
        rig.book().revisions.get(&trade.leg()),
        Some(&0),
        "S1 at {n} alerted live went out revised after a cap passed it"
    );
}

/// As above, but a reorg nobody announced took the trade out of its block soon after it went
/// out live. The checked header of its block shows another hash: positive evidence, so it is
/// retracted, final.
#[tokio::test]
async fn an_s1_trade_alerted_live_that_a_reorg_took_and_a_later_cap_passes_is_retracted() {
    let mut rig = Rig::new(trades()).await;
    let (trade, n) = live_trade_a_cap_passes(
        &mut rig,
        251_000,
        CapPassed {
            reorged: true,
            ..CapPassed::default()
        },
    )
    .await;
    assert_eq!(rig.alerts(&trade.leg()), 1);
    assert_eq!(
        rig.retractions(&trade.leg()),
        1,
        "S1 at {n} alerted live, then reorged out, was never retracted after a cap passed it"
    );
    assert!(!rig.book().finals.contains(&trade.leg()));
}

/// What befalls the trade [`live_trade_a_cap_passes`] sends live.
#[derive(Clone, Copy, Default)]
struct CapPassed {
    /// A reorg nobody announced takes it out of its block soon after it went out.
    reorged: bool,
    /// The first ask for its block's logs by hash fails.
    ask_fails: bool,
    /// A second fill of its leg, in the same block, goes out on no socket.
    second_fill: bool,
    /// The sweeps fail from the start: no finality step went out before the cap passes it.
    before_first_step: bool,
    /// The hot provider, the one asked to confirm it while the standby sweeps, fails every ask
    /// for logs by block hash.
    hot_never_answers: bool,
    /// Both providers fail the first ask for its block's header by number: the round that caps
    /// S1 cannot check it.
    header_fails: bool,
    /// The hot provider, the one asked to confirm it while the standby sweeps, answers every ask
    /// for logs by block hash with none.
    hot_answers_none: bool,
}

/// S1 refused and the sweeps failing; S1 live again, a trade at `tx` alerted live, pending, as
/// `how` says; the sweeps failing for 70 minutes more, then recovering until finality catches
/// up. Says the trade and its block, which the cap's gap holds.
async fn live_trade_a_cap_passes(rig: &mut Rig, tx: u64, how: CapPassed) -> (Spec, u64) {
    if how.before_first_step {
        rig.model().fail_sweeps = true;
        rig.start_live().await;
    } else {
        rig.start_live().await;
        rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
            .await;
    }
    {
        let mut model = rig.model();
        model.refuse_trades = true;
        model.fail_sweeps = true;
    }
    for fake in [&rig.hot, &rig.standby] {
        fake.drop_connections();
    }
    for _ in 0..30 {
        rig.block(Vec::new()).await;
    }
    rig.model().refuse_trades = false;
    let mut trade = None;
    for offset in 0..20 {
        let fill = Spec::fill(tx + offset, wallet(46), None, 7, 2_000_000);
        let n = if how.second_fill {
            let second = Spec::fill(tx + offset, wallet(46), None, 7, 1_000_000);
            rig.block_picked(vec![fill.clone(), second], |spec| spec.data == fill.data)
                .await
        } else {
            rig.block(vec![fill.clone()]).await
        };
        if rig.alerts(&fill.leg()) == 1 {
            trade = Some((fill, n));
            break;
        }
    }
    let (trade, n) = trade.expect("precondition: S1 is live again");
    assert!(
        !rig.book().finals.contains(&trade.leg()),
        "precondition: alerted pending"
    );
    if how.reorged {
        rig.model().reorg(n, &[trade.tx]);
    }
    for _ in 0..2_100 {
        rig.block(Vec::new()).await;
    }
    if how.before_first_step {
        assert_eq!(rig.cursor(), 0, "precondition: no finality step went out");
    }
    if how.ask_fails {
        let hash = rig.model().hash_of(n);
        rig.model().fail_logs_at_once.insert(hash);
    }
    if how.hot_never_answers {
        rig.model().hot_fails_logs_at = true;
    }
    if how.hot_answers_none {
        rig.model().hot_empty_logs_at = true;
    }
    if how.header_fails {
        rig.model().hide_header_asks.insert(n, 2);
    }
    rig.model().fail_sweeps = false;
    let last = rig.model().head;
    rig.until("finality catches up", 600, |rig| rig.cursor() >= last)
        .await;
    assert!(
        rig.model().fail_logs_at_once.is_empty(),
        "precondition: the block's logs were asked for by hash, and that failed"
    );
    assert!(
        rig.model().hide_header_asks.is_empty(),
        "precondition: the block's header was asked for by number, and that failed on both"
    );
    let gaps = rig.gap_reasons().await;
    assert!(
        gaps.iter().any(|(reason, from, through)| {
            *reason == GapReason::BackfillCap && (*from..=*through).contains(&n)
        }),
        "precondition: a cap passed S1 at {n}; gaps {gaps:?}"
    );
    (trade, n)
}

/// U31k (2): two S1 trades in one block; the socket sends only the first, then says a reorg
/// removed it, though the block stays canonical. The removal orphans the block's hash, so the
/// sequencer drops the sweep's fetch of the block whole, the second trade with the first. Once
/// the block's checked header shows its hash, both are included: the first again, the second for
/// the first time.
#[tokio::test]
async fn s1_trades_of_a_block_a_removal_orphaned_all_go_out_once_its_header_shows_its_hash() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    let first = Spec::fill(252_000, wallet(46), None, 7, 2_000_000);
    let second = Spec::fill(252_001, wallet(47), None, 7, 3_000_000);
    let n = rig
        .block_picked(vec![first.clone(), second.clone()], |spec| {
            spec.tx == first.tx
        })
        .await;
    assert_eq!(rig.alerts(&first.leg()), 1, "precondition: sent live");
    assert_eq!(rig.alerts(&second.leg()), 0, "precondition: left out live");
    let hash = rig.model().hash_of(n);
    rig.removed(n, &hash, std::slice::from_ref(&first)).await;
    assert_eq!(rig.retractions(&first.leg()), 1, "precondition: removed");
    assert!(rig.cursor() < n, "precondition: not swept yet");
    rig.until("finality passes the block", 60, |rig| rig.cursor() >= n)
        .await;
    assert_eq!(rig.alerts(&first.leg()), 2, "the first is included again");
    assert_eq!(rig.alerts(&second.leg()), 1, "the second is left out");
    let finals = rig.book().finals.clone();
    assert!(finals.contains(&first.leg()) && finals.contains(&second.leg()));
}

/// U31k (2), round 2: a followed wallet's fill the socket left out, and an S1 trade sent live and
/// then said removed, in one block that stays canonical. Once the block's checked header shows
/// its hash, the fill goes out, whether it sorts before the trade or after it.
async fn a_fill_beside_a_removed_trade(fill_first: bool, trade_swept: bool) -> (Spec, Spec, Rig) {
    let followed = wallet(48);
    let mut rig = Rig::new(interest(
        &[
            SourcePart::TakerTrades,
            SourcePart::WalletActivity,
            SourcePart::Catalogue,
        ],
        &[followed],
    ))
    .await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    let trade = Spec::fill(254_001, wallet(46), None, 7, 3_000_000);
    let fill = Spec::fill(254_000, followed, Some(wallet(49)), 7, 2_000_000);
    let (logs, index) = if fill_first {
        (vec![fill.clone(), trade.clone()], 1)
    } else {
        (vec![trade.clone(), fill.clone()], 0)
    };
    let n = rig.block_picked(logs, |spec| spec.tx == trade.tx).await;
    assert_eq!(
        rig.alerts(&trade.leg()),
        1,
        "precondition: the trade went live"
    );
    assert_eq!(
        rig.alerts(&fill.leg()),
        0,
        "precondition: the fill was left out live"
    );
    let hash = rig.model().hash_of(n);
    rig.removed_at(n, &hash, &[(index, trade.clone())]).await;
    assert_eq!(rig.retractions(&trade.leg()), 1, "precondition: removed");
    assert!(rig.cursor() < n, "precondition: not swept yet");
    if !trade_swept {
        rig.model().omit.insert(trade.tx);
    }
    rig.until("finality passes the block", 60, |rig| rig.cursor() >= n)
        .await;
    (trade, fill, rig)
}

#[tokio::test]
async fn a_followed_fill_after_a_removed_s1_trade_goes_out_once_its_header_shows_its_hash() {
    let (trade, fill, rig) = a_fill_beside_a_removed_trade(false, true).await;
    assert_eq!(rig.alerts(&trade.leg()), 2, "the trade is included again");
    assert_eq!(rig.alerts(&fill.leg()), 1, "the fill is left out");
    assert!(
        rig.book().delayed.contains(&fill.leg()),
        "the fill, missed live and found by a sweep, went out as live"
    );
}

#[tokio::test]
async fn a_followed_fill_before_a_removed_s1_trade_goes_out_once_its_header_shows_its_hash() {
    let (trade, fill, rig) = a_fill_beside_a_removed_trade(true, true).await;
    assert_eq!(rig.alerts(&trade.leg()), 2, "the trade is included again");
    assert_eq!(rig.alerts(&fill.leg()), 1, "the fill is left out");
    assert!(
        rig.book().delayed.contains(&fill.leg()),
        "the fill, missed live and found by a sweep, went out as live"
    );
}

/// As above, but the sweep leaves the removed trade out: no log of the block is held as removed,
/// yet its hash is orphaned. The checked header still shows the hash, so the fill goes out.
#[tokio::test]
async fn a_followed_fill_beside_a_removed_s1_trade_the_sweep_left_out_goes_out() {
    let (trade, fill, rig) = a_fill_beside_a_removed_trade(true, false).await;
    assert_eq!(rig.alerts(&fill.leg()), 1, "the fill is left out");
    assert!(
        rig.book().delayed.contains(&fill.leg()),
        "the fill, missed live and found by a sweep, went out as live"
    );
    assert_eq!(
        rig.alerts(&trade.leg()),
        1,
        "the trade nobody shows again stays retracted"
    );
}

/// U31k (3): both providers answer the header of a sweep range's last block, capped at the
/// sweep's block count below `finalized` and asked for by number, under the next block's
/// number with its own hash. That is no header of the range's end: no finality step goes out on
/// it. Once the header is answered right, finality catches up, every step at a canonical hash.
#[tokio::test]
async fn a_sweep_range_end_answered_under_another_number_steps_nothing() {
    let followed = wallet(48);
    let mut rig = Rig::new(following(&[followed])).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.model().fail_sweeps = true;
    for _ in 0..320 {
        rig.block(Vec::new()).await;
    }
    let cursor = rig.cursor();
    let last = cursor + 300;
    assert!(
        last + DEPTH < rig.model().head,
        "precondition: the range ends below finalized"
    );
    {
        let mut model = rig.model();
        model.misnumber_headers.insert(last);
        model.fail_sweeps = false;
    }
    let canonical = |rig: &Rig| {
        rig.book()
            .cursor
            .is_none_or(|step| step.hash.to_string() == rig.model().hash_of(step.number.get()))
    };
    for _ in 0..20 {
        rig.block(Vec::new()).await;
        assert!(canonical(&rig), "a step at {:?}", rig.book().cursor);
        assert_eq!(
            rig.cursor(),
            cursor,
            "a step went out on a misnumbered header"
        );
    }
    rig.model().misnumber_headers.clear();
    let head = rig.model().head;
    rig.until("finality catches up", 120, |rig| rig.cursor() >= head)
        .await;
    assert!(canonical(&rig), "a step at {:?}", rig.book().cursor);
}

/// U31k (4): S1 subscribed all along, but its socket never brings one trade, and the sweeps fail
/// for 70 minutes. The trade a sweep then finds is over an hour below the head: like one S1
/// missed live, it is not sent, and lies in a recorded `BackfillCap` gap.
#[tokio::test]
async fn a_trade_s1_s_socket_left_out_found_over_an_hour_late_is_capped() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.model().fail_sweeps = true;
    let trade = Spec::fill(253_000, wallet(46), None, 7, 2_000_000);
    let n = rig.block_with(vec![trade.clone()], false).await;
    let mut s1 = Watched::default();
    s1.taker.push((n, trade.clone()));
    s1.blocks(&mut rig, 2_100, 100_000, 0).await;
    rig.model().fail_sweeps = false;
    let last = rig.model().head;
    s1.until(&mut rig, "finality catches up", 600, |rig| {
        rig.cursor() >= last
    })
    .await;
    s1.assert_capped(&rig).await;
}

/// As above, at the hour's edge: the sockets' last head is exactly an hour above the trade, and
/// then heads stop coming, the standby down, while blocks go on. The sweep that finds the trade
/// reads `finalized` past the hour: the newest height known, so the trade is capped there.
#[tokio::test]
async fn a_trade_s1_s_socket_left_out_is_capped_at_the_finalized_block_a_sweep_read() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.model().fail_sweeps = true;
    let trade = Spec::fill(253_200, wallet(46), None, 7, 2_000_000);
    let n = rig.block_with(vec![trade.clone()], false).await;
    for _ in 0..1_800 {
        rig.block(Vec::new()).await;
    }
    assert_eq!(
        rig.model().head,
        n + 1_800,
        "precondition: an hour of heads"
    );
    rig.model().down = Down::Standby;
    for _ in 0..(DEPTH + 2) {
        rig.block_without_head(Vec::new()).await;
    }
    rig.model().fail_sweeps = false;
    rig.until_quiet("finality reaches the trade", 120, |rig| rig.cursor() >= n)
        .await;
    assert_eq!(
        rig.stats().head,
        Some(BlockNumber::new(n + 1_800)),
        "precondition: no head past the hour came"
    );
    assert_eq!(
        rig.alerts(&trade.leg()),
        0,
        "S1 at {n} went out over an hour late"
    );
    let gaps = rig.gap_reasons().await;
    assert!(
        gaps.iter().any(|(reason, from, through)| {
            *reason == GapReason::BackfillCap && (*from..=*through).contains(&n)
        }),
        "S1 at {n} lies in no cap gap; gaps {gaps:?}"
    );
}

/// As above, but the sockets' heads stop within the sequencer's window of the trade, the standby
/// down, while the chain goes on past the hour. Had the sweep that finds the trade read no head,
/// it would hand the trade to the sequencer inside its window, to go out released rather than
/// late. Sockets that stale had a feed gap, though, so the sweep reads the head S1's cap is
/// judged at: the trade still obeys the hour the chain went on for, and lies in a cap gap.
#[tokio::test]
async fn a_trade_s1_s_socket_left_out_released_by_a_sweep_is_capped_at_its_finalized_block() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.model().fail_sweeps = true;
    let trade = Spec::fill(253_400, wallet(46), None, 7, 2_000_000);
    let n = rig.block_with(vec![trade.clone()], false).await;
    for _ in 0..300 {
        rig.block(Vec::new()).await;
    }
    rig.model().down = Down::Standby;
    for _ in 0..(1_800 - 300 + DEPTH + 2) {
        rig.block_without_head(Vec::new()).await;
    }
    rig.model().fail_sweeps = false;
    rig.until_quiet("finality reaches the trade", 600, |rig| rig.cursor() >= n)
        .await;
    assert_eq!(
        rig.health().head.map(|head| head.number),
        Some(BlockNumber::new(n + 300)),
        "precondition: no socket brought a head past the sequencer's window of the trade"
    );
    assert_eq!(
        rig.alerts(&trade.leg()),
        0,
        "S1 at {n} went out over an hour late"
    );
    let gaps = rig.gap_reasons().await;
    assert!(
        gaps.iter().any(|(reason, from, through)| {
            *reason == GapReason::BackfillCap && (*from..=*through).contains(&n)
        }),
        "S1 at {n} lies in no cap gap; gaps {gaps:?}"
    );
}

/// As above, but the hot socket keeps sending heads, one every 12 seconds, each the block after
/// the last it sent: it lags ever further behind the chain without a gap, and the standby, down,
/// never takes over. Over an hour on, the sweep that finds the trade reads no head, the socket's
/// last one still within the sequencer's window of the trade. The trade still obeys the hour the
/// sweep's `finalized` shows, and lies in a cap gap.
#[tokio::test]
async fn a_trade_s1_s_lagging_socket_left_out_is_capped_at_the_finalized_block_a_sweep_read() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    {
        let mut model = rig.model();
        model.fail_sweeps = true;
        model.down = Down::Standby;
    }
    let trade = Spec::fill(253_600, wallet(46), None, 7, 2_000_000);
    let n = rig.block_with(vec![trade.clone()], false).await;
    let mut shown = n;
    for block in 1..=(1_800 + DEPTH + 2) {
        if block % 6 == 0 {
            shown += 1;
            rig.block_showing(shown).await;
        } else {
            rig.block_without_head(Vec::new()).await;
        }
    }
    assert_eq!(
        rig.alerts(&trade.leg()),
        0,
        "precondition: nothing found the trade while the sweeps failed"
    );
    rig.model().fail_sweeps = false;
    rig.until_quiet("finality reaches the trade", 600, |rig| rig.cursor() >= n)
        .await;
    assert!(
        rig.health()
            .head
            .is_some_and(|head| head.number.get() < n + 400),
        "precondition: the socket's head stayed within the sequencer's window of the trade"
    );
    assert_eq!(
        rig.alerts(&trade.leg()),
        0,
        "S1 at {n} went out over an hour late"
    );
    let gaps = rig.gap_reasons().await;
    assert!(
        gaps.iter().any(|(reason, from, through)| {
            *reason == GapReason::BackfillCap && (*from..=*through).contains(&n)
        }),
        "S1 at {n} lies in no cap gap; gaps {gaps:?}"
    );
}

/// Ticks a second at a time until the health the chain task publishes each second shows block
/// `shown`, which only the standby's poll reads. The chain task never waits for the poll, whose
/// request and answer go through the runtime's IO driver: a tick that keeps the runtime busy
/// could leave it unread for seconds of virtual time, past the hot provider's staleness, when the
/// standby takes over and drops the poll in flight. So after each tick the test yields its turn
/// [`POLL_TURNS`] times, each of which lets the runtime poll its IO, before the clock moves
/// again. Bounded at a minute of virtual time.
async fn until_standby_shows(rig: &mut Rig, shown: u64) {
    let shows = |rig: &Rig| {
        rig.health()
            .head
            .is_some_and(|head| head.number.get() >= shown)
    };
    for _ in 0..60 {
        if shows(rig) {
            break;
        }
        rig.tick().await;
        for _ in 0..POLL_TURNS {
            tokio::task::yield_now().await;
        }
    }
}

/// How many turns of the runtime [`until_standby_shows`] gives a poll in flight: a loopback
/// round trip needs a few.
const POLL_TURNS: u32 = 200;
