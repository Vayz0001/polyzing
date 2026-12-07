//! Chain health stays current and honest (U31h): heads keep reaching the health page while the
//! engine holds the facts lane, finality lag counts from the newest head any read showed, and a
//! head a sweep read over HTTPS never passes for one a socket brought.

use std::time::Duration;

use polyzing_core::clock::Clock;
use polyzing_core::ids::BlockNumber;
use polyzing_core::rules::interest::{SourceInterest, SourcePart};
use polyzing_core::seams::SourcePart as HealthPart;
use polyzing_sources::health::{ChainWatch, Condition, HEADS_STALE_AFTER};

use super::{
    DEPTH, Down, PATIENCE, Rig, SECOND, Spec, following, interest, is_heads, pipeline_state,
    trades, wallet,
};

/// Mines an empty block and sends its head to whichever fake carries the heads, without waiting
/// for the chain task, which may be held on purpose. Says its number.
fn head_out(rig: &Rig) -> u64 {
    let (n, head) = {
        let mut model = rig.model();
        let n = model.mine(Vec::new());
        (n, model.block_json(n))
    };
    let heard = rig.hot.notify(is_heads, head.clone()) + rig.standby.notify(is_heads, head);
    assert!(heard > 0, "no fake carries the heads");
    n
}

/// One virtual second, then waits, in real time, until the chain task checked at it and finished
/// its jobs, as [`Rig::settle`] does, or waits on the facts lane. A check alone is not enough: the
/// tick that starts a sweep publishes its check at once, while the sweep is still out.
async fn second_or_held(rig: &Rig) {
    rig.clock.advance(SECOND);
    let now = rig.clock.now();
    let task = &rig.run.as_ref().unwrap().task;
    let (mut stats, mut health) = (task.stats.clone(), task.health.clone());
    // Each branch says whether its watch held; a closed watch means the chain task ended.
    let done = tokio::time::timeout(PATIENCE, async {
        tokio::select! {
            settled = stats.wait_for(|stats| stats.checked_at >= Some(now) && stats.jobs == 0) => settled.is_ok(),
            held = health.wait_for(|health| health.engine_backpressure) => held.is_ok(),
        }
    })
    .await;
    assert!(
        matches!(done, Ok(true)),
        "the chain task neither settled at {now:?} nor waits on the engine: {done:?}"
    );
}

/// The hot provider goes down and S1, if wanted, is refused, then 15 blocks pass: the standby's
/// socket carries the heads and the wallet's subscriptions, so no provider polls the head. With S1
/// wanted, its gap stays open, so every sweep reads the head over HTTPS; without, none does.
async fn sockets_on_the_standby(rig: &mut Rig) {
    {
        let mut model = rig.model();
        model.refuse_trades = true;
        model.down = Down::Hot;
    }
    for fake in [&rig.hot, &rig.standby] {
        fake.drop_connections();
    }
    for _ in 0..15 {
        rig.block(Vec::new()).await;
    }
    assert!(
        rig.standby.subscriptions().iter().any(is_heads),
        "precondition: the standby's socket carries the heads"
    );
}

/// Seconds pass, with no head on the sockets, until a sweep has read the logs through
/// `finalized`: for at most 30 seconds, three sweeps.
async fn swept_through(rig: &mut Rig, finalized: u64) {
    let through = |rig: &Rig| rig.model().swept.last().map(|(_, to)| *to) == Some(finalized);
    for _ in 0..30 {
        if through(rig) {
            return;
        }
        rig.tick().await;
        rig.settle().await;
    }
    assert!(
        through(rig),
        "precondition: no sweep read through block {finalized}"
    );
}

/// While the engine holds the facts lane, the chain task waits on its send, and the heads the
/// providers go on delivering still reach its health with their receipt times: a wait on the
/// engine is never a stale chain (A §3.9).
#[tokio::test]
async fn heads_reach_the_health_page_while_the_engine_holds_the_facts_lane() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    rig.hold_facts(true);
    // Each sweep sends a finality step, 10 s apart: the first after the hold waits.
    for _ in 0..15 {
        if rig.health().engine_backpressure {
            break;
        }
        head_out(&rig);
        second_or_held(&rig).await;
        second_or_held(&rig).await;
    }
    assert!(
        rig.health().engine_backpressure,
        "precondition: the chain task waits on the engine"
    );
    let held_at = rig.clock.now();
    let mut health = rig.run.as_ref().unwrap().task.health.clone();
    let mut first = None;
    // 16 virtual seconds of heads, one every two seconds.
    for _ in 0..8 {
        let n = head_out(&rig);
        let sent_at = rig.clock.now();
        // A bool, not the watch's read guard, which would block the chain task's next publish.
        let reached = tokio::time::timeout(
            PATIENCE,
            health.wait_for(|health| health.head.map(|head| head.number.get()) == Some(n)),
        )
        .await
        .is_ok_and(|read| read.is_ok());
        assert!(
            reached,
            "head {n} never reached the health page while the engine held the lane: {:?}",
            rig.health()
        );
        let now = rig.health();
        assert_eq!(
            now.head_received_at,
            Some(sent_at),
            "head {n}'s receipt time"
        );
        assert!(
            now.engine_backpressure,
            "the chain task still waits on the engine"
        );
        let carrying: Vec<_> = now
            .providers
            .iter()
            .filter(|provider| provider.carrying)
            .map(|provider| provider.last_head_at)
            .collect();
        assert_eq!(
            carrying,
            vec![Some(sent_at)],
            "the carrying provider's last head, as the failover poller reads it: {:?}",
            now.providers
        );
        first.get_or_insert(sent_at);
        rig.clock.advance(SECOND);
        rig.clock.advance(SECOND);
    }
    let advanced = rig
        .health()
        .head_received_at
        .zip(first)
        .map(|(last, first)| last.saturating_duration_since(first));
    assert_eq!(advanced, Some(Duration::from_secs(14)));
    assert!(
        rig.stats().checked_at <= Some(held_at),
        "the chain task did not run its checks meanwhile: it waited on the engine throughout"
    );

    rig.hold_facts(false);
    rig.settle().await;
    assert!(!rig.health().engine_backpressure);
}

/// With the sockets stale, sweeps that read the head over HTTPS far past theirs measure finality
/// lag from that head: a cursor held over 100 blocks below it is Degraded, not Healthy at the
/// sockets' lag.
#[tokio::test]
async fn finality_lag_counts_from_a_head_read_over_https_past_the_stale_sockets() {
    let followed = wallet(46);
    let mut rig = Rig::new(interest(
        &[SourcePart::TakerTrades, SourcePart::WalletActivity],
        &[followed],
    ))
    .await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    // A fill row the store refuses holds finality below its block.
    rig.faults().record_fills = true;
    let fill = Spec::fill(90_001, followed, Some(wallet(64)), 7, 2_000_000);
    let n = rig.block(vec![fill]).await;
    sockets_on_the_standby(&mut rig).await;
    let held = rig.cursor();
    assert!(held < n, "precondition: finality waits below the fill");
    let stats = rig.stats();
    assert_eq!(
        stats.finality,
        pipeline_state::HEALTHY,
        "precondition: {stats:?}"
    );
    // The sockets go quiet while 100 more blocks are mined.
    for _ in 0..100 {
        rig.model().mine(Vec::new());
    }
    let head = rig.model().head;
    swept_through(&mut rig, head - DEPTH).await;
    assert_eq!(rig.cursor(), held, "precondition: finality is still held");
    let stats = rig.stats();
    assert_eq!(
        stats.head,
        Some(BlockNumber::new(n + 15)),
        "precondition: the head read over HTTPS is left to the sockets"
    );
    assert_eq!(
        stats.finality_lag_blocks,
        Some(head - held),
        "lag from the head read over HTTPS: {stats:?}"
    );
    assert_eq!(stats.finality, pipeline_state::DEGRADED, "{stats:?}");
}

/// A head a sweep read over HTTPS and took, far past the sockets' stale one, is not published as
/// a head the sockets received: the health keeps the sockets' head and its receipt time, so the
/// health monitor sees the socket feed stale.
#[tokio::test]
async fn a_head_read_over_https_never_freshens_the_sockets_receipt_time() {
    let followed = wallet(47);
    let mut rig = Rig::new(interest(
        &[SourcePart::TakerTrades, SourcePart::WalletActivity],
        &[followed],
    ))
    .await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    sockets_on_the_standby(&mut rig).await;
    let socket_head = rig.model().head;
    let health = rig.health();
    assert_eq!(
        health.head.map(|head| head.number.get()),
        Some(socket_head),
        "precondition: the sockets' head"
    );
    let received = health.head_received_at.unwrap();
    // The sockets go quiet past the monitor's limit, then 450 blocks are mined.
    for _ in 0..11 {
        rig.tick().await;
        rig.settle().await;
    }
    for _ in 0..450 {
        rig.model().mine(Vec::new());
    }
    let head = rig.model().head;
    swept_through(&mut rig, head - DEPTH).await;
    assert_eq!(
        rig.stats().head,
        Some(BlockNumber::new(head)),
        "precondition: a sweep took the head it read over HTTPS"
    );
    let health = rig.health();
    assert_eq!(
        health.head.map(|head| head.number.get()),
        Some(socket_head),
        "the health shows the sockets' head"
    );
    assert_eq!(
        health.head_received_at,
        Some(received),
        "the health keeps the sockets' receipt time"
    );
    let now = rig.clock.now();
    assert!(now.saturating_duration_since(received) > HEADS_STALE_AFTER);
    let readings = ChainWatch::default().read(&health, &rig.stats(), false, now);
    assert_eq!(
        readings
            .get(&HealthPart::ChainHeads)
            .map(|reading| reading.condition),
        Some(Condition::Stale),
        "{readings:?}"
    );
}

/// With the sockets stale and no sweep reading the head (no S1, so every sweep skips it), finality
/// lag counts from the `finalized` block the sweeps read: a cursor held over 100 blocks below it
/// is Degraded, not Healthy at the sockets' lag.
#[tokio::test]
async fn finality_lag_counts_from_the_finalized_block_past_the_stale_sockets() {
    let followed = wallet(48);
    let mut rig = Rig::new(following(&[followed])).await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    // A fill row the store refuses holds finality below its block.
    rig.faults().record_fills = true;
    let fill = Spec::fill(90_002, followed, Some(wallet(65)), 7, 2_000_000);
    let n = rig.block(vec![fill]).await;
    sockets_on_the_standby(&mut rig).await;
    let held = rig.cursor();
    assert!(held < n, "precondition: finality waits below the fill");
    let stats = rig.stats();
    assert_eq!(
        stats.finality,
        pipeline_state::HEALTHY,
        "precondition: {stats:?}"
    );
    // The sockets go quiet while 100 more blocks are mined.
    for _ in 0..100 {
        rig.model().mine(Vec::new());
    }
    let head = rig.model().head;
    swept_through(&mut rig, head - DEPTH).await;
    assert_eq!(rig.cursor(), held, "precondition: finality is still held");
    let stats = rig.stats();
    assert_eq!(
        stats.head,
        Some(BlockNumber::new(n + 15)),
        "precondition: no head read over HTTPS was taken"
    );
    assert_eq!(
        stats.finality_lag_blocks,
        Some(head - DEPTH - held),
        "lag from the finalized block: {stats:?}"
    );
    assert_eq!(stats.finality, pipeline_state::DEGRADED, "{stats:?}");
}

/// After a sweep took a head it read over HTTPS, a socket head newer than the last one the chain
/// task handled but below the taken one still reaches the health with its receipt time, here
/// while the engine holds the facts lane: the health follows the sockets, never the taken head.
#[tokio::test]
async fn a_socket_head_below_a_taken_https_head_still_reaches_the_health() {
    let followed = wallet(49);
    let mut rig = Rig::new(interest(
        &[SourcePart::TakerTrades, SourcePart::WalletActivity],
        &[followed],
    ))
    .await;
    rig.start_live().await;
    rig.until("a first finality step", 20, |rig| rig.cursor() > 0)
        .await;
    sockets_on_the_standby(&mut rig).await;
    let socket_head = rig.model().head;
    for _ in 0..450 {
        rig.model().mine(Vec::new());
    }
    let taken = rig.model().head;
    swept_through(&mut rig, taken - DEPTH).await;
    assert_eq!(
        rig.stats().head,
        Some(BlockNumber::new(taken)),
        "precondition: a sweep took the head it read over HTTPS"
    );
    // One more block, unannounced, gives the next sweep, at most 10 s away, a finality step to
    // send.
    rig.hold_facts(true);
    rig.model().mine(Vec::new());
    for _ in 0..15 {
        if rig.health().engine_backpressure {
            break;
        }
        second_or_held(&rig).await;
    }
    assert!(
        rig.health().engine_backpressure,
        "precondition: the chain task waits on the engine"
    );
    let between = socket_head + 1;
    let sent_at = rig.clock.now();
    assert!(
        rig.announce_head(between) > 0,
        "precondition: a socket carries the heads"
    );
    let mut health = rig.run.as_ref().unwrap().task.health.clone();
    // A bool, not the watch's read guard: held across the awaits below, the guard would block
    // the chain task's next publish.
    let reached = tokio::time::timeout(
        PATIENCE,
        health.wait_for(|health| health.head.map(|head| head.number.get()) == Some(between)),
    )
    .await
    .is_ok_and(|read| read.is_ok());
    assert!(
        reached,
        "head {between} never reached the health: {:?}",
        rig.health()
    );
    assert_eq!(rig.health().head_received_at, Some(sent_at));

    rig.hold_facts(false);
    rig.settle().await;
}

/// A chain gone idle forgets its sockets' last head: on renewed demand health shows only a head
/// a socket of the new run brought, so health and the failover poller count the quiet from the
/// demand, not from the head before the chain idled.
#[tokio::test]
async fn renewed_demand_reads_no_head_until_a_socket_brings_one() {
    let mut rig = Rig::new(trades()).await;
    rig.start_live().await;
    assert!(rig.health().head_received_at.is_some(), "precondition");
    rig.set_interest(SourceInterest::default());
    rig.until_quiet("the chain goes idle", 10, |rig| !rig.stats().connected)
        .await;
    assert_eq!(rig.health().head, None, "{:?}", rig.health());
    assert_eq!(rig.health().head_received_at, None, "{:?}", rig.health());
    let renewed_at = rig.clock.now();
    rig.set_interest(trades());
    rig.until_quiet("the chain connects again", 10, |rig| rig.stats().connected)
        .await;
    // Any head shown now came on a socket of the new run.
    assert!(
        rig.health()
            .head_received_at
            .is_none_or(|at| at >= renewed_at),
        "{:?}",
        rig.health()
    );
}
