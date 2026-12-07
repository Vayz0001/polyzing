//! U38L: a fill of a leg already emitted, arriving after the leg's group closed, revises the
//! leg once (A §3.3, §6.7): live on its subscription, or found by the finality sweep.

use super::*;

/// A followed wallet's maker fill and a second fill of the same leg (same transaction, wallet,
/// token, side and role) at the next log index of the same block.
fn two_fills(followed: Wallet) -> (Spec, Spec) {
    (
        Spec::fill(90_001, followed, Some(wallet(64)), 7, 1_000_000),
        Spec::fill(90_001, followed, Some(wallet(65)), 7, 3_000_000),
    )
}

/// Sends `spec`, the log at `index` of block `n`, to the subscriptions that carry it, and
/// waits until the chain task read it.
async fn send_live(rig: &mut Rig, n: u64, index: usize, spec: &Spec) {
    let note = {
        let model = rig.model();
        let hash = model.hash_of(n);
        model.log_json(n, index, spec, false, &hash)
    };
    rig.sent += notify_log(&[&rig.hot, &rig.standby], spec, &note).await;
    rig.settle().await;
}

/// Mines `first` and `late` in one block, sends only `first` live while every `eth_getLogs`
/// leaves `late` out, and lets the next head close the group. Returns the block.
async fn first_fill_out(rig: &mut Rig, first: &Spec, late: &Spec) -> u64 {
    rig.start_live().await;
    let n = rig.model().head + 1;
    rig.model().omit_logs.insert((n, 1));
    let mined = rig
        .block_picked(vec![first.clone(), late.clone()], |spec| {
            spec.topics == first.topics
        })
        .await;
    assert_eq!(mined, n);
    rig.block(Vec::new()).await;
    assert_eq!(
        rig.book().leg_fills.get(&first.leg()).cloned(),
        Some(vec![1]),
        "precondition: the leg went out with the first fill alone"
    );
    rig.model().omit_logs.clear();
    n
}

#[tokio::test]
async fn a_fill_arriving_live_after_its_leg_went_out_revises_the_leg_once() {
    let followed = wallet(46);
    let mut rig = Rig::new(following(&[followed])).await;
    let (first, late) = two_fills(followed);
    let n = first_fill_out(&mut rig, &first, &late).await;
    send_live(&mut rig, n, 1, &late).await;
    rig.until_quiet("the leg revised", 10, |rig| {
        rig.book().leg_fills.get(&first.leg()).map(Vec::len) == Some(2)
    })
    .await;
    rig.until("the sweep passes the block", 30, |rig| rig.cursor() >= n)
        .await;
    let book = rig.book();
    assert_eq!(book.leg_fills.get(&first.leg()), Some(&vec![1, 2]));
    assert_eq!(book.revisions.get(&first.leg()), Some(&1));
    assert_eq!(book.alerts.get(&first.leg()), Some(&1));
    assert!(!book.delayed.contains(&first.leg()));
}

#[tokio::test]
async fn a_fill_only_the_sweep_finds_after_its_leg_went_out_revises_the_leg_once() {
    let followed = wallet(47);
    let mut rig = Rig::new(following(&[followed])).await;
    let (first, late) = two_fills(followed);
    let n = first_fill_out(&mut rig, &first, &late).await;
    rig.until("the sweep passes the block", 30, |rig| rig.cursor() >= n)
        .await;
    let book = rig.book();
    assert_eq!(book.leg_fills.get(&first.leg()), Some(&vec![1, 2]));
    assert_eq!(book.revisions.get(&first.leg()), Some(&1));
    assert_eq!(book.alerts.get(&first.leg()), Some(&1));
    assert!(book.delayed.contains(&first.leg()));
}
