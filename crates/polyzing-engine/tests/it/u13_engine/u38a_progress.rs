//! U38A: the engine's progress on the facts lane, which a replay harness waits on: every item
//! a handle submits is counted, and every item the engine took is counted done exactly once,
//! when the batch that took it commits, whatever the batch made of it.

use polyzing_core::ids::{BlockHash, BlockNumber};
use polyzing_core::seams::{ChainBlock, FactSink, FactsItem, FinalityCommit};
use polyzing_engine::engine::{Engine, EngineStats};
use serde_json::json;
use tokio::sync::watch;
use tokio::time::timeout;

use super::{Fault, PATIENCE, World, cursor_advances, every_time, whale_rule};

/// Waits until `stats` count `done` items done, and returns them.
async fn until_done(stats: &mut watch::Receiver<EngineStats>, done: u64) -> EngineStats {
    // A bool, not the watch's read guard, which would block the engine's next publish.
    let reached = timeout(PATIENCE, stats.wait_for(|stats| stats.facts_done >= done))
        .await
        .is_ok_and(|reached| reached.is_ok());
    let seen = *stats.borrow();
    assert!(reached, "never {done} done: {seen:?}");
    seen
}

#[tokio::test]
async fn every_fact_of_batches_that_fire_alerts_is_done_once() {
    let world = World::new().await;
    world.rule(whale_rule(every_time())).await;
    let running = world.start();
    let mut stats = running.handle.stats();
    assert_eq!(*stats.borrow(), EngineStats::default());

    for tx in 1..=3 {
        running
            .handle
            .send(FactsItem::Fact(Box::new(world.leg(tx, 60_000, 0))))
            .await
            .unwrap();
    }
    let done = until_done(&mut stats, 3).await;
    assert_eq!(
        done,
        EngineStats {
            facts_submitted: 3,
            facts_done: 3,
        }
    );
    assert_eq!(world.alert_count().await, 3, "each leg fired");
    running.stop().await;
}

#[tokio::test]
async fn facts_whose_batch_commits_nothing_are_done_too() {
    let world = World::new().await;
    let cooldown = json!({"mode": "cooldown", "window": "5m", "group_by": ["wallet"]});
    world.rule(whale_rule(cooldown)).await;
    // The store keeps finality steps out of SQLite: only their count matters here.
    let running = world.start_on(world.faulty());
    let mut stats = running.handle.stats();

    let fired = world.leg(1, 60_000, 0);
    running
        .handle
        .send(FactsItem::Fact(Box::new(fired.clone())))
        .await
        .unwrap();
    until_done(&mut stats, 1).await;
    assert_eq!(world.alert_count().await, 1);

    let step = FinalityCommit {
        through_block: ChainBlock {
            number: BlockNumber::new(10),
            hash: BlockHash::from_bytes([0x10; 32]),
            time: world.now(),
        },
        positions: Vec::new(),
    };
    let nothing = [
        // The same wallet within the cooldown: suppressed.
        FactsItem::Fact(Box::new(world.leg(2, 70_000, 0))),
        // The fired leg again: a duplicate.
        FactsItem::Fact(Box::new(fired)),
        // Below the rule's threshold: no match.
        FactsItem::Fact(Box::new(world.leg(3, 10, 0))),
        // A retraction of a fact never seen.
        FactsItem::Fact(Box::new(
            world.retraction(&world.leg(4, 60_000, 0).fact_key),
        )),
        FactsItem::Finality(step),
        // A cursor advance alone.
        FactsItem::Cursor(cursor_advances(1)[0]),
    ];
    for item in nothing {
        running.handle.send(item).await.unwrap();
    }
    let done = until_done(&mut stats, 7).await;
    assert_eq!(
        done,
        EngineStats {
            facts_submitted: 7,
            facts_done: 7,
        }
    );
    assert_eq!(world.alert_count().await, 1, "nothing else fired");
    running.stop().await;
}

#[tokio::test]
async fn a_mixed_batch_that_failed_twice_is_done_once_when_it_commits() {
    let world = World::new().await;
    world.rule(whale_rule(every_time())).await;
    let store = world.faulty();
    let conflicting = world.leg(1, 60_000, 0);
    let fired = world.leg(2, 70_000, 0);
    let small = world.leg(3, 10, 0);
    store.fail_commits([
        Fault::ConflictOn(conflicting.fact_key.clone()),
        Fault::Saturated,
    ]);
    // Queued before the engine runs, so the three form one batch.
    let (engine, handle) = Engine::new();
    let mut stats = handle.stats();
    for fact in [&conflicting, &fired, &small] {
        handle
            .send(FactsItem::Fact(Box::new(fact.clone())))
            .await
            .unwrap();
    }
    assert_eq!(
        *stats.borrow(),
        EngineStats {
            facts_submitted: 3,
            facts_done: 0,
        }
    );
    let running = world.run(engine, handle.clone(), store);

    // A conflict rebuilt the batch, then a full writer queue: the retry waits on the clock.
    timeout(PATIENCE, world.clock.wait_for_sleepers(1))
        .await
        .unwrap();
    assert_eq!(
        stats.borrow().facts_done,
        0,
        "nothing is done before the batch commits"
    );
    world.clock.advance(std::time::Duration::from_millis(100));
    let done = until_done(&mut stats, 3).await;
    assert_eq!(
        done,
        EngineStats {
            facts_submitted: 3,
            facts_done: 3,
        },
        "the conflicting fact left out is done with its batch, and nothing twice"
    );
    assert_eq!(world.alert_count().await, 1, "only the unrelated leg fired");
    running.stop().await;
}

#[tokio::test]
async fn an_item_on_the_lane_is_counted_submitted_before_the_engine_takes_it() {
    let world = World::new().await;
    world.rule(whale_rule(every_time())).await;
    // The engine does not run yet: what is sent waits on the lane.
    let (engine, handle) = Engine::new();
    let mut stats = handle.stats();
    handle
        .send(FactsItem::Fact(Box::new(world.leg(1, 60_000, 0))))
        .await
        .unwrap();
    assert_eq!(
        *stats.borrow_and_update(),
        EngineStats {
            facts_submitted: 1,
            facts_done: 0,
        },
        "a queued item shows as submitted and not done"
    );

    let running = world.run(engine, handle.clone(), world.faulty());
    let done = until_done(&mut stats, 1).await;
    assert_eq!(
        done,
        EngineStats {
            facts_submitted: 1,
            facts_done: 1,
        }
    );
    assert_eq!(world.alert_count().await, 1);
    running.stop().await;
}

/// Producers on other threads race the engine: no snapshot may show an item done before it
/// shows it submitted, or a harness could read the two equal while an item is on the lane.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_snapshot_shows_more_done_than_submitted() {
    const PRODUCERS: i64 = 4;
    const EACH: i64 = 50;
    const ALL: u64 = 200;
    let world = World::new().await;
    let running = world.start_on(world.faulty());
    let mut watcher = running.handle.stats();
    let watching = tokio::spawn(async move {
        while watcher.changed().await.is_ok() {
            let seen = *watcher.borrow_and_update();
            if seen.facts_done > seen.facts_submitted {
                return Some(seen);
            }
            if seen.facts_done >= ALL {
                break;
            }
        }
        None
    });
    let producers: Vec<_> = (0..PRODUCERS)
        .map(|producer| {
            let handle = running.handle.clone();
            tokio::spawn(async move {
                for cursor in cursor_advances(EACH * (producer + 1))
                    .into_iter()
                    .skip(usize::try_from(EACH * producer).unwrap())
                {
                    handle.send(FactsItem::Cursor(cursor)).await.unwrap();
                }
            })
        })
        .collect();
    for producer in producers {
        producer.await.unwrap();
    }
    let mut stats = running.handle.stats();
    let done = until_done(&mut stats, ALL).await;
    assert_eq!(
        done,
        EngineStats {
            facts_submitted: ALL,
            facts_done: ALL,
        }
    );
    let broken = timeout(PATIENCE, watching).await.unwrap().unwrap();
    assert_eq!(
        broken, None,
        "a snapshot counted an item done before submitted"
    );
    running.stop().await;
}
