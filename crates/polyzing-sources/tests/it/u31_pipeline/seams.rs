//! The `WalletLedger` v2 seam (U31s) through a scripted ledger: the chain task sends the
//! position facts the ledger makes like legs, holds finality for it, runs its requests and tells
//! it what the engine recorded.

use std::sync::{Arc, Mutex};

use polyzing_core::ids::{BlockNumber, Wallet};
use polyzing_core::seams::FinalizedPosition;
use polyzing_sources::chain::decode::DecodedLog;
use polyzing_sources::chain::pipeline::WalletLedger;

use super::{Rig, lock, trades};

/// A finality step as the ledger saw it.
#[derive(Debug)]
struct Step {
    /// The step's block.
    through: BlockNumber,
}

/// What the scripted ledger does and what it was asked: the test changes it while the chain task
/// runs, and it outlives a restart.
#[derive(Debug, Default)]
struct Script {
    /// Every finality step, in order.
    steps: Vec<Step>,
    /// What `held_from` answers.
    held_from: Option<BlockNumber>,
}

type Shared = Arc<Mutex<Script>>;

/// A ledger that does what its script says. Each transfer it takes makes a draft of the
/// receiver's position, at the next revision of its key in this run.
struct Scripted {
    script: Shared,
}

impl Scripted {
    fn new(script: &Shared) -> Box<Self> {
        Box::new(Self {
            script: Arc::clone(script),
        })
    }
}

impl WalletLedger for Scripted {
    fn covered(&mut self, _wallet: Wallet, _from: BlockNumber) {}

    fn dropped(&mut self, _wallet: Wallet) {}

    fn arrived_late(&mut self, _log: &DecodedLog) {}

    fn stalled(&mut self, _wallet: Wallet) {}

    fn finalize(&mut self, through: BlockNumber) -> Vec<FinalizedPosition> {
        lock(&self.script).steps.push(Step { through });
        Vec::new()
    }

    fn held_from(&self) -> Option<BlockNumber> {
        lock(&self.script).held_from
    }
}

/// Starts the chain task with a scripted ledger and lets it subscribe and finish its first
/// backfills, as `Rig::start_live` does.
async fn start_live(rig: &mut Rig, script: &Shared) {
    let ledger = Scripted::new(script);
    rig.start_with_ledger(None, ledger).await;
    rig.until("the chain task subscribes", 20, Rig::subscribed_logs)
        .await;
    for _ in 0..3 {
        rig.block(Vec::new()).await;
    }
}

#[tokio::test]
async fn held_from_keeps_every_finality_step_below_it_until_it_is_released() {
    let mut rig = Rig::new(trades()).await;
    let script = Shared::default();
    start_live(&mut rig, &script).await;
    let held = rig.model().head + 2;
    lock(&script).held_from = Some(BlockNumber::new(held));
    let before = lock(&script).steps.len();
    for _ in 0..15 {
        rig.block(Vec::new()).await;
    }
    assert!(rig.cursor() < held, "the step passed the held block");
    let steps: Vec<u64> = lock(&script).steps[before..]
        .iter()
        .map(|step| step.through.get())
        .collect();
    assert!(!steps.is_empty(), "finality goes on below the held block");
    assert!(steps.iter().all(|through| *through < held), "{steps:?}");
    lock(&script).held_from = None;
    rig.until("finality passes the released block", 30, |rig| {
        rig.cursor() >= held
    })
    .await;
}
