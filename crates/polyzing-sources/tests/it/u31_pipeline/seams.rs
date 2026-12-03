//! The `WalletLedger` v2 seam (U31s) through a scripted ledger: the chain task sends the
//! position facts the ledger makes like legs, holds finality for it, runs its requests and tells
//! it what the engine recorded.

use std::collections::{BTreeMap, VecDeque};
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::event::envelope::{Envelope, Finality, SchemaVersion, SourceRef};
use polyzing_core::event::fact::{ContentHash, FactKey};
use polyzing_core::event::json::event_v1;
use polyzing_core::event::kinds::{EventKind, MarketLink, PositionChange, PositionChangeKind};
use polyzing_core::ids::{BlockHash, BlockNumber, ConditionId, EventId, TokenId, TxHash, Wallet};
use polyzing_core::money::Shares;
use polyzing_core::seams::FinalizedPosition;
use polyzing_core::severity::Scope;
use polyzing_sources::chain::ProviderName;
use polyzing_sources::chain::decode::{ChainEvent, DecodedLog};
use polyzing_sources::chain::pipeline::{
    LedgerLogs, LedgerOutput, PositionDraft, PositionFact, WalletLedger,
};
use polyzing_sources::chain::sequencer::Release;
use polyzing_store::seen::SeenFacts;

use super::{Model, Rig, Spec, following, lock, trades, tx_hash, wallet, word};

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
    /// The market every draft carries; `Unknown` when `None`.
    market: Option<MarketLink>,
    /// What the next polls hand back, one each.
    polls: VecDeque<LedgerOutput>,
}

type Shared = Arc<Mutex<Script>>;

/// A ledger that does what its script says. Each transfer it takes makes a draft of the
/// receiver's position, at the next revision of its key in this run.
struct Scripted {
    script: Shared,
    revisions: BTreeMap<FactKey, u16>,
}

impl Scripted {
    fn new(script: &Shared) -> Box<Self> {
        Box::new(Self {
            script: Arc::clone(script),
            revisions: BTreeMap::new(),
        })
    }

    /// A draft of the receiver's position for each item of each transfer among `logs`, each
    /// with the provider that served it and whether it was missed live.
    fn drafts<'a>(
        &mut self,
        logs: impl Iterator<Item = (&'a DecodedLog, &'a ProviderName, bool)>,
    ) -> Vec<PositionFact> {
        let market = lock(&self.script)
            .market
            .clone()
            .unwrap_or(MarketLink::Unknown);
        let mut facts = Vec::new();
        for (log, provider, delayed) in logs {
            let ChainEvent::Transfer(transfer) = &log.event else {
                continue;
            };
            for item in &transfer.items {
                let change = PositionChange {
                    wallet: transfer.to,
                    token: item.token,
                    tx: log.key.tx,
                    block: log.block,
                    change: PositionChangeKind::TransferIn,
                    size_before: Shares::ZERO,
                    size_after: item.amount,
                    market: market.clone(),
                };
                let next = self.revisions.entry(change.fact_key()).or_default();
                let revision = *next;
                *next += 1;
                facts.push(PositionFact::Changed(PositionDraft {
                    change,
                    block_hash: log.key.block_hash,
                    revision,
                    provider: provider.clone(),
                    delayed,
                }));
            }
        }
        facts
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

    fn apply(&mut self, logs: LedgerLogs<'_>) -> LedgerOutput {
        let facts = match logs {
            LedgerLogs::Released(released) => {
                self.drafts(released.iter().filter_map(|release| match release {
                    Release::Log(log) => Some((&log.log, &log.provider, log.delayed)),
                    Release::Removed(_) | Release::Lapsed(_) | Release::GaveUp(_) => None,
                }))
            }
            LedgerLogs::Late { provider, logs } => {
                self.drafts(logs.iter().map(|log| (log, provider, true)))
            }
        };
        LedgerOutput {
            facts,
            requests: Vec::new(),
        }
    }

    fn poll(&mut self, _now: UtcMillis) -> LedgerOutput {
        lock(&self.script).polls.pop_front().unwrap_or_default()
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

fn provider(name: &str) -> ProviderName {
    ProviderName::new(name).unwrap()
}

fn token(n: u64) -> TokenId {
    TokenId::from_be_bytes(word(n))
}

fn tx(n: u64) -> TxHash {
    tx_hash(n).parse().unwrap()
}

/// The key of `wallet`'s position change in token `token_n` by transaction `tx_n`.
fn position_key(wallet: Wallet, token_n: u64, tx_n: u64) -> FactKey {
    FactKey::position_change(wallet, token(token_n), tx(tx_n))
}

/// `wallet`'s position in token `token_n` growing from nothing to 2 shares by transaction
/// `tx_n` in block `n`.
fn change(wallet: Wallet, token_n: u64, tx_n: u64, n: u64, market: MarketLink) -> PositionChange {
    PositionChange {
        wallet,
        token: token(token_n),
        tx: tx(tx_n),
        block: BlockNumber::new(n),
        change: PositionChangeKind::TransferIn,
        size_before: Shares::ZERO,
        size_after: Shares::from_micros(2_000_000).unwrap(),
        market,
    }
}

/// A first draft of that change, at block hash `hash`.
fn draft(wallet: Wallet, token_n: u64, tx_n: u64, n: u64, hash: BlockHash) -> PositionDraft {
    PositionDraft {
        change: change(wallet, token_n, tx_n, n, MarketLink::Unknown),
        block_hash: hash,
        revision: 0,
        provider: provider("hot"),
        delayed: false,
    }
}

/// What a poll or an answer hands back to send `facts`.
fn sending(facts: Vec<PositionFact>) -> LedgerOutput {
    LedgerOutput {
        facts,
        requests: Vec::new(),
    }
}

/// Block `n`'s time.
fn block_time(n: u64) -> UtcMillis {
    UtcMillis::from_millis(i64::try_from(Model::time(n)).unwrap() * 1_000)
}

/// A hash no provider has a block of, at block `n`.
fn unknown_hash(n: u64) -> BlockHash {
    BlockHash::from_str(&format!("0x{:016x}{n:048x}", u64::MAX >> 8)).unwrap()
}

/// Whether a provider was asked for block `n`'s header by its hash.
fn read_by_hash(rig: &Rig, n: u64) -> bool {
    let hash = rig.model().hash_of(n);
    [&rig.hot, &rig.standby].iter().any(|fake| {
        fake.calls()
            .iter()
            .any(|call| call.method == "eth_getBlockByHash" && call.params[0] == hash.as_str())
    })
}

/// The content hash the engine keeps of a position fact with `change`: its payload's.
fn content_of(change: PositionChange) -> ContentHash {
    let at = UtcMillis::from_millis(0);
    let envelope = Envelope {
        schema: SchemaVersion::V1,
        id: EventId::new(at),
        fact_key: change.fact_key(),
        revision: 0,
        scope: Scope::Public,
        source: SourceRef::Chain {
            provider: "hot".to_owned(),
        },
        occurred_at: at,
        observed_at: at,
        finality: Finality::Pending,
        delayed: false,
        kind: EventKind::PositionChanged(change),
    };
    ContentHash::of_json(&event_v1(&envelope).unwrap()["payload"])
}

/// The content hash the engine recorded of `key`.
async fn recorded_content(rig: &Rig, key: &FactKey) -> Option<ContentHash> {
    rig.store
        .lookup(std::slice::from_ref(key), rig.clock.now())
        .await
        .unwrap()
        .into_iter()
        .next()
        .map(|fact| fact.state.content_hash)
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

#[tokio::test]
async fn a_released_draft_goes_out_with_its_blocks_leg_at_its_header_time_read_by_hash() {
    let followed = wallet(150);
    let mut rig = Rig::new(following(&[followed])).await;
    let fill = Spec::fill(1500, followed, Some(wallet(151)), 7, 2_000_000);
    let transfer = Spec::transfer(1501, wallet(151), followed, 7, 2_000_000);
    // Mined before the start, so the new wallet's backfill delivers it and no head brought its
    // header: the batch reads it by hash, and neither provider serves it yet.
    let n = rig.model().mine(vec![fill.clone(), transfer]);
    {
        let mut model = rig.model();
        model.hot_hides.insert(n);
        model.standby_hides_headers = true;
    }
    let combo = MarketLink::Combo {
        condition_id: ConditionId::from_bytes(word(15)),
    };
    let script = Shared::default();
    {
        let mut script = lock(&script);
        // No step confirms the facts final while they are checked.
        script.held_from = Some(BlockNumber::new(n));
        script.market = Some(combo.clone());
    }
    start_live(&mut rig, &script).await;
    let key = position_key(followed, 7, 1501);
    rig.until("the block's facts wait for its header", 10, |rig| {
        rig.stats().unsent_facts >= 2
    })
    .await;
    assert_eq!(rig.alerts(&fill.leg()), 0);
    assert_eq!(rig.alerts(&key), 0, "the draft waits with its block's leg");
    {
        let mut model = rig.model();
        model.hot_hides.remove(&n);
        model.standby_hides_headers = false;
    }
    rig.until_quiet("the block's facts go out", 10, |rig| rig.alerts(&key) == 1)
        .await;
    assert_eq!(rig.alerts(&fill.leg()), 1, "with its block's leg");
    assert!(read_by_hash(&rig, n));
    {
        let book = rig.book();
        assert_eq!(book.occurred.get(&key), Some(&block_time(n)));
        assert_eq!(book.occurred.get(&fill.leg()), Some(&block_time(n)));
        assert!(!book.finals.contains(&key), "pending");
        assert_eq!(
            book.delayed.contains(&key),
            book.delayed.contains(&fill.leg())
        );
    }
    assert_eq!(
        recorded_content(&rig, &key).await,
        Some(content_of(change(followed, 7, 1501, n, combo))),
        "the draft goes out as made, its combo market kept"
    );
}

#[tokio::test]
async fn a_late_draft_goes_out_final_and_delayed_at_its_header_time() {
    let followed = wallet(152);
    let mut rig = Rig::new(following(&[followed])).await;
    let script = Shared::default();
    start_live(&mut rig, &script).await;
    let transfer = Spec::transfer(1520, wallet(153), followed, 7, 2_000_000);
    let n = rig.block_with(vec![transfer], false).await;
    rig.kill().await;
    assert!(rig.cursor() < n, "the transfer is not final yet");
    // 450 blocks while down: block n is more than 400 below the head at the restart, so the
    // sweep hands its logs on as late ones.
    rig.down((0..450).map(|_| Vec::new()).collect());
    rig.model().fail_sweeps = true;
    start_live(&mut rig, &script).await;
    for _ in 0..30 {
        rig.tick().await;
    }
    rig.model().fail_sweeps = false;
    rig.until("finality passes the transfer", 60, |rig| rig.cursor() >= n)
        .await;
    let key = position_key(followed, 7, 1520);
    {
        let book = rig.book();
        assert_eq!(book.alerts.get(&key), Some(&1));
        assert!(book.finals.contains(&key), "final");
        assert!(book.delayed.contains(&key), "delayed");
        assert_eq!(book.occurred.get(&key), Some(&block_time(n)));
    }
    assert!(read_by_hash(&rig, n), "a transfer's header is read by hash");
}

#[tokio::test]
async fn a_draft_whose_header_cannot_be_read_holds_the_step_below_its_block() {
    let mut rig = Rig::new(trades()).await;
    let script = Shared::default();
    start_live(&mut rig, &script).await;
    let n = rig.block(Vec::new()).await;
    let held = draft(wallet(154), 7, 1540, n, unknown_hash(n));
    let key = held.change.fact_key();
    lock(&script)
        .polls
        .push_back(sending(vec![PositionFact::Changed(held)]));
    rig.until("finality reaches the block below", 30, |rig| {
        rig.cursor() + 1 >= n
    })
    .await;
    for _ in 0..10 {
        rig.block(Vec::new()).await;
    }
    assert_eq!(
        rig.cursor(),
        n - 1,
        "the step stays below the draft's block"
    );
    assert_eq!(rig.alerts(&key), 0);
}

#[tokio::test]
async fn after_a_restart_a_draft_goes_out_at_the_revision_after_the_recorded_one() {
    let followed = wallet(155);
    let mut rig = Rig::new(following(&[followed])).await;
    let script = Shared::default();
    start_live(&mut rig, &script).await;
    let transfer = Spec::transfer(1550, wallet(156), followed, 7, 2_000_000);
    let n = rig.block(vec![transfer]).await;
    rig.block(Vec::new()).await;
    let key = position_key(followed, 7, 1550);
    assert_eq!(rig.alerts(&key), 1);
    assert_eq!(rig.book().revisions.get(&key), Some(&0));
    rig.kill().await;
    assert!(rig.cursor() < n, "the transfer is still pending");
    // The restarted ledger drafts the replayed transfer at revision 0 again.
    start_live(&mut rig, &script).await;
    rig.until("finality passes the transfer", 30, |rig| rig.cursor() >= n)
        .await;
    let book = rig.book();
    assert_eq!(book.revisions.get(&key), Some(&1));
    assert!(book.stale.is_empty(), "{:?}", book.stale);
    assert_eq!(book.alerts.get(&key), Some(&1));
}
