//! U38A: the chain task's progress counters, which a replay harness waits on instead of time:
//! the feed frames it has handled whole, the items it handed to the facts lane, and when its
//! fallback timer fires next.
//!
//! The chain is U31's rig (fakes, model and store), but the chain task runs here on a facts lane
//! that counts what it takes and can hold it, as a full lane does, so the counters are checked
//! against exactly what was sent and taken. The clock is a `ManualClock`: nothing waits on real
//! time but the patience of a failing test.

#![cfg(test)]

use std::num::{NonZeroU32, NonZeroUsize};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use futures_util::future::BoxFuture;
use polyzing_core::clock::Clock;
use polyzing_core::event::kinds::MarketLink;
use polyzing_core::ids::{TokenId, Wallet};
use polyzing_core::rules::interest::{SourceInterest, SourcePart};
use polyzing_core::seams::{EngineStopped, FactSink, FactsItem, StopTrigger, stop_signal};
use polyzing_net::ws::WsConnector;
use polyzing_sources::chain::contracts::ContractRegistry;
use polyzing_sources::chain::pipeline::{
    self, ChainDeps, ChainStats, ChainTask, NoLedger, REFETCH_GRACE,
};
use polyzing_sources::chain::provider::{Provider, ProviderConfig, ProviderRole};
use polyzing_sources::chain::sequencer::FALLBACK_CLOSE;
use polyzing_sources::chain::{ChainHealth, ProviderName};
use polyzing_sources::data_api::MarketResolver;
use polyzing_testkit::fake_rpc::FakeRpc;
use serde_json::{Value, json};
use tokio::sync::watch;
use url::Url;

use crate::u31_pipeline::{Rig, Spec, following, is_heads, is_logs, matches, trades, wallet};

/// How long a test waits in real time for the chain task before it fails.
const PATIENCE: Duration = Duration::from_secs(30);
const SECOND: Duration = Duration::from_secs(1);

/// A facts lane that counts every item it takes, and takes none while held.
struct Lane {
    taken: AtomicU64,
    open: watch::Receiver<bool>,
}

impl Lane {
    fn taken(&self) -> u64 {
        self.taken.load(Ordering::SeqCst)
    }
}

impl FactSink for Lane {
    fn send(&self, _item: FactsItem) -> BoxFuture<'_, Result<(), EngineStopped>> {
        Box::pin(async move {
            // The test keeps the gate's sender for as long as the chain task runs.
            if self.open.clone().wait_for(|open| *open).await.is_err() {
                return Err(EngineStopped);
            }
            self.taken.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
    }
}

/// Knows no market.
struct NoMarkets;

impl MarketResolver for NoMarkets {
    fn markets<'a>(&'a self, _tokens: &'a [TokenId]) -> BoxFuture<'a, Vec<MarketLink>> {
        Box::pin(async { Vec::new() })
    }
}

fn provider(
    name: &str,
    role: ProviderRole,
    fake: &FakeRpc,
    clock: &Arc<dyn Clock>,
    sockets: &Arc<WsConnector>,
) -> Arc<Provider> {
    let config = ProviderConfig::new(
        ProviderName::new(name).unwrap(),
        role,
        Url::parse(&fake.ws_url()).unwrap(),
        Url::parse(&fake.http_url()).unwrap(),
    )
    .unwrap()
    .with_requests_per_second(NonZeroU32::new(100_000).unwrap());
    Arc::new(Provider::new(config, Arc::clone(clock), Arc::clone(sockets)).unwrap())
}

/// The chain task following S1 on the rig's fakes, over the counting lane.
struct Chain {
    rig: Rig,
    task: ChainTask,
    lane: Arc<Lane>,
    /// Frames the fakes delivered to the chain task's subscriptions so far.
    sent: AtomicU64,
    open: watch::Sender<bool>,
    stop: StopTrigger,
    interest: watch::Sender<Arc<SourceInterest>>,
}

impl Chain {
    /// Starts the chain task on S1 and steps blocks until it is subscribed and live.
    async fn start() -> Self {
        Self::start_on(trades()).await
    }

    /// Starts the chain task on `wanted` and steps blocks until a log subscription is live. While
    /// S1 is wanted, each of the last blocks holds a fill.
    async fn start_on(wanted: SourceInterest) -> Self {
        Self::run_on(Rig::new(wanted.clone()).await, wanted).await
    }

    /// Starts the chain task on `rig` for `wanted`, as [`Chain::start_on`] describes.
    async fn run_on(rig: Rig, wanted: SourceInterest) -> Self {
        let s1 = wanted.parts.contains(&SourcePart::TakerTrades);
        let clock: Arc<dyn Clock> = Arc::new(rig.clock.clone());
        let sockets = Arc::new(WsConnector::new(Arc::clone(&clock)).unwrap());
        let providers = vec![
            provider("hot", ProviderRole::Hot, &rig.hot, &clock, &sockets),
            provider(
                "standby",
                ProviderRole::Standby,
                &rig.standby,
                &clock,
                &sockets,
            ),
        ];
        let (open, gate) = watch::channel(true);
        let lane = Arc::new(Lane {
            taken: AtomicU64::new(0),
            open: gate,
        });
        let (interest, wanted) = watch::channel(Arc::new(wanted));
        let (stop, signal) = stop_signal();
        let task = pipeline::spawn(
            ChainDeps {
                clock,
                providers,
                registry: ContractRegistry::polygon(),
                resolver: Arc::new(NoMarkets),
                facts: Arc::clone(&lane) as Arc<dyn FactSink>,
                store: Arc::clone(&rig.store),
                interest: wanted,
                ledger: Box::new(NoLedger),
                resolutions: None,
                feed_capacity: NonZeroUsize::new(4_096).unwrap(),
            },
            signal,
        );
        let chain = Self {
            rig,
            task,
            lane,
            sent: AtomicU64::new(0),
            open,
            stop,
            interest,
        };
        chain
            .until("the first check", |stats| stats.checked_at.is_some())
            .await;
        for _ in 0..20 {
            if chain.subscribed() {
                break;
            }
            chain.send_block(&[]);
            chain.settle().await;
        }
        assert!(
            chain.subscribed(),
            "the chain task never subscribed its logs"
        );
        // A fill in each block keeps S1 from falling silent, which would resubscribe it and
        // lose what went to the old subscription.
        for tx in 100..103 {
            let logs = if s1 { vec![fill(tx)] } else { Vec::new() };
            chain.send_block(&logs);
            chain.settle().await;
        }
        chain
    }

    /// Whether a fake carries the log subscription.
    fn subscribed(&self) -> bool {
        [&self.rig.hot, &self.rig.standby]
            .iter()
            .any(|fake| fake.subscriptions().iter().any(is_logs))
    }

    fn stats(&self) -> ChainStats {
        self.task.stats.borrow().clone()
    }

    fn health(&self) -> ChainHealth {
        self.task.health.borrow().clone()
    }

    /// Waits until the stats show `done`, and returns them.
    async fn until(&self, what: &str, done: impl Fn(&ChainStats) -> bool) -> ChainStats {
        let mut stats = self.task.stats.clone();
        // A bool, not the watch's read guard, which would block the chain task's next publish.
        let found = tokio::time::timeout(PATIENCE, stats.wait_for(done))
            .await
            .is_ok_and(|found| found.is_ok());
        assert!(found, "never: {what}; {:?}", self.stats());
        self.stats()
    }

    /// Moves the clock a second on, to the next check, and waits until the chain task has
    /// checked at the new time with every frame sent read, no job running and no fact waiting to
    /// be sent. Held logs and the work `fallback_due` and `backfill_due` time may remain.
    async fn settle(&self) {
        self.rig.clock.advance(SECOND);
        let now = self.rig.clock.now();
        let sent = self.sent();
        self.until("a settled check", |stats| {
            stats.checked_at >= Some(now)
                && stats.jobs == 0
                && stats.unsent_facts == 0
                && stats.frames_read >= sent
        })
        .await;
    }

    fn sent(&self) -> u64 {
        self.sent.load(Ordering::SeqCst)
    }

    /// Block `n`'s header, as both fakes serve it.
    fn header(&self, n: u64) -> Value {
        let model = self.rig.model();
        json!({
            "number": format!("{n:#x}"),
            "hash": model.hash_of(n),
            "parentHash": model.hash_of(n - 1),
            "timestamp": format!("{:#x}", model.time_of(n)),
        })
    }

    /// Sends `note` to every subscription of both fakes that `carries` it; says how many got it.
    fn notify(&self, carries: impl Fn(&Value) -> bool, note: &Value) -> u64 {
        let delivered = self.rig.hot.notify(&carries, note.clone())
            + self.rig.standby.notify(&carries, note.clone());
        let delivered = u64::try_from(delivered).unwrap();
        self.sent.fetch_add(delivered, Ordering::SeqCst);
        delivered
    }

    /// Mines a block with `logs` and sends its head, then its logs, to every subscription that
    /// carries them; says the block and how many frames went out.
    fn send_block(&self, logs: &[Spec]) -> (u64, u64) {
        let n = self.rig.model().mine(logs.to_vec());
        let mut frames = self.notify(is_heads, &self.header(n));
        frames += self.send_logs(n, logs, false);
        (n, frames)
    }

    /// Sends the logs of block `n` again, `removed` as given; says how many frames went out.
    fn send_logs(&self, n: u64, logs: &[Spec], removed: bool) -> u64 {
        let hash = self.rig.model().hash_of(n);
        logs.iter()
            .enumerate()
            .map(|(index, spec)| {
                let note = self.rig.model().log_json(n, index, spec, removed, &hash);
                self.notify(|params| is_logs(params) && matches(&params[1], spec), &note)
            })
            .sum()
    }

    /// Mines an empty block and sends only its head; says how many frames went out.
    fn send_head(&self) -> u64 {
        let n = self.rig.model().mine(Vec::new());
        self.notify(is_heads, &self.header(n))
    }

    /// Mines a block with `logs` and sends only its logs, as a provider may before the block's
    /// head: they wait in an open group. Says the block and how many frames went out.
    fn send_logs_first(&self, logs: &[Spec]) -> (u64, u64) {
        let n = self.rig.model().mine(logs.to_vec());
        (n, self.send_logs(n, logs, false))
    }

    fn set_interest(&self, wanted: SourceInterest) {
        self.interest.send_replace(Arc::new(wanted));
    }

    fn hold_facts(&self, held: bool) {
        self.open.send_replace(!held);
    }

    async fn stop(self) {
        self.stop.stop();
        let ended = tokio::time::timeout(PATIENCE, self.task.task).await;
        assert!(matches!(ended, Ok(Ok(Ok(())))), "{ended:?}");
    }
}

fn fill(tx: u8) -> Spec {
    Spec::fill(u64::from(tx), wallet(tx), None, 7, 2_000_000)
}

#[tokio::test]
async fn frames_read_counts_every_head_log_and_removal_once_handled() {
    let chain = Chain::start().await;
    let before = chain.stats().frames_read;
    let mut sent = 0;
    let mut last = 0;
    for tx in 1..=3 {
        let (n, frames) = chain.send_block(&[fill(tx)]);
        sent += frames;
        last = n;
        chain.settle().await;
    }
    sent += chain.send_logs(last, &[fill(3)], true);
    chain.settle().await;
    sent += chain.send_head();
    assert!(
        sent >= 8,
        "four heads, three logs and a removal went out: {sent}"
    );
    chain
        .until("every frame read", |stats| {
            stats.frames_read >= before + sent
        })
        .await;
    chain.settle().await;
    chain.settle().await;
    let stats = chain.stats();
    assert_eq!(
        stats.frames_read,
        before + sent,
        "each frame counted once, live marks and gaps never: {stats:?}"
    );
    chain.stop().await;
}

#[tokio::test]
async fn a_frame_is_read_only_once_the_facts_it_released_are_on_the_lane() {
    let chain = Chain::start().await;
    let before = chain.stats();
    assert_eq!(before.facts_sent, chain.lane.taken(), "settled: {before:?}");

    // Block n's head first: an S1 fill after it is released, and its leg sent, on arrival.
    let n = chain.rig.model().mine(vec![fill(1)]);
    let heads = chain.notify(is_heads, &chain.header(n));
    let read = chain
        .until("the head read", |stats| {
            stats.frames_read >= before.frames_read + heads
        })
        .await;
    assert_eq!(read.frames_read, before.frames_read + heads);
    assert_eq!(
        read.facts_sent, before.facts_sent,
        "a head alone sends nothing"
    );

    // The fill's leg waits on a held lane: its frame is not read meanwhile.
    chain.hold_facts(true);
    let logs = chain.send_logs(n, &[fill(1)], false);
    assert!(logs > 0, "a fake carries S1");
    let mut health = chain.task.health.clone();
    let held = tokio::time::timeout(
        PATIENCE,
        health.wait_for(|health| health.engine_backpressure),
    )
    .await
    .is_ok_and(|held| held.is_ok());
    assert!(
        held,
        "the leg never waited on the lane: {:?}",
        chain.health()
    );
    let waiting = chain.stats();
    assert_eq!(
        waiting.frames_read, read.frames_read,
        "a log whose leg waits on the lane is not read yet: {waiting:?}"
    );
    assert_eq!(waiting.facts_sent, read.facts_sent);
    assert_eq!(chain.lane.taken(), before.facts_sent);

    chain.hold_facts(false);
    let done = chain
        .until("the fill read", |stats| {
            stats.frames_read >= read.frames_read + logs
        })
        .await;
    assert!(
        done.facts_sent > read.facts_sent,
        "the leg went out: {done:?}"
    );
    chain.settle().await;
    let settled = chain.stats();
    assert_eq!(settled.frames_read, read.frames_read + logs);
    assert_eq!(
        settled.facts_sent,
        chain.lane.taken(),
        "every item the lane took is counted: {settled:?}"
    );
    chain.stop().await;
}

#[tokio::test]
async fn fallback_due_is_when_a_held_group_closes_without_its_head() {
    let followed = wallet(60);
    let chain = Chain::start_on(following(&[followed])).await;
    let before = chain.stats();
    assert_eq!(before.fallback_due, None, "no group is open: {before:?}");

    // A fill of the followed wallet before its block's head waits in a group.
    let opened = chain.rig.clock.now();
    let made = Spec::fill(60, followed, Some(wallet(61)), 7, 2_000_000);
    let (_, frames) = chain.send_logs_first(&[made]);
    assert!(frames > 0, "a fake carries the wallet's fills");
    let read = chain
        .until("the fill read", |stats| {
            stats.frames_read >= before.frames_read + frames
        })
        .await;
    let due = opened
        .saturating_add(FALLBACK_CLOSE)
        .saturating_add(REFETCH_GRACE);
    assert_eq!(read.fallback_due, Some(due), "{read:?}");
    assert_eq!(read.facts_sent, before.facts_sent, "the fill is held");

    // No head comes: at `fallback_due` the fallback closes the group, and its leg goes out.
    chain
        .rig
        .clock
        .advance(FALLBACK_CLOSE.saturating_add(REFETCH_GRACE));
    let fired = chain
        .until("the fallback fired", |stats| stats.fallback_due.is_none())
        .await;
    assert_eq!(fired.frames_read, read.frames_read, "no frame came");
    chain
        .until("the leg sent", |stats| stats.facts_sent > read.facts_sent)
        .await;
    chain.settle().await;
    assert_eq!(chain.stats().facts_sent, chain.lane.taken());
    chain.stop().await;
}

#[tokio::test]
async fn a_log_read_before_its_header_is_known_leaves_the_task_unquiet_until_its_facts_go() {
    let chain = Chain::start().await;
    let before = chain.stats();
    assert_eq!(before.facts_sent, chain.lane.taken(), "settled: {before:?}");

    // An S1 fill before its block's head, while neither provider serves the block's header: the
    // log is handled whole, its leg released, and the leg waits for the header.
    let n = chain.rig.model().mine(vec![fill(1)]);
    chain.rig.model().hide_headers.insert(n);
    let logs = chain.send_logs(n, &[fill(1)], false);
    assert!(logs > 0, "a fake carries S1");
    chain.rig.clock.advance(SECOND);
    let now = chain.rig.clock.now();
    let waiting = chain
        .until("the log read and its header read failed", |stats| {
            stats.checked_at >= Some(now)
                && stats.jobs == 0
                && stats.frames_read >= before.frames_read + logs
        })
        .await;
    assert_eq!(waiting.frames_read, before.frames_read + logs);
    assert!(
        waiting.unsent_facts > 0,
        "every frame is read and no job runs, yet the leg waits: {waiting:?}"
    );
    assert_eq!(waiting.facts_sent, before.facts_sent, "{waiting:?}");
    assert_eq!(chain.lane.taken(), before.facts_sent);

    // Served again, the header is read at the next check and the leg goes out.
    chain.rig.model().hide_headers.remove(&n);
    chain.settle().await;
    let sent = chain.stats();
    assert!(
        sent.facts_sent > before.facts_sent,
        "the leg went out: {sent:?}"
    );
    assert_eq!(sent.unsent_facts, 0);
    assert_eq!(sent.frames_read, before.frames_read + logs, "no frame came");
    assert_eq!(sent.facts_sent, chain.lane.taken());
    chain.stop().await;
}

/// `wallet`'s address in lowercase hex, without `0x`: how a topic ends that names it.
fn hex_of(wallet: Wallet) -> String {
    wallet
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Whether a live subscription of either fake names `wallet`.
fn carries(chain: &Chain, wallet: Wallet) -> bool {
    let hex = hex_of(wallet);
    [&chain.rig.hot, &chain.rig.standby].iter().any(|fake| {
        fake.subscriptions()
            .iter()
            .any(|params| params.to_string().to_lowercase().contains(&hex))
    })
}

/// How many `eth_getLogs` reads by range of `wallet` alone both fakes have had: a wallet
/// filter's backfill asks so, and a sweep for many wallets never does.
fn backfill_asks(chain: &Chain, wallet: Wallet) -> usize {
    let hex = hex_of(wallet);
    let alone = |topic: &Value| {
        topic.as_array().is_some_and(|words| {
            words.len() == 1
                && words[0]
                    .as_str()
                    .is_some_and(|word| word.to_lowercase().ends_with(&hex))
        })
    };
    [&chain.rig.hot, &chain.rig.standby]
        .iter()
        .flat_map(|fake| fake.calls())
        .filter(|call| {
            let filter = &call.params[0];
            call.method == "eth_getLogs"
                && filter.get("blockHash").is_none()
                && filter["topics"]
                    .as_array()
                    .is_some_and(|topics| topics.iter().any(alone))
        })
        .count()
}

/// Follows `added` beside `kept` while its backfill fails, then sends a fill of it, the fill's
/// group closed by the next head: the log is held for the paused wallet, and the backfill's
/// retry is parked. Returns the stats then, with every frame read and no job running.
async fn held_for_a_failed_backfill(chain: &Chain, kept: Wallet, added: Wallet) -> ChainStats {
    let before = chain.stats();
    assert_eq!(
        (before.held_logs, before.backfill_due),
        (0, None),
        "{before:?}"
    );
    chain.rig.model().fail_backfill_of = Some(added);
    let asked = backfill_asks(chain, added);
    chain.set_interest(following(&[kept, added]));
    let mut failed = false;
    for _ in 0..60 {
        chain.settle().await;
        // The fake fails every read of the wallet's backfill: one read means a failed try.
        failed = backfill_asks(chain, added) > asked && chain.stats().backfill_due.is_some();
        if failed {
            break;
        }
    }
    assert!(failed, "the backfill never failed: {:?}", chain.stats());

    let parked = chain.stats();
    let fill = Spec::fill(80, added, Some(wallet(72)), 7, 2_000_000);
    let (_, mut frames) = chain.send_block(&[fill]);
    frames += chain.send_head();
    let held = chain
        .until("both blocks read and the group closed", |stats| {
            stats.frames_read >= parked.frames_read + frames
                && stats.jobs == 0
                && stats.fallback_due.is_none()
        })
        .await;
    assert_eq!(held.frames_read, parked.frames_read + frames);
    assert_eq!(
        (held.unsent_facts, held.facts_sent),
        (0, parked.facts_sent),
        "every frame read, no job and nothing unsent, yet the fill is still to come: {held:?}"
    );
    assert!(held.held_logs > 0, "{held:?}");
    assert!(held.backfill_due.is_some(), "the retry is parked: {held:?}");
    held
}

#[tokio::test]
async fn a_wallet_log_held_for_a_failed_backfill_leaves_the_task_unquiet_until_the_retry() {
    let (kept, added) = (wallet(70), wallet(71));
    let chain = Chain::start_on(following(&[kept])).await;
    let held = held_for_a_failed_backfill(&chain, kept, added).await;
    let due = held.backfill_due.unwrap();
    assert!(due > chain.rig.clock.now(), "{held:?}");

    // At `backfill_due` the retry runs, completes the backfill, and the held log goes out.
    chain.rig.model().fail_backfill_of = None;
    chain
        .rig
        .clock
        .advance(due.saturating_duration_since(chain.rig.clock.now()));
    let quiet = chain
        .until("the retry completed and the log released", |stats| {
            stats.checked_at >= Some(due)
                && stats.jobs == 0
                && stats.held_logs == 0
                && stats.backfill_due.is_none()
                && stats.facts_sent > held.facts_sent
        })
        .await;
    assert_eq!(quiet.unsent_facts, 0, "{quiet:?}");
    assert_eq!(quiet.frames_read, held.frames_read, "no frame came");
    assert_eq!(quiet.facts_sent, chain.lane.taken());
    chain.stop().await;
}

#[tokio::test]
async fn a_log_a_resume_releases_goes_out_without_waiting_for_another_frame() {
    let (kept, added) = (wallet(73), wallet(74));
    let chain = Chain::start_on(following(&[kept])).await;
    let held = held_for_a_failed_backfill(&chain, kept, added).await;

    // The wallet is followed no more: at `backfill_due` its retry finds no filter to fetch for
    // and resumes it at once, which releases its held log. No frame comes after.
    assert!(carries(&chain, added), "the wallet is subscribed");
    chain.set_interest(following(&[kept]));
    // Its subscription goes once the task has taken the new interest, before the retry is due.
    let dropped = tokio::time::timeout(PATIENCE, async {
        while carries(&chain, added) {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(dropped.is_ok(), "the wallet stayed subscribed");
    let due = held.backfill_due.unwrap();
    chain
        .rig
        .clock
        .advance(due.saturating_duration_since(chain.rig.clock.now()));
    let resumed = chain
        .until("the held log released", |stats| {
            stats.checked_at >= Some(due) && stats.held_logs == 0
        })
        .await;
    assert!(
        resumed.facts_sent > held.facts_sent,
        "the log the resume released went out before the task showed it handled: {resumed:?}"
    );
    chain.settle().await;
    let settled = chain.stats();
    assert_eq!(settled.frames_read, held.frames_read, "no frame came");
    assert_eq!(settled.facts_sent, chain.lane.taken());
    chain.stop().await;
}

/// Ticks `rig` once, then waits until no job runs, bounded by real time as a failing test
/// is; says the stats then.
async fn tick_idle(rig: &mut Rig) -> ChainStats {
    rig.tick().await;
    let _ran_on = tokio::time::timeout(PATIENCE, async {
        while rig.stats().jobs > 0 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    rig.stats()
}

#[tokio::test]
async fn a_leg_in_doubt_whose_check_failed_leaves_the_task_unquiet_until_it_is_checked() {
    // U31's rig, whose engine records what it takes: a leg of two fills is recorded, and after
    // a restart 450 blocks later a sweep replays it lacking its second fill, so it is in doubt.
    // Neither provider answers the check by block hash.
    let followed = wallet(94);
    let mut rig = Rig::new(following(&[followed])).await;
    rig.start_live().await;
    let first = Spec::fill(994, followed, Some(wallet(95)), 7, 2_000_000);
    let second = Spec::fill(994, followed, Some(wallet(95)), 7, 4_000_000);
    let n = rig.block(vec![first, second]).await;
    rig.block(Vec::new()).await;
    rig.kill().await;
    rig.down((0..450).map(|_| Vec::new()).collect());
    {
        let mut model = rig.model();
        model.range_omit_logs.insert((n, 1));
        model.hot_fails_logs_at = true;
        model.standby_fails_logs_at = true;
        model.fail_sweeps = true;
    }
    rig.start_live().await;
    for _ in 0..30 {
        rig.tick().await;
    }
    rig.model().fail_sweeps = false;
    let mut doubted = rig.stats();
    for _ in 0..60 {
        doubted = tick_idle(&mut rig).await;
        if doubted.doubtful_legs > 0 && doubted.jobs == 0 {
            break;
        }
    }
    assert_eq!(doubted.doubtful_legs, 1, "{doubted:?}");
    assert_eq!(
        (
            doubted.jobs,
            doubted.unsent_facts,
            doubted.held_logs,
            doubted.fallback_due,
            doubted.backfill_due,
        ),
        (0, 0, 0, None, None),
        "nothing else shows the leg still to come: {doubted:?}"
    );

    // The providers answer again: the next check settles the leg with no frame, and it goes out.
    {
        let mut model = rig.model();
        model.hot_fails_logs_at = false;
        model.standby_fails_logs_at = false;
    }
    let mut checked = rig.stats();
    for _ in 0..5 {
        checked = tick_idle(&mut rig).await;
        if checked.doubtful_legs == 0 && checked.jobs == 0 {
            break;
        }
    }
    assert_eq!(checked.doubtful_legs, 0, "{checked:?}");
    assert!(checked.facts_sent > doubted.facts_sent, "{checked:?}");
    assert_eq!(checked.frames_read, doubted.frames_read, "no frame came");
}
