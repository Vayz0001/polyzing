//! The `WalletLedger` v2 seam (U31s) through a scripted ledger: the chain task sends the
//! position facts the ledger makes like legs, holds finality for it, runs its requests and tells
//! it what the engine recorded.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use futures_util::future::BoxFuture;
use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::event::envelope::{Envelope, Finality, SchemaVersion, SourceRef};
use polyzing_core::event::fact::{ContentHash, FactKey};
use polyzing_core::event::json::event_v1;
use polyzing_core::event::kinds::{EventKind, MarketLink, PositionChange, PositionChangeKind};
use polyzing_core::ids::{
    BlockHash, BlockNumber, ConditionId, EventId, ProtocolVersion, TokenId, TxHash, Wallet,
};
use polyzing_core::money::Shares;
use polyzing_core::seams::{ChainFilter, FinalizedPosition};
use polyzing_core::severity::Scope;
use polyzing_sources::chain::ProviderName;
use polyzing_sources::chain::backfill::FetchError;
use polyzing_sources::chain::decode::{ChainEvent, DecodedLog};
use polyzing_sources::chain::pipeline::{
    LedgerAnswer, LedgerFailure, LedgerLogs, LedgerOutput, LedgerRequest, LedgerRequestId,
    PositionDraft, PositionFact, RecordedPosition, WalletLedger,
};
use polyzing_sources::chain::rpc::{BlockTag, MAX_BALANCES_PER_CALL, TxOutcome};
use polyzing_sources::chain::sequencer::Release;
use polyzing_sources::data_api::MarketResolver;
use polyzing_store::batch::{Batch, BatchCommitter, BatchItem, BatchLane};
use polyzing_store::seen::{SeenBlock, SeenChange, SeenFactWrite, SeenFacts, SeenState};
use polyzing_testkit::fake_rpc::{FakeRpc, RpcReply};
use serde_json::{Value, json};

use super::{
    Book, CONDITIONAL_TOKENS, DEPTH, Fork, Model, Rig, Seam, Spec, following, hex, lock, number,
    quantity, trades, tx_hash, wallet, word,
};

/// A finality step as the ledger saw it.
#[derive(Debug)]
struct Step {
    /// The step's block.
    through: BlockNumber,
    /// The facts the engine had alerted on by then.
    alerted: BTreeSet<FactKey>,
    /// The facts the engine had retracted by then.
    retracted: Vec<FactKey>,
    /// The facts the engine had taken final by then.
    finals: BTreeSet<FactKey>,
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
    /// Every answer, in order.
    answers: Vec<(LedgerRequestId, Result<LedgerAnswer, LedgerFailure>)>,
    /// What the next answers hand back, one each.
    on_answer: VecDeque<LedgerOutput>,
    /// Every `recorded` call: its keys and its bound.
    recorded: Vec<(Vec<FactKey>, BlockNumber)>,
    /// Whether `recorded` retracts the keys it gets.
    retract_recorded: bool,
    /// Whether `recorded` releases the hold when it is what capped the bound.
    release_on_recorded: bool,
    /// Whether `recorded` holds from the lowest block of the keys it gets.
    hold_recorded: bool,
    /// Keys `recorded` got only after a step had passed their block.
    judged_late: Vec<FactKey>,
    /// Whether `recorded` asks the receipt of each key it gets.
    ask_recorded: bool,
    /// Whether `apply` asks the balance of each draft's position.
    ask_on_apply: bool,
    /// The requests `apply` made, with the logs it made them of.
    asked: Vec<(LedgerRequestId, Origin)>,
    /// The id of the next request the ledger makes itself.
    next_request: u64,
}

type Shared = Arc<Mutex<Script>>;

/// The logs a request of the ledger was made of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Origin {
    Released,
    Late,
}

/// A ledger that does what its script says. Each transfer it takes makes a draft of the
/// receiver's position, at the next revision of its key in this run.
struct Scripted {
    script: Shared,
    book: Arc<Mutex<Book>>,
    revisions: BTreeMap<FactKey, u16>,
}

impl Scripted {
    fn new(script: &Shared, rig: &Rig) -> Box<Self> {
        Box::new(Self {
            script: Arc::clone(script),
            book: Arc::clone(&rig.book),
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
                    fill: None,
                    cost_before: None,
                    cost_after: None,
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
        let book = lock(&self.book);
        lock(&self.script).steps.push(Step {
            through,
            alerted: book.alerts.keys().cloned().collect(),
            retracted: book.retracted.clone(),
            finals: book.finals.clone(),
        });
        Vec::new()
    }

    fn apply(&mut self, logs: LedgerLogs<'_>) -> LedgerOutput {
        let (facts, origin) = match logs {
            LedgerLogs::Released(released) => (
                self.drafts(released.iter().filter_map(|release| match release {
                    Release::Log(log) => Some((&log.log, &log.provider, log.delayed)),
                    Release::Removed(_) | Release::Lapsed(_) | Release::GaveUp(_) => None,
                })),
                Origin::Released,
            ),
            LedgerLogs::Late { provider, logs } => (
                self.drafts(logs.iter().map(|log| (log, provider, true))),
                Origin::Late,
            ),
        };
        let mut script = lock(&self.script);
        let mut requests = Vec::new();
        if script.ask_on_apply {
            for fact in &facts {
                if let PositionFact::Changed(draft) = fact {
                    script.next_request += 1;
                    let id = LedgerRequestId(script.next_request);
                    script.asked.push((id, origin));
                    let request = LedgerRequest::Balances {
                        ledger: ProtocolVersion::CtfV1,
                        holdings: vec![(draft.change.wallet, draft.change.token)],
                        at: BlockTag::Latest,
                    };
                    requests.push((id, request));
                }
            }
        }
        LedgerOutput { facts, requests }
    }

    fn poll(&mut self, _now: UtcMillis) -> LedgerOutput {
        lock(&self.script).polls.pop_front().unwrap_or_default()
    }

    fn answered(
        &mut self,
        id: LedgerRequestId,
        answer: Result<LedgerAnswer, LedgerFailure>,
    ) -> LedgerOutput {
        let mut script = lock(&self.script);
        script.answers.push((id, answer));
        script.on_answer.pop_front().unwrap_or_default()
    }

    fn recorded(&mut self, recorded: &[RecordedPosition], through: BlockNumber) -> LedgerOutput {
        let mut script = lock(&self.script);
        let passed = script.steps.iter().map(|step| step.through).max();
        let late: Vec<FactKey> = recorded
            .iter()
            .filter(|position| passed.is_some_and(|passed| passed >= position.block))
            .map(|position| position.key.clone())
            .collect();
        script.judged_late.extend(late);
        if script.release_on_recorded
            && script
                .held_from
                .is_some_and(|held| held.get() == through.get() + 1)
        {
            script.held_from = None;
        }
        if script.hold_recorded
            && let Some(lowest) = recorded.iter().map(|position| position.block).min()
        {
            script.held_from = Some(lowest);
        }
        script.recorded.push((
            recorded
                .iter()
                .map(|position| position.key.clone())
                .collect(),
            through,
        ));
        if script.ask_recorded {
            let mut requests = Vec::new();
            for position in recorded {
                script.next_request += 1;
                let request = LedgerRequest::Receipt {
                    tx: position.tx,
                    block: position.block,
                };
                requests.push((LedgerRequestId(script.next_request), request));
            }
            return LedgerOutput {
                facts: Vec::new(),
                requests,
            };
        }
        if !script.retract_recorded {
            return LedgerOutput::default();
        }
        LedgerOutput {
            facts: recorded
                .iter()
                .map(|position| PositionFact::Retracted {
                    key: position.key.clone(),
                    block: position.block,
                    provider: provider("hot"),
                })
                .collect(),
            requests: Vec::new(),
        }
    }

    fn held_from(&self) -> Option<BlockNumber> {
        lock(&self.script).held_from
    }
}

/// A resolver that knows the market of every token, `market()`, and keeps every lookup.
#[derive(Default)]
struct Markets {
    lookups: Mutex<Vec<Vec<TokenId>>>,
}

impl MarketResolver for Markets {
    fn markets<'a>(&'a self, tokens: &'a [TokenId]) -> BoxFuture<'a, Vec<MarketLink>> {
        lock(&self.lookups).push(tokens.to_vec());
        let links = tokens.iter().map(|_| market()).collect();
        Box::pin(async move { links })
    }
}

/// The market `Markets` knows for every token.
fn market() -> MarketLink {
    MarketLink::Combo {
        condition_id: ConditionId::from_bytes(word(99)),
    }
}

/// Starts the chain task with a scripted ledger and lets it subscribe and finish its first
/// backfills, as `Rig::start_live` does.
async fn start_live(rig: &mut Rig, script: &Shared) {
    start_live_with(rig, script, Seam::default()).await;
}

/// `start_live` with what `seam` sets.
async fn start_live_with(rig: &mut Rig, script: &Shared, seam: Seam) {
    let ledger = Scripted::new(script, rig);
    rig.start_with_ledger(None, ledger, seam).await;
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
        fill: None,
        cost_before: None,
        cost_after: None,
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

/// What a poll hands back to ask `request` as `id`.
fn asking(id: u64, request: LedgerRequest) -> LedgerOutput {
    LedgerOutput {
        facts: Vec::new(),
        requests: vec![(LedgerRequestId(id), request)],
    }
}

/// The answers the ledger got so far.
fn answers(script: &Shared) -> Vec<String> {
    lock(script)
        .answers
        .iter()
        .map(|answer| format!("{answer:?}"))
        .collect()
}

/// `fake` answers every `eth_call` with `values`, as `balanceOfBatch` returns them.
fn answer_balances(fake: &FakeRpc, values: &'static [u64]) {
    fake.on("eth_call", move |_| {
        let length = u64::try_from(values.len()).unwrap();
        let data: Vec<u8> = [32, length]
            .into_iter()
            .chain(values.iter().copied())
            .flat_map(word)
            .collect();
        RpcReply::Result(Value::String(hex(&data)))
    });
}

/// The hot provider answers each `eth_call` after a reorg replaced its head: the fork switches
/// between the read of the head's header and each call. Each balance it answers is the salt of
/// the block whose state the call reads: the one with the hash it names, or the one at the number
/// it names by then.
fn answer_balances_across_reorgs(rig: &Rig) {
    let model = Arc::clone(&rig.model);
    rig.hot.on("eth_call", move |params| {
        let mut model = lock(&model);
        let head = model.head;
        model.reorg(head, &[]);
        let salt = match params[1].get("blockHash").and_then(Value::as_str) {
            Some(hash) => u64::from_str_radix(&hash[2..18], 16).unwrap(),
            None => model.blocks[&number(&params[1])].salt,
        };
        // The data: a selector and two offsets, then the number of holders in its last word.
        let data = params[0]["data"].as_str().unwrap();
        let count = u64::from_str_radix(&data[186..202], 16).unwrap();
        let words: Vec<u8> = [32, count]
            .into_iter()
            .chain((0..count).map(|_| salt))
            .flat_map(word)
            .collect();
        RpcReply::Result(Value::String(hex(&words)))
    });
}

/// `fake` fails every call of `method`.
fn refuse(fake: &FakeRpc, method: &str) {
    fake.on(method, |_| RpcReply::Error {
        code: -32_000,
        message: "unavailable".to_owned(),
    });
}

/// The standby's newest block is the one before the head.
fn lag_standby(rig: &Rig) {
    let model = Arc::clone(&rig.model);
    rig.standby.on("eth_getBlockByNumber", move |params| {
        let model = lock(&model);
        let n = match params[0].as_str() {
            Some("latest") => model.head - 1,
            Some("finalized") => model.finalized(),
            _ => number(&params[0]),
        };
        RpcReply::Result(model.block_json_on(n, false))
    });
}

/// Both fakes answer `eth_getTransactionReceipt` from the model: a mined transaction with its
/// logs, `null` for one never mined.
fn answer_receipts(rig: &Rig) {
    for fake in [&rig.hot, &rig.standby] {
        let model = Arc::clone(&rig.model);
        fake.on("eth_getTransactionReceipt", move |params| {
            let tx = params[0].as_str().unwrap_or_default();
            RpcReply::Result(receipt_json(&lock(&model), tx))
        });
    }
}

fn receipt_json(model: &Model, tx: &str) -> Value {
    for (n, mined) in &model.blocks {
        let hash = model.hash_of(*n);
        let logs: Vec<Value> = mined
            .logs
            .iter()
            .enumerate()
            .filter(|(_, spec)| tx_hash(spec.tx) == tx)
            .map(|(index, spec)| model.log_json(*n, index, spec, false, &hash))
            .collect();
        if !logs.is_empty() {
            return json!({
                "transactionHash": tx,
                "blockNumber": quantity(*n),
                "blockHash": hash,
                "status": "0x1",
                "logs": logs,
            });
        }
    }
    Value::Null
}

/// `fake` counts blocks final only through `through` and knows no transaction: a lagging node.
fn lagging(rig: &Rig, fake: &FakeRpc, on_hot: bool, through: u64) {
    let model = Arc::clone(&rig.model);
    fake.on("eth_getBlockByNumber", move |params| {
        let model = lock(&model);
        let n = match params[0].as_str() {
            Some("latest") => model.head,
            Some("finalized") => through,
            _ => number(&params[0]),
        };
        RpcReply::Result(model.block_json_on(n, on_hot))
    });
    fake.on("eth_getTransactionReceipt", |_| {
        RpcReply::Result(Value::Null)
    });
}

/// Both fakes answer receipts from the model, each followed by a copy of its first log whose
/// data does not fit the event and a copy of an event the decoder does not read.
fn answer_receipts_with_odd_logs(rig: &Rig) {
    for fake in [&rig.hot, &rig.standby] {
        let model = Arc::clone(&rig.model);
        fake.on("eth_getTransactionReceipt", move |params| {
            let tx = params[0].as_str().unwrap_or_default();
            let mut receipt = receipt_json(&lock(&model), tx);
            if let Some(logs) = receipt["logs"].as_array_mut()
                && let Some(first) = logs.first().cloned()
            {
                let mut malformed = first.clone();
                malformed["data"] = json!("0x00");
                malformed["logIndex"] = json!(quantity(10));
                let mut unknown = first;
                unknown["topics"][0] = json!(format!("0x{}", "11".repeat(32)));
                unknown["logIndex"] = json!(quantity(11));
                logs.extend([malformed, unknown]);
            }
            RpcReply::Result(receipt)
        });
    }
}

/// Makes both fakes leave out the headers of the blocks in the set it returns, asked for by
/// their number or their hash; the test changes the set as it goes.
fn hide_headers(rig: &Rig) -> Arc<Mutex<BTreeSet<u64>>> {
    let hidden = Arc::new(Mutex::new(BTreeSet::new()));
    for (fake, on_hot) in [(&rig.hot, true), (&rig.standby, false)] {
        let (model, hiding) = (Arc::clone(&rig.model), Arc::clone(&hidden));
        fake.on("eth_getBlockByNumber", move |params| {
            let model = lock(&model);
            let (at, numbered) = match params[0].as_str() {
                Some("latest") => (model.head, false),
                Some("finalized") => (model.finalized_on(on_hot), false),
                _ => (number(&params[0]), true),
            };
            if numbered && lock(&hiding).contains(&at) {
                return unavailable();
            }
            RpcReply::Result(model.block_json_on(at, on_hot))
        });
        let (model, hiding) = (Arc::clone(&rig.model), Arc::clone(&hidden));
        fake.on("eth_getBlockByHash", move |params| {
            let model = lock(&model);
            let block = model.block_json_by_hash(params[0].as_str().unwrap_or_default(), on_hot);
            if block
                .get("number")
                .is_some_and(|at| lock(&hiding).contains(&number(at)))
            {
                return unavailable();
            }
            RpcReply::Result(block)
        });
    }
    hidden
}

fn unavailable() -> RpcReply {
    RpcReply::Error {
        code: -32_000,
        message: "header unavailable".to_owned(),
    }
}

/// Writes what the real engine records of a position change: its block with no hash, as the
/// engine keeps it (dedup.rs), retracted after if `retracted`.
async fn record_position(rig: &Rig, key: &FactKey, n: u64, retracted: bool) {
    let at = rig.clock.now();
    let state = SeenState {
        revision: 0,
        content_hash: ContentHash::of_json(&json!({ "key": key.as_str() })),
        block: Some(SeenBlock {
            number: BlockNumber::new(n),
            hash: None,
        }),
    };
    let mut changes = vec![SeenChange::First(state)];
    if retracted {
        changes.push(SeenChange::Retract);
    }
    for change in changes {
        let write = SeenFactWrite {
            fact_key: key.clone(),
            at,
            change,
        };
        rig.store
            .commit_batch(Batch {
                items: vec![BatchItem::SeenFact(write)],
                lane: BatchLane::Facts,
            })
            .await
            .unwrap();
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
    // Block n comes with no head the task reads, and no provider serves its header, by its hash
    // or its number. The ledger holds it until the step is right below it.
    let n = rig.model().head + 1;
    lock(&hide_headers(&rig)).insert(n);
    assert_eq!(rig.model().mine(Vec::new()), n);
    lock(&script).held_from = Some(BlockNumber::new(n));
    rig.until("finality reaches the block below", 30, |rig| {
        rig.cursor() + 1 >= n
    })
    .await;
    let held = draft(
        wallet(154),
        7,
        1540,
        n,
        BlockHash::from_str(&rig.model().hash_of(n)).unwrap(),
    );
    let key = held.change.fact_key();
    {
        let mut script = lock(&script);
        script
            .polls
            .push_back(sending(vec![PositionFact::Changed(held)]));
        script.held_from = None;
    }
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
async fn an_answers_draft_at_an_orphaned_hash_is_given_up_and_holds_nothing_back() {
    let mut rig = Rig::new(trades()).await;
    let script = Shared::default();
    start_live(&mut rig, &script).await;
    let n = rig.block(Vec::new()).await;
    // No provider has a block with the first draft's hash: a reorg orphaned it.
    let orphaned = draft(wallet(188), 7, 1880, n, unknown_hash(n));
    let behind = draft(
        wallet(188),
        8,
        1881,
        n,
        BlockHash::from_str(&rig.model().hash_of(n)).unwrap(),
    );
    let (gone, kept) = (orphaned.change.fact_key(), behind.change.fact_key());
    lock(&script)
        .polls
        .push_back(sending(vec![PositionFact::Changed(orphaned)]));
    rig.tick().await;
    lock(&script)
        .polls
        .push_back(sending(vec![PositionFact::Changed(behind)]));
    rig.until("finality passes the orphaned draft's block", 30, |rig| {
        rig.cursor() >= n
    })
    .await;
    rig.until("the draft behind it goes out", 10, |rig| {
        rig.alerts(&kept) == 1
    })
    .await;
    assert_eq!(rig.alerts(&gone), 0);
    assert_eq!(rig.stats().orphaned_drafts, 1);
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

#[tokio::test]
async fn balances_are_read_hot_first_at_the_answering_providers_head_falling_over_to_the_next() {
    let mut rig = Rig::new(trades()).await;
    answer_balances(&rig.hot, &[5, 6]);
    answer_balances(&rig.standby, &[7, 8]);
    let script = Shared::default();
    start_live(&mut rig, &script).await;
    let holdings = vec![(wallet(160), token(7)), (wallet(161), token(8))];
    let balances = |id| {
        asking(
            id,
            LedgerRequest::Balances {
                ledger: ProtocolVersion::CtfV1,
                holdings: holdings.clone(),
                at: BlockTag::Latest,
            },
        )
    };
    let head = rig.model().head;
    lock(&script).polls.push_back(balances(1));
    rig.until_quiet("the ledger has its answer", 5, |_| {
        !lock(&script).answers.is_empty()
    })
    .await;
    let expected = (
        LedgerRequestId(1),
        LedgerAnswer::Balances {
            provider: provider("hot"),
            at: BlockNumber::new(head),
            hash: BlockHash::from_str(&rig.model().hash_of(head)).unwrap(),
            balances: vec![word(5), word(6)],
        },
    );
    assert!(
        matches!(&lock(&script).answers[..], [(id, Ok(answer))] if (*id, answer.clone()) == expected),
        "{:?}",
        answers(&script)
    );
    let calls = rig.hot.calls();
    let call = calls.iter().find(|call| call.method == "eth_call").unwrap();
    assert_eq!(call.params[0]["to"], CONDITIONAL_TOKENS);
    assert_eq!(
        call.params[1],
        json!({ "blockHash": rig.model().hash_of(head) })
    );
    assert!(
        rig.standby
            .calls()
            .iter()
            .all(|call| call.method != "eth_call")
    );

    refuse(&rig.hot, "eth_call");
    lag_standby(&rig);
    let head = rig.model().head;
    lock(&script).polls.push_back(balances(2));
    rig.until_quiet("the ledger has its second answer", 5, |_| {
        lock(&script).answers.len() == 2
    })
    .await;
    let expected = (
        LedgerRequestId(2),
        LedgerAnswer::Balances {
            provider: provider("standby"),
            at: BlockNumber::new(head - 1),
            hash: BlockHash::from_str(&rig.model().hash_of(head - 1)).unwrap(),
            balances: vec![word(7), word(8)],
        },
    );
    assert!(
        matches!(&lock(&script).answers[1], (id, Ok(answer)) if (*id, answer.clone()) == expected),
        "{:?}",
        answers(&script)
    );
    let calls = rig.standby.calls();
    let call = calls.iter().find(|call| call.method == "eth_call").unwrap();
    assert_eq!(
        call.params[1],
        json!({ "blockHash": rig.model().hash_of(head - 1) })
    );
}

#[tokio::test]
async fn balances_name_their_blocks_hash_from_the_header_the_answering_provider_served() {
    let mut rig = Rig::new(trades()).await;
    refuse(&rig.hot, "eth_call");
    answer_balances(&rig.standby, &[7]);
    let script = Shared::default();
    start_live(&mut rig, &script).await;
    // The standby, which answers, is on another fork from block n on: its hashes there are not
    // the hot provider's.
    let n = rig.model().head - 1;
    rig.model().standby_fork = Some(Fork {
        from: n,
        finalized: n - DEPTH,
    });
    let balances = |id, at| {
        asking(
            id,
            LedgerRequest::Balances {
                ledger: ProtocolVersion::CtfV1,
                holdings: vec![(wallet(196), token(7))],
                at,
            },
        )
    };
    let head = rig.model().head;
    lock(&script)
        .polls
        .push_back(balances(1, BlockTag::Number(BlockNumber::new(n))));
    lock(&script).polls.push_back(balances(2, BlockTag::Latest));
    rig.until_quiet("the ledger has both answers", 5, |_| {
        lock(&script).answers.len() == 2
    })
    .await;
    let on_standby = |at: u64| {
        let model = rig.model();
        assert_ne!(model.hash_on(at, false), model.hash_on(at, true));
        BlockHash::from_str(&model.hash_on(at, false).unwrap()).unwrap()
    };
    for (id, at) in [(1, n), (2, head)] {
        let expected = LedgerAnswer::Balances {
            provider: provider("standby"),
            at: BlockNumber::new(at),
            hash: on_standby(at),
            balances: vec![word(7)],
        };
        assert!(
            lock(&script)
                .answers
                .iter()
                .any(|(asked, answer)| *asked == LedgerRequestId(id)
                    && answer.as_ref().is_ok_and(|answer| *answer == expected)),
            "{id}: {:?}",
            answers(&script)
        );
    }
}

#[tokio::test]
async fn balances_are_read_hot_first_whatever_the_configured_order() {
    let mut rig = Rig::new(trades()).await;
    answer_balances(&rig.hot, &[5]);
    answer_balances(&rig.standby, &[7]);
    let script = Shared::default();
    let seam = Seam {
        standby_first: true,
        ..Seam::default()
    };
    start_live_with(&mut rig, &script, seam).await;
    lock(&script).polls.push_back(asking(
        1,
        LedgerRequest::Balances {
            ledger: ProtocolVersion::CtfV1,
            holdings: vec![(wallet(187), token(7))],
            at: BlockTag::Latest,
        },
    ));
    rig.until_quiet("the ledger has its answer", 5, |_| {
        !lock(&script).answers.is_empty()
    })
    .await;
    assert!(
        matches!(
            &lock(&script).answers[..],
            [(LedgerRequestId(1), Ok(LedgerAnswer::Balances { provider: from, balances, .. }))]
                if *from == provider("hot") && *balances == vec![word(5)]
        ),
        "{:?}",
        answers(&script)
    );
    assert!(
        rig.standby
            .calls()
            .iter()
            .all(|call| call.method != "eth_call")
    );
}

#[tokio::test]
async fn a_receipt_is_read_standby_first_and_decoded_and_an_unknown_one_is_none() {
    let followed = wallet(162);
    let mut rig = Rig::new(following(&[followed])).await;
    answer_receipts(&rig);
    let script = Shared::default();
    start_live(&mut rig, &script).await;
    let transfer = Spec::transfer(1620, wallet(163), followed, 7, 2_000_000);
    let n = rig.block(vec![transfer]).await;
    // The providers are final through the block.
    for _ in 0..DEPTH {
        rig.block(Vec::new()).await;
    }
    let block = BlockNumber::new(n);
    lock(&script).polls.push_back(LedgerOutput {
        facts: Vec::new(),
        requests: vec![
            (
                LedgerRequestId(1),
                LedgerRequest::Receipt {
                    tx: tx(1620),
                    block,
                },
            ),
            (
                LedgerRequestId(2),
                LedgerRequest::Receipt {
                    tx: tx(1629),
                    block,
                },
            ),
        ],
    });
    rig.until_quiet("the ledger has both answers", 5, |_| {
        lock(&script).answers.len() == 2
    })
    .await;
    let script = lock(&script);
    let answer = |wanted: u64| {
        script
            .answers
            .iter()
            .find(|(id, _)| *id == LedgerRequestId(wanted))
            .map(|(_, answer)| answer)
            .unwrap()
    };
    let receipt = match answer(1) {
        Ok(LedgerAnswer::Receipt {
            provider: from,
            receipt,
        }) if *from == provider("standby") => receipt.as_ref(),
        Ok(LedgerAnswer::Receipt { .. } | LedgerAnswer::Balances { .. }) | Err(_) => None,
    };
    assert!(receipt.is_some(), "{:?}", answer(1));
    let receipt = receipt.unwrap();
    assert_eq!(receipt.tx, tx(1620));
    assert_eq!(receipt.block, BlockNumber::new(n));
    assert_eq!(receipt.block_hash.to_string(), rig.model().hash_of(n));
    assert_eq!(receipt.outcome, TxOutcome::Succeeded);
    assert!(
        matches!(&receipt.logs[..], [log] if matches!(&log.event, ChainEvent::Transfer(transfer) if transfer.to == followed)),
        "{:?}",
        receipt.logs
    );
    assert!(
        matches!(answer(2), Ok(LedgerAnswer::Receipt { provider: from, receipt: None }) if *from == provider("standby")),
        "{:?}",
        answer(2)
    );
    assert!(
        rig.hot
            .calls()
            .iter()
            .all(|call| call.method != "eth_getTransactionReceipt")
    );
}

#[tokio::test]
async fn a_receipt_comes_only_from_a_provider_final_through_its_block() {
    let followed = wallet(180);
    let mut rig = Rig::new(following(&[followed])).await;
    answer_receipts(&rig);
    let script = Shared::default();
    start_live(&mut rig, &script).await;
    let transfer = Spec::transfer(1800, wallet(181), followed, 7, 2_000_000);
    let n = rig.block(vec![transfer]).await;
    for _ in 0..DEPTH {
        rig.block(Vec::new()).await;
    }
    let receipt = |id| {
        asking(
            id,
            LedgerRequest::Receipt {
                tx: tx(1800),
                block: BlockNumber::new(n),
            },
        )
    };
    // The standby, asked first, is final only below the block and does not know the
    // transaction yet: its `null` is lag, not evidence.
    lagging(&rig, &rig.standby, false, n - 1);
    lock(&script).polls.push_back(receipt(1));
    rig.until_quiet("the ledger has its answer", 5, |_| {
        !lock(&script).answers.is_empty()
    })
    .await;
    assert!(
        matches!(
            &lock(&script).answers[..],
            [(LedgerRequestId(1), Ok(LedgerAnswer::Receipt { provider: from, receipt: Some(receipt) }))]
                if *from == provider("hot") && receipt.tx == tx(1800)
        ),
        "{:?}",
        answers(&script)
    );

    lagging(&rig, &rig.hot, true, n - 1);
    lock(&script).polls.push_back(receipt(2));
    rig.until_quiet("the ledger has its second answer", 5, |_| {
        lock(&script).answers.len() == 2
    })
    .await;
    assert!(
        matches!(
            &lock(&script).answers[1],
            (LedgerRequestId(2), Err(LedgerFailure::Fetch(FetchError::NotFinal { block, .. })))
                if *block == BlockNumber::new(n)
        ),
        "no provider is final through the block: {:?}",
        answers(&script)
    );
}

#[tokio::test]
async fn a_receipt_counts_its_logs_of_a_read_event_that_do_not_fit_and_leaves_out_the_others() {
    let followed = wallet(182);
    let mut rig = Rig::new(following(&[followed])).await;
    answer_receipts_with_odd_logs(&rig);
    let script = Shared::default();
    start_live(&mut rig, &script).await;
    let transfer = Spec::transfer(1820, wallet(183), followed, 7, 2_000_000);
    let n = rig.block(vec![transfer]).await;
    for _ in 0..DEPTH {
        rig.block(Vec::new()).await;
    }
    lock(&script).polls.push_back(asking(
        1,
        LedgerRequest::Receipt {
            tx: tx(1820),
            block: BlockNumber::new(n),
        },
    ));
    rig.until_quiet("the ledger has its answer", 5, |_| {
        !lock(&script).answers.is_empty()
    })
    .await;
    let script = lock(&script);
    let receipt = match &script.answers[..] {
        [(_, Ok(LedgerAnswer::Receipt { receipt, .. }))] => receipt.as_ref(),
        _ => None,
    };
    assert!(receipt.is_some(), "{:?}", script.answers);
    let receipt = receipt.unwrap();
    assert!(
        matches!(&receipt.logs[..], [log] if matches!(log.event, ChainEvent::Transfer(_))),
        "only the transfer that fits decodes: {:?}",
        receipt.logs
    );
    assert_eq!(
        receipt.malformed, 1,
        "the transfer that does not fit is counted, the unknown event is not"
    );
}

#[tokio::test]
async fn a_request_every_provider_fails_is_answered_once_with_its_failure() {
    let mut rig = Rig::new(trades()).await;
    refuse(&rig.hot, "eth_getTransactionReceipt");
    refuse(&rig.standby, "eth_getTransactionReceipt");
    let script = Shared::default();
    start_live(&mut rig, &script).await;
    let block = BlockNumber::new(rig.model().finalized());
    lock(&script).polls.push_back(asking(
        1,
        LedgerRequest::Receipt {
            tx: tx(1640),
            block,
        },
    ));
    rig.until_quiet("the ledger has its answer", 5, |_| {
        !lock(&script).answers.is_empty()
    })
    .await;
    for _ in 0..5 {
        rig.second().await;
    }
    assert!(
        matches!(
            &lock(&script).answers[..],
            [(LedgerRequestId(1), Err(LedgerFailure::Fetch(_)))]
        ),
        "{:?}",
        answers(&script)
    );
}

#[tokio::test]
async fn an_answers_facts_go_out_before_the_step_past_their_block_and_survive_the_pending_cap() {
    let mut rig = Rig::new(trades()).await;
    answer_receipts(&rig);
    let script = Shared::default();
    start_live(&mut rig, &script).await;
    let b = rig.model().head - 1;
    rig.kill().await;
    assert!(rig.cursor() < b, "block b is not final yet");
    // 450 blocks while down: the restarted task never saw block b's head, and the pending cap
    // passes b while the draft waits for its header.
    rig.down((0..450).map(|_| Vec::new()).collect());
    let hidden = hide_headers(&rig);
    lock(&hidden).insert(b);
    let made = draft(
        wallet(165),
        7,
        1650,
        b,
        BlockHash::from_str(&rig.model().hash_of(b)).unwrap(),
    );
    let key = made.change.fact_key();
    {
        let mut script = lock(&script);
        script.polls.push_back(asking(
            1,
            LedgerRequest::Receipt {
                tx: tx(1650),
                block: BlockNumber::new(b),
            },
        ));
        script
            .on_answer
            .push_back(sending(vec![PositionFact::Changed(made)]));
    }
    start_live(&mut rig, &script).await;
    rig.until("the ledger has its answer", 5, |_| {
        !lock(&script).answers.is_empty()
    })
    .await;
    for _ in 0..5 {
        rig.block(Vec::new()).await;
    }
    assert!(
        rig.model().head > b + 400,
        "the cap is past the draft's block"
    );
    assert!(rig.cursor() < b);
    assert_eq!(rig.alerts(&key), 0, "the draft waits for its header");
    lock(&hidden).remove(&b);
    rig.until("finality passes the draft's block", 60, |rig| {
        rig.cursor() >= b
    })
    .await;
    assert_eq!(rig.alerts(&key), 1);
    let script = lock(&script);
    let step = script
        .steps
        .iter()
        .find(|step| step.through.get() >= b)
        .unwrap();
    assert!(
        step.alerted.contains(&key),
        "the draft went out before the step past its block"
    );
}

#[tokio::test]
async fn an_answers_pending_position_is_confirmed_final_after_a_head_past_the_pending_cap() {
    let mut rig = Rig::new(trades()).await;
    let script = Shared::default();
    start_live(&mut rig, &script).await;
    let b = rig.block(Vec::new()).await;
    // No step passes the draft's block until a head is past the cap. The block holds no log a
    // sweep reads, so only its header shows its hash canonical.
    lock(&script).held_from = Some(BlockNumber::new(b));
    let made = draft(
        wallet(186),
        7,
        1860,
        b,
        BlockHash::from_str(&rig.model().hash_of(b)).unwrap(),
    );
    let key = made.change.fact_key();
    lock(&script)
        .polls
        .push_back(sending(vec![PositionFact::Changed(made)]));
    rig.until("the answer's draft goes out", 10, |rig| {
        rig.alerts(&key) == 1
    })
    .await;
    assert!(!rig.book().finals.contains(&key), "pending");
    // The next head is 450 blocks on.
    for _ in 0..450 {
        rig.model().mine(Vec::new());
    }
    rig.block(Vec::new()).await;
    assert!(
        rig.stats().head.is_some_and(|head| head.get() > b + 400),
        "a head past the cap"
    );
    assert!(rig.cursor() < b, "before the step");
    lock(&script).held_from = None;
    rig.until("finality passes the draft's block", 60, |rig| {
        rig.cursor() >= b
    })
    .await;
    assert!(
        rig.book().finals.contains(&key),
        "confirmed final at the step"
    );
    assert_eq!(rig.alerts(&key), 1);
}

#[tokio::test]
async fn the_requests_the_ledger_makes_of_released_and_late_logs_are_run() {
    let followed = wallet(190);
    let mut rig = Rig::new(following(&[followed])).await;
    answer_balances(&rig.hot, &[1]);
    let script = Shared::default();
    lock(&script).ask_on_apply = true;
    start_live(&mut rig, &script).await;
    let live = Spec::transfer(1900, wallet(191), followed, 7, 2_000_000);
    rig.block(vec![live]).await;
    rig.block(Vec::new()).await;
    let late = Spec::transfer(1901, wallet(191), followed, 8, 2_000_000);
    let n = rig.block_with(vec![late], false).await;
    rig.kill().await;
    // As for a late draft: block n is more than 400 below the head at the restart, so the sweep
    // hands its logs on as late ones.
    rig.down((0..450).map(|_| Vec::new()).collect());
    rig.model().fail_sweeps = true;
    start_live(&mut rig, &script).await;
    for _ in 0..30 {
        rig.tick().await;
    }
    rig.model().fail_sweeps = false;
    rig.until("finality passes the late transfer", 60, |rig| {
        rig.cursor() >= n
    })
    .await;
    let answered = |script: &Script, origin: Origin| {
        script.asked.iter().any(|(asked, made)| {
            *made == origin
                && script
                    .answers
                    .iter()
                    .any(|(id, answer)| id == asked && answer.is_ok())
        })
    };
    rig.until_quiet("a late log's request is answered", 5, |_| {
        answered(&lock(&script), Origin::Late)
    })
    .await;
    let script = lock(&script);
    assert!(
        answered(&script, Origin::Released),
        "{:?} {:?}",
        script.asked,
        script.answers
    );
}

#[tokio::test]
async fn a_drafts_unknown_market_comes_from_its_batchs_one_lookup_and_it_goes_out_after_the_legs() {
    let followed = wallet(192);
    let mut rig = Rig::new(following(&[followed])).await;
    let markets = Arc::new(Markets::default());
    let resolver: Arc<dyn MarketResolver> = markets.clone();
    let script = Shared::default();
    let seam = Seam {
        resolver: Some(resolver),
        ..Seam::default()
    };
    start_live_with(&mut rig, &script, seam).await;
    let fill = Spec::fill(1920, followed, Some(wallet(193)), 7, 2_000_000);
    let transfer = Spec::transfer(1921, wallet(193), followed, 8, 2_000_000);
    let n = rig.block(vec![fill.clone(), transfer]).await;
    let key = position_key(followed, 8, 1921);
    rig.until("the block's facts go out", 5, |rig| rig.alerts(&key) == 1)
        .await;
    let lookups = lock(&markets.lookups).clone();
    let with_draft: Vec<&Vec<TokenId>> = lookups
        .iter()
        .filter(|tokens| tokens.contains(&token(8)))
        .collect();
    assert!(
        matches!(&with_draft[..], [tokens] if tokens.contains(&token(7))),
        "one lookup, with the leg's token: {lookups:?}"
    );
    assert_eq!(
        recorded_content(&rig, &key).await,
        Some(content_of(change(followed, 8, 1921, n, market()))),
        "the draft goes out in the market looked up"
    );
    let taken = rig.book().taken.clone();
    let leg = taken.iter().position(|taken| *taken == fill.leg());
    let draft = taken.iter().position(|taken| *taken == key);
    assert!(
        leg.is_some() && draft.is_some() && leg < draft,
        "the leg, then the draft: {taken:?}"
    );
}

#[tokio::test]
async fn a_pending_position_whose_block_a_reorg_replaced_is_never_confirmed() {
    let mut rig = Rig::new(trades()).await;
    let script = Shared::default();
    start_live(&mut rig, &script).await;
    let b = rig.block(Vec::new()).await;
    lock(&script).held_from = Some(BlockNumber::new(b));
    let made = draft(
        wallet(194),
        7,
        1940,
        b,
        BlockHash::from_str(&rig.model().hash_of(b)).unwrap(),
    );
    let key = made.change.fact_key();
    lock(&script)
        .polls
        .push_back(sending(vec![PositionFact::Changed(made)]));
    rig.until("the draft goes out", 10, |rig| rig.alerts(&key) == 1)
        .await;
    rig.model().reorg(b, &[]);
    rig.block(Vec::new()).await;
    lock(&script).held_from = None;
    rig.until("finality passes the block", 30, |rig| rig.cursor() >= b)
        .await;
    assert!(
        !rig.book().finals.contains(&key),
        "its hash is no longer canonical"
    );
}

#[tokio::test]
async fn a_draft_whose_header_is_no_longer_remembered_goes_out_at_its_header_time() {
    let mut rig = Rig::new(trades()).await;
    let script = Shared::default();
    start_live(&mut rig, &script).await;
    let b = rig.block(Vec::new()).await;
    // Finality stays below block b while 2,100 blocks pass, more than the task remembers the
    // headers of: the header read by hash is kept by the draft's batch alone.
    lock(&script).held_from = Some(BlockNumber::new(b));
    for _ in 0..2_100 {
        rig.model().mine(Vec::new());
    }
    rig.block(Vec::new()).await;
    let made = draft(
        wallet(195),
        7,
        1950,
        b,
        BlockHash::from_str(&rig.model().hash_of(b)).unwrap(),
    );
    let key = made.change.fact_key();
    lock(&script)
        .polls
        .push_back(sending(vec![PositionFact::Changed(made)]));
    rig.until("the draft goes out", 10, |rig| rig.alerts(&key) == 1)
        .await;
    assert_eq!(rig.book().occurred.get(&key), Some(&block_time(b)));
    assert!(read_by_hash(&rig, b));
}

#[tokio::test]
async fn going_idle_delivers_no_answers() {
    let mut rig = Rig::new(trades()).await;
    rig.standby
        .on("eth_getTransactionReceipt", |_| RpcReply::Hang);
    let script = Shared::default();
    start_live(&mut rig, &script).await;
    let block = BlockNumber::new(rig.model().finalized());
    lock(&script).polls.push_back(asking(
        1,
        LedgerRequest::Receipt {
            tx: tx(1660),
            block,
        },
    ));
    rig.tick().await;
    super::eventually("the receipt is asked", || {
        rig.standby
            .calls()
            .iter()
            .any(|call| call.method == "eth_getTransactionReceipt")
    })
    .await;
    rig.set_interest(super::SourceInterest::default());
    rig.until_quiet("the chain goes idle", 10, |rig| !rig.stats().connected)
        .await;
    for _ in 0..30 {
        rig.second().await;
    }
    assert!(lock(&script).answers.is_empty(), "{:?}", answers(&script));
}

#[tokio::test]
async fn a_recorded_position_reaches_the_ledger_once_with_a_bound_at_or_above_its_block() {
    let followed = wallet(170);
    let mut rig = Rig::new(following(&[followed])).await;
    let script = Shared::default();
    start_live(&mut rig, &script).await;
    let fill = Spec::fill(1702, followed, Some(wallet(171)), 7, 2_000_000);
    let n = rig.block(vec![fill.clone()]).await;
    // The block's group closes on the next head.
    rig.block(Vec::new()).await;
    assert_eq!(rig.alerts(&fill.leg()), 1);
    rig.kill().await;
    assert!(rig.cursor() < n, "the leg is still pending");
    // 20 blocks pass while down, so the first sweep after the restart reaches past the block
    // the ledger holds and past the recorded changes' block: its bound is below them.
    let held = rig.model().head + 6;
    let b = held + 3;
    rig.down((0..20).map(|_| Vec::new()).collect());
    let kept = position_key(followed, 7, 1700);
    let retracted = position_key(followed, 7, 1701);
    record_position(&rig, &kept, b, false).await;
    record_position(&rig, &retracted, b, true).await;
    lock(&script).held_from = Some(BlockNumber::new(held));
    start_live(&mut rig, &script).await;
    rig.until("finality reaches the held block", 30, |rig| {
        rig.cursor() + 1 >= held
    })
    .await;
    let early = lock(&script).recorded.clone();
    assert!(
        early.iter().any(|(_, bound)| bound.get() + 1 == held),
        "a sweep stepped to the held block: {early:?}"
    );
    assert!(
        early.iter().all(|(keys, _)| keys.is_empty()),
        "nothing above the bound, and never a leg or a retracted key: {early:?}"
    );
    lock(&script).held_from = None;
    rig.until("finality passes the recorded block", 30, |rig| {
        rig.cursor() >= b
    })
    .await;
    let recorded = lock(&script).recorded.clone();
    let with_kept: Vec<u64> = recorded
        .iter()
        .filter(|(keys, _)| keys.contains(&kept))
        .map(|(_, bound)| bound.get())
        .collect();
    assert!(
        matches!(&with_kept[..], [bound] if *bound >= b),
        "{recorded:?}"
    );
    assert!(
        recorded
            .iter()
            .all(|(keys, _)| keys.iter().all(|key| *key == kept)),
        "never a retracted or a leg key: {recorded:?}"
    );
}

#[tokio::test]
async fn a_retraction_of_a_recorded_position_goes_out_before_the_step() {
    let followed = wallet(172);
    let mut rig = Rig::new(following(&[followed])).await;
    let script = Shared::default();
    lock(&script).retract_recorded = true;
    start_live(&mut rig, &script).await;
    let b = rig.model().head + 1;
    let gone = position_key(followed, 7, 1720);
    record_position(&rig, &gone, b, false).await;
    assert_eq!(rig.block(Vec::new()).await, b);
    rig.until("finality passes the block", 30, |rig| rig.cursor() >= b)
        .await;
    assert_eq!(rig.retractions(&gone), 1);
    let script = lock(&script);
    let step = script
        .steps
        .iter()
        .find(|step| step.through.get() >= b)
        .unwrap();
    assert!(step.retracted.contains(&gone), "retracted before the step");
}

#[tokio::test]
async fn a_hold_released_in_recorded_never_lets_the_step_pass_a_key_above_its_bound() {
    let followed = wallet(184);
    let mut rig = Rig::new(following(&[followed])).await;
    let script = Shared::default();
    start_live(&mut rig, &script).await;
    rig.kill().await;
    // 20 blocks pass while down, so the first sweep after the restart reaches past the held
    // block: `recorded` gets the bound right below it, the key is at it, and the ledger
    // releases its hold there.
    let held = rig.model().head + 6;
    rig.down((0..20).map(|_| Vec::new()).collect());
    let key = position_key(followed, 7, 1840);
    record_position(&rig, &key, held, false).await;
    {
        let mut script = lock(&script);
        script.held_from = Some(BlockNumber::new(held));
        script.release_on_recorded = true;
    }
    start_live(&mut rig, &script).await;
    rig.until("finality passes the key's block", 30, |rig| {
        rig.cursor() >= held
    })
    .await;
    let script = lock(&script);
    assert!(
        script
            .recorded
            .iter()
            .any(|(keys, bound)| keys.contains(&key) && bound.get() >= held),
        "the key is judged: {:?}",
        script.recorded
    );
    assert!(
        script.judged_late.is_empty(),
        "judged only after the step passed it: {:?}",
        script.judged_late
    );
}

#[tokio::test]
async fn a_hold_taken_in_recorded_stops_the_same_step() {
    let followed = wallet(185);
    let mut rig = Rig::new(following(&[followed])).await;
    let script = Shared::default();
    lock(&script).hold_recorded = true;
    start_live(&mut rig, &script).await;
    let b = rig.model().head + 1;
    let key = position_key(followed, 7, 1850);
    record_position(&rig, &key, b, false).await;
    assert_eq!(rig.block(Vec::new()).await, b);
    rig.until("recorded() gets the key", 30, |_| {
        lock(&script)
            .recorded
            .iter()
            .any(|(keys, _)| keys.contains(&key))
    })
    .await;
    for _ in 0..10 {
        rig.block(Vec::new()).await;
    }
    assert!(rig.cursor() < b, "the hold stopped the step");
    let script = lock(&script);
    let steps: Vec<u64> = script.steps.iter().map(|step| step.through.get()).collect();
    assert!(steps.iter().all(|through| *through < b), "{steps:?}");
}

#[tokio::test]
async fn a_ledger_retraction_goes_out_final_from_a_sweep_and_from_a_receipts_answer() {
    let followed = wallet(189);
    let mut rig = Rig::new(following(&[followed])).await;
    answer_receipts(&rig);
    let script = Shared::default();
    lock(&script).retract_recorded = true;
    start_live(&mut rig, &script).await;
    // In the sweep: `recorded` retracts the key it gets.
    let b = rig.model().head + 1;
    let swept = position_key(followed, 7, 1890);
    record_position(&rig, &swept, b, false).await;
    assert_eq!(rig.block(Vec::new()).await, b);
    rig.until("finality passes the first block", 30, |rig| {
        rig.cursor() >= b
    })
    .await;
    // After it: `recorded` asks the receipt, which no provider has, and the answer retracts.
    let c = rig.model().head + 1;
    let answered = position_key(followed, 7, 1891);
    {
        let mut script = lock(&script);
        script.retract_recorded = false;
        script.ask_recorded = true;
        script
            .on_answer
            .push_back(sending(vec![PositionFact::Retracted {
                key: answered.clone(),
                block: BlockNumber::new(c),
                provider: provider("standby"),
            }]));
    }
    record_position(&rig, &answered, c, false).await;
    assert_eq!(rig.block(Vec::new()).await, c);
    rig.until("the answer's retraction goes out", 30, |rig| {
        rig.retractions(&answered) == 1
    })
    .await;
    assert!(
        matches!(
            &lock(&script).answers[..],
            [(_, Ok(LedgerAnswer::Receipt { receipt: None, .. }))]
        ),
        "{:?}",
        answers(&script)
    );
    assert_eq!(
        rig.book().retraction_finality,
        vec![(swept, Finality::Final), (answered, Finality::Final)]
    );
}

#[tokio::test]
async fn a_pending_position_is_confirmed_final_at_the_step_but_not_after_its_retraction() {
    let followed = wallet(174);
    let mut rig = Rig::new(following(&[followed])).await;
    let script = Shared::default();
    start_live(&mut rig, &script).await;
    let confirmed = Spec::transfer(1740, wallet(175), followed, 7, 2_000_000);
    let withdrawn = Spec::transfer(1741, wallet(175), followed, 8, 2_000_000);
    let n = rig.block(vec![confirmed, withdrawn]).await;
    rig.block(Vec::new()).await;
    let kept = position_key(followed, 7, 1740);
    let gone = position_key(followed, 8, 1741);
    assert_eq!(rig.alerts(&kept), 1);
    assert_eq!(rig.alerts(&gone), 1);
    assert!(rig.cursor() < n);
    assert!(!rig.book().finals.contains(&kept), "pending");
    lock(&script)
        .polls
        .push_back(sending(vec![PositionFact::Retracted {
            key: gone.clone(),
            block: BlockNumber::new(n),
            provider: provider("hot"),
        }]));
    rig.until("finality passes the block", 30, |rig| rig.cursor() >= n)
        .await;
    assert_eq!(rig.retractions(&gone), 1);
    let book = rig.book();
    assert!(book.finals.contains(&kept), "confirmed final at the step");
    assert!(!book.finals.contains(&gone), "not after its retraction");
    assert_eq!(
        book.alerts.get(&gone),
        Some(&1),
        "a confirmation never brings it back"
    );
}

#[tokio::test]
async fn a_draft_sent_pending_while_a_sweep_is_checked_is_confirmed_final_before_the_step_past_it()
{
    let mut rig = Rig::new(trades()).await;
    let script = Shared::default();
    start_live(&mut rig, &script).await;
    let a = rig.block(Vec::new()).await;
    let b = rig.block(Vec::new()).await;
    let at = |rig: &Rig, n| BlockHash::from_str(&rig.model().hash_of(n)).unwrap();
    // The first draft's block holds no log a sweep reads, so every round reads its header. No
    // step passes it until a round reaches past block b.
    lock(&script).held_from = Some(BlockNumber::new(a));
    let first = draft(wallet(197), 7, 1970, a, at(&rig, a));
    let second = draft(wallet(197), 8, 1971, b, at(&rig, b));
    let (first_key, second_key) = (first.change.fact_key(), second.change.fact_key());
    lock(&script)
        .polls
        .push_back(sending(vec![PositionFact::Changed(first)]));
    rig.until("block b is final and the first draft out", 20, |rig| {
        rig.model().finalized() > b && rig.alerts(&first_key) == 1
    })
    .await;
    // The hot provider fails block a's header and the standby answers nothing: the next round's
    // check stays out.
    let hidden = hide_headers(&rig);
    let asked = |rig: &Rig| {
        rig.hot
            .calls()
            .iter()
            .filter(|call| call.method == "eth_getBlockByNumber" && call.params[0] == quantity(a))
            .count()
    };
    let before = asked(&rig);
    lock(&hidden).insert(a);
    rig.standby.freeze();
    for _ in 0..30 {
        if asked(&rig) > before {
            break;
        }
        rig.tick().await;
    }
    assert!(asked(&rig) > before, "a round checks block a");
    assert!(rig.stats().jobs > 0, "its check is out");
    // Meanwhile the hold goes and the ledger sends a draft at block b, in the round's range.
    {
        let mut script = lock(&script);
        script.held_from = None;
        script
            .polls
            .push_back(sending(vec![PositionFact::Changed(second)]));
    }
    for _ in 0..5 {
        if rig.alerts(&second_key) == 1 {
            break;
        }
        rig.tick().await;
    }
    assert_eq!(rig.alerts(&second_key), 1, "the second draft goes out");
    assert!(!rig.book().finals.contains(&second_key), "pending");
    lock(&hidden).remove(&a);
    rig.standby.thaw();
    rig.until("finality passes block b", 30, |rig| rig.cursor() >= b)
        .await;
    let script = lock(&script);
    let step = script
        .steps
        .iter()
        .find(|step| step.through.get() >= b)
        .unwrap();
    assert!(step.finals.contains(&first_key));
    assert!(
        step.finals.contains(&second_key),
        "confirmed final before the step past its block"
    );
}

#[tokio::test]
async fn an_answers_draft_at_an_orphaned_hash_below_the_sweep_is_given_up_and_holds_nothing_back() {
    let mut rig = Rig::new(trades()).await;
    let script = Shared::default();
    start_live(&mut rig, &script).await;
    rig.until("a first step", 20, |rig| rig.cursor() > 0).await;
    // Both drafts are at a block the step has passed, such as a balance read's below where a
    // wallet's coverage starts: no sweep reaches it again. A reorg orphaned the first one's
    // hash.
    let c = rig.cursor();
    let orphaned = draft(wallet(198), 7, 1980, c, unknown_hash(c));
    let behind = draft(
        wallet(198),
        8,
        1981,
        c,
        BlockHash::from_str(&rig.model().hash_of(c)).unwrap(),
    );
    let (gone, kept) = (orphaned.change.fact_key(), behind.change.fact_key());
    lock(&script)
        .polls
        .push_back(sending(vec![PositionFact::Changed(orphaned)]));
    rig.tick().await;
    lock(&script)
        .polls
        .push_back(sending(vec![PositionFact::Changed(behind)]));
    rig.until("finality goes on", 30, |rig| rig.cursor() > c + 5)
        .await;
    rig.until("the draft behind it goes out", 10, |rig| {
        rig.alerts(&kept) == 1
    })
    .await;
    assert!(rig.book().finals.contains(&kept), "final, below the step");
    assert_eq!(rig.alerts(&gone), 0);
    assert_eq!(rig.stats().orphaned_drafts, 1);
}

#[tokio::test]
async fn an_answers_draft_at_an_orphaned_hash_past_a_catch_up_round_is_given_up() {
    let mut rig = Rig::new(trades()).await;
    let script = Shared::default();
    start_live(&mut rig, &script).await;
    rig.until("a first step", 20, |rig| rig.cursor() > 0).await;
    rig.kill().await;
    let c = rig.cursor();
    // 700 blocks pass while down, so the restarted task catches up in rounds of 300 blocks. The
    // orphaned draft is first in line, at a final block past the first rounds; the one behind
    // it is in the first round and holds every step below its block while it waits.
    rig.down((0..700).map(|_| Vec::new()).collect());
    let (near, far) = (c + 10, c + 500);
    assert!(far <= rig.model().finalized());
    let orphaned = draft(wallet(199), 7, 1990, far, unknown_hash(far));
    let behind = draft(
        wallet(199),
        8,
        1991,
        near,
        BlockHash::from_str(&rig.model().hash_of(near)).unwrap(),
    );
    let (gone, kept) = (orphaned.change.fact_key(), behind.change.fact_key());
    {
        let mut script = lock(&script);
        script
            .polls
            .push_back(sending(vec![PositionFact::Changed(orphaned)]));
        script
            .polls
            .push_back(sending(vec![PositionFact::Changed(behind)]));
    }
    start_live(&mut rig, &script).await;
    rig.until("finality passes the orphaned draft's block", 30, |rig| {
        rig.cursor() >= far
    })
    .await;
    assert_eq!(rig.alerts(&kept), 1);
    assert!(rig.book().finals.contains(&kept), "final");
    assert_eq!(rig.alerts(&gone), 0);
    assert_eq!(rig.stats().orphaned_drafts, 1);
}

#[tokio::test]
async fn a_logs_hash_from_another_fork_never_gives_up_a_draft_its_blocks_final_header_shows() {
    let mut rig = Rig::new(trades()).await;
    let script = Shared::default();
    let seam = || Seam {
        standby_first: true,
        ..Seam::default()
    };
    start_live_with(&mut rig, &script, seam()).await;
    rig.until("a first step", 20, |rig| rig.cursor() > 0).await;
    rig.kill().await;
    // While down, block b gets a fill only the standby has, on another fork from b on. The
    // standby sweeps first, so the round's log hash at b is its fork's.
    let b = rig.model().head + 5;
    let fill = Spec::fill(1999, wallet(199), None, 7, 2_000_000);
    rig.down(
        (0..20)
            .map(|i| {
                if i == 4 {
                    vec![fill.clone()]
                } else {
                    Vec::new()
                }
            })
            .collect(),
    );
    let canonical = {
        let mut model = rig.model();
        model.hot_omit.insert(1999);
        model.standby_fork = Some(Fork {
            from: b,
            finalized: model.finalized(),
        });
        assert_ne!(model.hash_on(b, false), model.hash_on(b, true));
        model.hash_of(b)
    };
    // The standby serves no numbered header of b, so the check reads it from the hot provider,
    // and no provider serves the draft's header by its hash: the draft waits for the round.
    let model = Arc::clone(&rig.model);
    rig.standby.on("eth_getBlockByNumber", move |params| {
        let model = lock(&model);
        let at = match params[0].as_str() {
            Some("latest") => model.head,
            Some("finalized") => model.finalized_on(false),
            _ if number(&params[0]) == b => return unavailable(),
            _ => number(&params[0]),
        };
        RpcReply::Result(model.block_json_on(at, false))
    });
    for (fake, on_hot) in [(&rig.hot, true), (&rig.standby, false)] {
        let (model, hidden) = (Arc::clone(&rig.model), canonical.clone());
        fake.on("eth_getBlockByHash", move |params| {
            let hash = params[0].as_str().unwrap_or_default();
            if hash == hidden {
                return unavailable();
            }
            RpcReply::Result(lock(&model).block_json_by_hash(hash, on_hot))
        });
    }
    let made = draft(
        wallet(199),
        8,
        1998,
        b,
        BlockHash::from_str(&canonical).unwrap(),
    );
    let key = made.change.fact_key();
    lock(&script)
        .polls
        .push_back(sending(vec![PositionFact::Changed(made)]));
    start_live_with(&mut rig, &script, seam()).await;
    rig.until("the draft goes out", 30, |rig| rig.alerts(&key) == 1)
        .await;
    assert_eq!(rig.stats().orphaned_drafts, 0);
    assert_eq!(
        rig.book().occurred.get(&key),
        Some(&block_time(b)),
        "at its own block's time"
    );
    assert!(
        rig.standby
            .calls()
            .iter()
            .any(|call| call.method == "eth_getLogs"),
        "the standby swept"
    );
}

#[tokio::test]
async fn balances_are_read_at_the_hash_they_name_whatever_fork_comes_between_their_calls() {
    let mut rig = Rig::new(trades()).await;
    answer_balances_across_reorgs(&rig);
    let script = Shared::default();
    start_live(&mut rig, &script).await;
    // More holdings than one call takes: two calls, each after another reorg.
    let holdings: Vec<(Wallet, TokenId)> = (0..=u64::try_from(MAX_BALANCES_PER_CALL).unwrap())
        .map(|n| (wallet(200), token(n)))
        .collect();
    let (head, read) = {
        let model = rig.model();
        (model.head, model.hash_of(model.head))
    };
    lock(&script).polls.push_back(asking(
        1,
        LedgerRequest::Balances {
            ledger: ProtocolVersion::CtfV1,
            holdings: holdings.clone(),
            at: BlockTag::Latest,
        },
    ));
    rig.until_quiet("the ledger has its answer", 5, |_| {
        !lock(&script).answers.is_empty()
    })
    .await;
    assert_ne!(rig.model().hash_of(head), read, "reorgs replaced the block");
    let salt = u64::from_str_radix(&read[2..18], 16).unwrap();
    let expected = LedgerAnswer::Balances {
        provider: provider("hot"),
        at: BlockNumber::new(head),
        hash: BlockHash::from_str(&read).unwrap(),
        balances: vec![word(salt); holdings.len()],
    };
    assert!(
        matches!(&lock(&script).answers[..], [(LedgerRequestId(1), Ok(answer))] if *answer == expected),
        "{:?}",
        answers(&script)
    );
    let pinned: Vec<Value> = rig
        .hot
        .calls()
        .iter()
        .filter(|call| call.method == "eth_call")
        .map(|call| call.params[1].clone())
        .collect();
    assert_eq!(pinned, vec![json!({ "blockHash": read }); 2]);
}

#[tokio::test]
async fn balances_no_provider_has_the_state_of_fail_and_are_never_read_by_number() {
    let mut rig = Rig::new(trades()).await;
    // Neither provider has the state of a block by its hash any more; by its number, both
    // would answer.
    for fake in [&rig.hot, &rig.standby] {
        fake.on("eth_call", |params| {
            if params[1].get("blockHash").is_some() {
                return RpcReply::Error {
                    code: -32_000,
                    message: "header not found".to_owned(),
                };
            }
            RpcReply::Result(Value::String(hex(&[32, 1, 5]
                .into_iter()
                .flat_map(word)
                .collect::<Vec<u8>>())))
        });
    }
    let script = Shared::default();
    start_live(&mut rig, &script).await;
    lock(&script).polls.push_back(asking(
        1,
        LedgerRequest::Balances {
            ledger: ProtocolVersion::CtfV1,
            holdings: vec![(wallet(201), token(7))],
            at: BlockTag::Latest,
        },
    ));
    rig.until_quiet("the ledger has its answer", 5, |_| {
        !lock(&script).answers.is_empty()
    })
    .await;
    assert!(
        matches!(
            &lock(&script).answers[..],
            [(LedgerRequestId(1), Err(LedgerFailure::Fetch(_)))]
        ),
        "{:?}",
        answers(&script)
    );
    for fake in [&rig.hot, &rig.standby] {
        let calls = fake.calls();
        let asked: Vec<&Value> = calls
            .iter()
            .filter(|call| call.method == "eth_call")
            .map(|call| &call.params[1])
            .collect();
        assert_eq!(asked.len(), 1, "{asked:?}");
        assert!(asked[0].get("blockHash").is_some(), "{asked:?}");
    }
}

#[tokio::test]
async fn a_seed_draft_below_where_coverage_starts_sent_before_the_first_step_is_confirmed_final() {
    let mut rig = Rig::new(trades()).await;
    let script = Shared::default();
    // No step until the seed draft is out.
    lock(&script).held_from = Some(BlockNumber::new(rig.model().head));
    start_live(&mut rig, &script).await;
    let mut covered = None;
    for _ in 0..10 {
        covered = rig.covered_from(ChainFilter::Trades).await;
        if covered.is_some() {
            break;
        }
        rig.second().await;
    }
    let covered = covered.expect("coverage is stored").get();
    assert_eq!(rig.cursor(), 0, "no step yet");
    // A balance read right below where coverage starts seeds a position: with no step yet, its
    // draft goes out pending, at a block no sweep range holds.
    let seed = covered - 1;
    let made = draft(
        wallet(202),
        7,
        2020,
        seed,
        BlockHash::from_str(&rig.model().hash_of(seed)).unwrap(),
    );
    let key = made.change.fact_key();
    lock(&script)
        .polls
        .push_back(sending(vec![PositionFact::Changed(made)]));
    rig.until("the seed draft goes out", 10, |rig| rig.alerts(&key) == 1)
        .await;
    assert!(!rig.book().finals.contains(&key), "pending");
    lock(&script).held_from = None;
    rig.until("finality reaches where coverage starts", 30, |rig| {
        rig.cursor() >= covered
    })
    .await;
    let script = lock(&script);
    assert!(
        script.steps[0].finals.contains(&key),
        "confirmed final before the first step"
    );
}
