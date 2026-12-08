//! The chain task: providers, sequencer, legs, enrichment through the market resolver, position
//! tracking and the facts lane, awaiting when it is full; never emits a finality step past the
//! lowest held block (A §3.3).
//!
//! One task owns every piece of chain state and reads the feed (U27), so nothing here is shared
//! or locked. Network work (probes, backfills, refetches, sweeps) runs in jobs beside it, and
//! the task applies each job's result when it lands, re-checking what changed meanwhile.
//!
//! - **Parts follow the interest.** With no chain part wanted there is no feed, so no
//!   connection and no subscription. A filter that starts gets its `covered_from` persisted
//!   before it is subscribed: S1 and S4 from the head (a gap row, written first, records what an
//!   idle S1 or S4 left uncovered after the cursor), a wallet from the block after `finalized`,
//!   where its positions are seeded. A filter resumed after a restart keeps its stored coverage.
//!   A store failure is never taken for "no coverage": a read, a delete or a gap that fails is
//!   tried again, and what depends on it waits.
//! - **Backfills** run once a new subscription or a feed gap's subscription is live again, up to
//!   the feed's current head; the wallets they concern are paused in the sequencer meanwhile.
//!   What a sweep delivered of paused wallets goes out all the same once nothing of them above is
//!   held, also a transfer between two of them, so a gap whose live mark never comes holds back
//!   neither its logs nor finality.
//! - **Sweeps** (`finality.rs`) deliver what the live feed missed, retract on positive evidence
//!   and send the finality step after the range's facts, capped below the sequencer's lowest
//!   held block and below every filter that started while the sweep was out. While the sockets'
//!   head is stale they read the head over HTTPS, also when nothing new is final, so S1's caps,
//!   the sweeps' order and, once it is over 400 blocks past theirs, the late floor and the
//!   pending cap follow the chain. An unfollowed wallet's legs the pending cap dropped are
//!   fetched again by its fills, whatever S1's cap leaves out.
//! - **Facts** carry their block's time as `occurred_at`, so the engine records, and does not
//!   deliver, a fact from before a rule version's activation.
//! - **Memory** stays bounded when finality stalls: the sequencer and legs keep 400 blocks, and
//!   pending state below the head's 400-block cap is dropped, its wallets' positions marked
//!   `Unknown(finality_stalled)` through the [`WalletLedger`].
//! - **Watchdogs:** S1 silent for 5 s while heads advance is resubscribed, as is a subscription
//!   two sweeps in a row found logs it missed after it went live, and one a provider refused.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use futures_util::FutureExt as _;
use polyzing_core::clock::{Clock, Sleep, UtcMillis};
use polyzing_core::event::envelope::{Envelope, Finality, SchemaVersion, SourceRef};
use polyzing_core::event::fact::{ChainId, ContentHash, FactKey};
use polyzing_core::event::json::event_v1;
use polyzing_core::event::kinds::{
    EventKind, MarketLink, PositionChange, RetractReason, Role, TradeLeg,
};
use polyzing_core::ids::{
    BlockHash, BlockNumber, EventId, ProtocolVersion, TokenId, TxHash, Wallet,
};
use polyzing_core::money::{Price, Shares, Usdc};
use polyzing_core::rules::interest::SourceInterest;
use polyzing_core::seams::{
    ChainBlock, ChainFilter, CursorKey, FactSink, FactsItem, FinalityCommit, FinalizedPosition,
    StopSignal,
};
use polyzing_core::severity::Scope;
use polyzing_store::chain::{ChainStore, Fill as StoredFill, FillState, Gap, GapReason};
use polyzing_store::error::StoreError;
use polyzing_store::markets::SourceCursors;
use polyzing_store::seen::{SeenBlock, SeenFact, SeenFacts};
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio::task::{Id, JoinError, JoinHandle, JoinSet};
use tracing::{error, warn};

use crate::chain::backfill::{
    self, BACKFILL_RETRY, BACKFILL_TRIES, BACKFILL_WINDOW, Backfill, BackfillLogs, FetchError,
    Owing, fetch, on_first,
};
use crate::chain::blocktime::BlockTimes;
use crate::chain::contracts::{ContractRegistry, ContractRole};
use crate::chain::coverage::{Coverage, capped_start, idle_gap, next, previous};
use crate::chain::decode::{ChainEvent, DecodeError, DecodedLog, Decoder};
use crate::chain::failover::{Feed, FeedError, FeedEvent, FeedStatus, STALE_AFTER};
use crate::chain::finality::{
    self, Checked, Checks, Evidence, FinalityState, Found, HeadRead, Lacking, PENDING_CAP_BLOCKS,
    Pending, SWEEP_EVERY, SweepPlan, TradesCap, TradesJudged, leg_identity, leg_key, leg_parts,
    wallets_of,
};
use crate::chain::legs::{LegAggregator, LegUpdate};
use crate::chain::provider::{Provider, ProviderRole, SubscriptionId};
use crate::chain::rpc::{BlockTag, LogFilter, Receipt, RpcError, TxOutcome};
use crate::chain::sequencer::{
    Arrival, Fetched, LogKey, LogState, RETAINED_BLOCKS, Refetch, Release, SequencedLog, Sequencer,
    Stream, Subscription,
};
use crate::chain::subscriptions::{
    Carried, ChainParts, Filters, REFUSED_RETRY, SilenceWatch, UnseenWatch, WalletChunks,
    fetch_subscription, wanted,
};
use crate::chain::{ChainHealth, ChainResolution, ProviderHealth, ProviderName, RawLog};
use crate::data_api::MarketResolver;

/// How often the task checks its watchdogs, retries and the sweep schedule.
pub const TICK: Duration = Duration::from_secs(1);

/// How long past the sequencer's fallback a group waits for its provider's next head before its
/// block is refetched: most groups close on that head, and each refetch costs a request.
pub const REFETCH_GRACE: Duration = Duration::from_millis(1_500);

/// How long a started filter's backfill waits at most for its subscriptions' live marks.
pub const LIVE_WAIT: Duration = Duration::from_secs(30);

/// How long a failed probe of the head waits before it is tried again.
pub const PROBE_RETRY: Duration = Duration::from_secs(5);

/// Whether fetched logs may include a log the sequencer holds as removed again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fetch {
    /// A backfill, or a sweep's first phase: a lagging provider can still serve a block a reorg
    /// removed, so a removed log never comes back from it (U28: a fetch never re-includes).
    Unchecked,
    /// Logs of a block whose header a provider final through it showed at their hash: a removed
    /// log among them was removed spuriously and is included again.
    Checked,
}

/// Fetched logs by block, each with the subscription it goes in under.
type FetchedBlocks = BTreeMap<(BlockNumber, BlockHash), Vec<(Subscription, DecodedLog)>>;

const TRADES: Subscription = Subscription {
    stream: Stream::Trades,
    chunk: 0,
};

/// Logs for the [`WalletLedger`], in the order it must take them.
#[derive(Clone, Copy, Debug)]
pub enum LedgerLogs<'a> {
    /// What the sequencer released, in order.
    Released(&'a [Release]),
    /// Final logs the sequencer had already forgotten, each once and in block order.
    Late {
        /// The provider that served them.
        provider: &'a ProviderName,
        /// The logs.
        logs: &'a [DecodedLog],
    },
}

/// A position change the ledger made, for the chain task to complete and send like a leg: its
/// `occurred_at` is the header time of its block read by `block_hash`, an `Unknown` market is
/// looked up with the batch's legs, and its revision goes on from the one the engine recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PositionDraft {
    /// The change; its market is `Unknown` unless the ledger knows it, such as a combo's.
    pub change: PositionChange,
    /// The hash of the change's block.
    pub block_hash: BlockHash,
    /// The change's revision, counted from 0 per key in this run.
    pub revision: u16,
    /// The provider that served the logs that made it.
    pub provider: ProviderName,
    /// Whether those logs were missed live.
    pub delayed: bool,
}

/// A position fact the ledger hands the chain task to send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PositionFact {
    /// A change to complete and send.
    Changed(PositionDraft),
    /// A change sent before that positive evidence took back. It goes out `Final` unless
    /// released logs made it outside a sweep, as a live removal that a later block may undo: from
    /// an answer, recorded positions or a poll it rests on final evidence, a receipt from a
    /// provider final through its block.
    Retracted {
        /// The change's key.
        key: FactKey,
        /// The change's block.
        block: BlockNumber,
        /// The provider that showed the evidence.
        provider: ProviderName,
    },
    /// An envelope a v1 ledger made whole: sent as it is.
    Ready(Envelope),
}

/// The ledger's name for one of its requests, unique among those it has out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LedgerRequestId(pub u64);

/// A read the ledger needs from the chain. The chain task runs it as a job and hands the answer
/// to [`WalletLedger::answered`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LedgerRequest {
    /// The ERC-1155 balances of `holdings` on the ledger contract of `ledger` at `at`, read
    /// from the hot providers in configuration order, then the standby. The provider that
    /// answers serves the header for `at` first: a `Latest` or `Finalized` tag resolves to
    /// its number, and the answer names its hash.
    Balances {
        /// The generation whose ledger contract holds the tokens.
        ledger: ProtocolVersion,
        /// The wallets and tokens, in the order of the answer's balances.
        holdings: Vec<(Wallet, TokenId)>,
        /// The block to read at.
        at: BlockTag,
    },
    /// The receipt of `tx`, asked of the standby first. Only a provider final through `block`
    /// answers: one behind it could still lack a transaction the block holds, so it is passed
    /// over. When none answers, the answer is an `Err`: `Fetch(FetchError::NotFinal)` when
    /// the last provider asked was behind.
    Receipt {
        /// The transaction.
        tx: TxHash,
        /// The block the ledger has the transaction at.
        block: BlockNumber,
    },
}

/// What a [`LedgerRequest`] read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LedgerAnswer {
    /// The balances, as big-endian uint256 words in the holdings' order.
    Balances {
        /// The provider that answered.
        provider: ProviderName,
        /// The block they were read at.
        at: BlockNumber,
        /// That block's hash on the provider that answered, from the header it served for
        /// `at`: a position change drafted at the block takes it.
        hash: BlockHash,
        /// The balances.
        balances: Vec<[u8; 32]>,
    },
    /// The receipt from a provider final through the request's block; `None` when that
    /// provider does not know the transaction.
    Receipt {
        /// The provider that answered.
        provider: ProviderName,
        /// The receipt.
        receipt: Option<DecodedReceipt>,
    },
}

/// A transaction receipt with the logs the decoder reads; it leaves out the others and counts
/// those of a decoded event that did not fit it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedReceipt {
    /// The transaction.
    pub tx: TxHash,
    /// Its block.
    pub block: BlockNumber,
    /// Its block's hash.
    pub block_hash: BlockHash,
    /// Whether it succeeded.
    pub outcome: TxOutcome,
    /// Its decoded logs, in log index order.
    pub logs: Vec<DecodedLog>,
    /// Its logs of a decoded event that did not fit the event. While there are any, a transfer
    /// missing from `logs` is no evidence that the transaction lacks it.
    pub malformed: usize,
}

/// Why a [`LedgerRequest`] has no answer.
#[derive(Debug, thiserror::Error)]
pub enum LedgerFailure {
    /// Every provider failed.
    #[error(transparent)]
    Fetch(#[from] FetchError),
    /// The registry has no ledger contract of this generation.
    #[error("no ledger contract of {0:?} is registered")]
    NoLedgerContract(ProtocolVersion),
    /// The request's job ended without a result.
    #[error("the request's job ended without a result")]
    JobEnded,
}

/// What a ledger call hands back: facts to send and requests to run.
#[derive(Debug, Default)]
pub struct LedgerOutput {
    /// The facts, sent in this order.
    pub facts: Vec<PositionFact>,
    /// The requests, each answered once through [`WalletLedger::answered`].
    pub requests: Vec<(LedgerRequestId, LedgerRequest)>,
}

/// How many receipt requests of the reconciler wait for the chain task at most.
const RECEIPT_REQUESTS: usize = 64;

/// The reconciler's ask for the receipt of `tx` (U34b, A §3.8), answered once on `reply`; a
/// reply sender dropped unanswered means [`ReceiptReply::Failed`].
#[derive(Debug)]
pub(crate) struct ReceiptRequest {
    /// The transaction.
    pub(crate) tx: TxHash,
    /// Where the answer goes.
    pub(crate) reply: oneshot::Sender<ReceiptReply>,
}

/// What the chain task read of a receipt the reconciler asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ReceiptReply {
    /// A provider final through the chain cursor has the transaction, in a block at or below the
    /// cursor. Its fills that a running filter covered when the receipt was read went on as late
    /// logs, even those handed on late before, and its transfers that one covered reached the
    /// ledger once. When the engine had recorded any of those legs already, so their identical
    /// replay leaves no trace in `seen_facts`, this answer comes only once their batch went;
    /// otherwise it may come while they still wait for their block's header, and the asker waits
    /// for them to land in `seen_facts` only as long as it holds the row (the reconciler's
    /// `FOUND_WAIT`): one not recorded yet that waits longer is lost if a crash comes before it
    /// went (an accepted residual). A replay held in doubt, or one that S1's cap judged again or
    /// a coverage change filters out before its batch goes, is not sent, and this answer still
    /// comes: an accepted residual too, since `covered` says what was covered at the read.
    Found {
        /// Every leg its fills make, covered or not. Logs the receipt marks removed make none.
        legs: Vec<ReceiptLeg>,
        /// Whether every log of a decoded event fitted the event: only then is a leg missing
        /// from `legs` evidence that the transaction lacks it.
        whole: bool,
    },
    /// No provider final through the cursor knows the transaction.
    NotFound,
    /// No provider answered, there is no chain cursor yet, or the receipt's block is above it:
    /// no evidence either way.
    Failed,
}

/// A leg a receipt's fills make.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReceiptLeg {
    /// Its fact key.
    pub(crate) key: FactKey,
    /// The wallet's role.
    pub(crate) role: Role,
    /// Whether a running filter covered it when the receipt was read, so the chain task queued
    /// it to go.
    pub(crate) covered: bool,
}

/// A position change the engine recorded, in a range a finality sweep read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedPosition {
    /// Its key.
    pub key: FactKey,
    /// The wallet.
    pub wallet: Wallet,
    /// The token.
    pub token: TokenId,
    /// The transaction.
    pub tx: TxHash,
    /// The block it was recorded at.
    pub block: BlockNumber,
}

/// The positions of followed wallets, kept by the tracker (U33) inside the chain task: it sees
/// every S2/S3 log in release order and answers with the position facts to send and, at each
/// finality step, the rows to commit with it.
///
/// Each log reaches the ledger once, and a followed wallet's logs reach it in block and log
/// index order, released and late together: a recovering wallet stays paused until the sweeps
/// have delivered the blocks its backfill left to them. Every log at or below a finality step's
/// block arrives before [`WalletLedger::finalize`] of that step.
pub trait WalletLedger: Send {
    /// `wallet` is covered from `from` on: resumed from its stored coverage, or new and seeded
    /// at the block before `from`.
    fn covered(&mut self, wallet: Wallet, from: BlockNumber);

    /// `wallet` is no longer followed.
    fn dropped(&mut self, wallet: Wallet);

    /// What the sequencer released, in order; returns the position facts it makes.
    fn released(&mut self, _released: &[Release]) -> Vec<Envelope> {
        Vec::new()
    }

    /// Final logs the sequencer had already forgotten (finality ran more than 400 blocks behind,
    /// or the process was down), each once and in block order; returns the position facts.
    fn late(&mut self, _logs: &[DecodedLog]) -> Vec<Envelope> {
        Vec::new()
    }

    /// A live S2/S3 log the sequencer could not place ([`Arrival::Late`]): below the keys it
    /// retains, so it cannot be told from a replay, or an S3 log of a block whose refetch was
    /// given up. The ledger marks the wallets it touches `Unknown(late_log)` until they are
    /// re-baselined (A §3.3). A sweep that reaches its block before finality passes it hands
    /// it to [`WalletLedger::late`] too, if it is new. A transfer in a receipt the reconciler
    /// asked for (U34b), at or below the chain cursor, comes here as well: the ledger has
    /// finalized past its block.
    fn arrived_late(&mut self, log: &DecodedLog);

    /// `wallet`'s pending state fell below the 400-block cap and was dropped: its positions are
    /// `Unknown(finality_stalled)` until they are re-baselined.
    fn stalled(&mut self, wallet: Wallet);

    /// Finality reached `through`: the position rows to commit with the step.
    fn finalize(&mut self, through: BlockNumber) -> Vec<FinalizedPosition>;

    /// The logs to take, released or late; returns the facts they make and the reads they need.
    /// A v1 ledger's [`WalletLedger::released`] and [`WalletLedger::late`] envelopes go out as
    /// they are.
    fn apply(&mut self, logs: LedgerLogs<'_>) -> LedgerOutput {
        let envelopes = match logs {
            LedgerLogs::Released(released) => self.released(released),
            LedgerLogs::Late { logs, .. } => self.late(logs),
        };
        LedgerOutput {
            facts: envelopes.into_iter().map(PositionFact::Ready).collect(),
            requests: Vec::new(),
        }
    }

    /// The answer to request `id`: exactly one per request, unless the wallets it was for were
    /// dropped first.
    fn answered(
        &mut self,
        _id: LedgerRequestId,
        _answer: Result<LedgerAnswer, LedgerFailure>,
    ) -> LedgerOutput {
        LedgerOutput::default()
    }

    /// The position changes the engine recorded at or below `through`, in a sweep's range, before
    /// the step there is computed: every log at or below `through` has reached the ledger. A key
    /// the step does not pass comes again with the next sweep.
    fn recorded(&mut self, _recorded: &[RecordedPosition], _through: BlockNumber) -> LedgerOutput {
        LedgerOutput::default()
    }

    /// Called once a tick, for what the ledger makes of its own reads.
    fn poll(&mut self, _now: UtcMillis) -> LedgerOutput {
        LedgerOutput::default()
    }

    /// The lowest block the ledger cannot finalize yet: no finality step reaches it.
    fn held_from(&self) -> Option<BlockNumber> {
        None
    }
}

/// A ledger that tracks nothing, while no positions are wanted.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoLedger;

impl WalletLedger for NoLedger {
    fn covered(&mut self, _wallet: Wallet, _from: BlockNumber) {}

    fn dropped(&mut self, _wallet: Wallet) {}

    fn released(&mut self, _released: &[Release]) -> Vec<Envelope> {
        Vec::new()
    }

    fn late(&mut self, _logs: &[DecodedLog]) -> Vec<Envelope> {
        Vec::new()
    }

    fn arrived_late(&mut self, _log: &DecodedLog) {}

    fn stalled(&mut self, _wallet: Wallet) {}

    fn finalize(&mut self, _through: BlockNumber) -> Vec<FinalizedPosition> {
        Vec::new()
    }
}

/// What the chain task runs on.
pub struct ChainDeps<S> {
    /// The clock.
    pub clock: Arc<dyn Clock>,
    /// The providers, in configuration order: at least one hot, at most one standby.
    pub providers: Vec<Arc<Provider>>,
    /// The contracts.
    pub registry: ContractRegistry,
    /// Enriches legs with their markets.
    pub resolver: Arc<dyn MarketResolver>,
    /// The facts lane into the engine.
    pub facts: Arc<dyn FactSink>,
    /// The store: the cursor, gaps, fills, coverage and seen facts.
    pub store: Arc<S>,
    /// What the rules need.
    pub interest: watch::Receiver<Arc<SourceInterest>>,
    /// The followed wallets' positions.
    pub ledger: Box<dyn WalletLedger>,
    /// Where final resolutions go (lifecycle, U36), if anywhere: the app's
    /// `SourceLinks::chain_resolutions`.
    pub resolutions: Option<broadcast::Sender<ChainResolution>>,
    /// The feed queue's capacity.
    pub feed_capacity: NonZeroUsize,
}

/// Counters and sizes of the chain task, for the health page and tests.
///
/// When a harness on a `ManualClock` that sent the task `n` frames can take it as quiet:
/// - `checked_at` moves only at the task's once-a-[`TICK`] check, so each clock step must reach
///   the next check; after a shorter step `checked_at` stays behind it however long the harness
///   waits.
/// - A snapshot whose `checked_at` is at or past the last step shows `frames_read == n`,
///   `jobs == 0`, `unsent_facts == 0`, `held_logs == 0` and `doubtful_legs == 0`, with
///   `fallback_due` and `backfill_due` both `None`. While either is set, the work it times is
///   still to come: step the clock to it and wait again. Unsent facts and legs in doubt are
///   tried again at each check: step to the next one. Held logs with no due time set wait for
///   later heads, a sweep or a live mark: logs behind a lapsed one wait for finality, a wallet
///   recovering from a gap for the sweep that delivers its blocks, and a wallet whose
///   subscription has a gap for its live mark.
/// - Only then does the engine's `facts_done >= facts_submitted` mean that the facts those
///   frames made are committed.
///
/// `frames_read` alone is not enough: a log read before its block's header is known leaves its
/// leg in `unsent_facts`, the header read in `jobs`, and after a failed read, the leg waits for
/// the next check with no job running; a log of a wallet whose backfill failed is held in
/// `held_logs` until the retry at `backfill_due` completes it; a replayed leg in doubt whose
/// check too few providers answered waits in `doubtful_legs` for the next check. Sweeps,
/// finality steps and the ledger's answers run on their own schedule and are not covered.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainStats {
    /// Blocks between the head and the chain cursor (or the earliest coverage before one).
    pub finality_lag_blocks: Option<u64>,
    /// What that lag means.
    pub finality: FinalityState,
    /// Whether the feed runs: false while no rule needs the chain.
    pub connected: bool,
    /// The newest head read from the feed.
    pub head: Option<BlockNumber>,
    /// Logs read from the feed.
    pub logs_read: u64,
    /// Probes, backfills, refetches and sweep phases running.
    pub jobs: usize,
    /// When the task last ran its once-a-second checks.
    pub checked_at: Option<UtcMillis>,
    /// The live log subscriptions wanted.
    pub subscriptions: usize,
    /// Logs a sweep found missing under a canonical hash, retracting nothing.
    pub sweep_missing_total: u64,
    /// Sweeps that found logs a live subscription missed.
    pub sweep_found_unseen_total: u64,
    /// S1 resubscribed after a silence while heads advanced.
    pub s1_resubscribes: u64,
    /// Subscriptions resubscribed after two sweeps in a row found logs they missed.
    pub unseen_resubscribes: u64,
    /// Subscriptions resubscribed after a provider refused them.
    pub refused_resubscribes: u64,
    /// Store writes and reads that failed and are tried again.
    pub store_errors: u64,
    /// Log keys the sequencer retains.
    pub retained_keys: usize,
    /// Blocks the sequencer remembers as seen, orphaned or given up.
    pub retained_markers: usize,
    /// Legs the aggregator keeps.
    pub retained_legs: usize,
    /// Blocks with pending logs or legs.
    pub pending_blocks: usize,
    /// Pending logs and legs.
    pub pending_facts: usize,
    /// Held logs the sequencer let lapse that are still owed to the ledger.
    pub lapsed_owed: usize,
    /// Leg updates and position facts waiting to be sent.
    pub unsent_facts: usize,
    /// Fill rows and retraction marks waiting to be stored.
    pub owed_fills: usize,
    /// Block headers remembered.
    pub block_times: usize,
    /// Wallets marked `Unknown(finality_stalled)` in this stall.
    pub stalled_wallets: usize,
    /// Position drafts of answers given up because a sweep showed another hash canonical at
    /// their block.
    pub orphaned_drafts: u64,
    /// Wallets whose released legs the pending cap dropped while their filter covered them, kept
    /// until finality passes those legs (see `Unsent::wallet_covered`).
    pub covered_dropped: usize,
    /// Heads and logs read from the feed (removals included), each counted once the task has
    /// handled it whole: what it released is queued, and sent if it could go, or else waits in
    /// `unsent_facts`. See the type's docs for when the task is quiet.
    pub frames_read: u64,
    /// When the task next closes the groups the sequencer's fallback expired: [`REFETCH_GRACE`]
    /// past the sequencer's next fallback, `None` while no group is open. A harness on a
    /// `ManualClock` advances to it to fire the fallback.
    pub fallback_due: Option<UtcMillis>,
    /// Items the task handed to the facts lane: facts, finality steps and cursor advances,
    /// each counted once the lane took it.
    pub facts_sent: u64,
    /// Logs the sequencer closed and has not released: behind an open group or a refetch of an
    /// earlier block, held back for a wallet paused while its backfill waits or runs, or behind a
    /// lapsed log until it settles or finality passes it.
    pub held_logs: usize,
    /// When the task next starts a backfill it holds back: a failed backfill's retry, or a new
    /// filter's once its subscription has waited [`LIVE_WAIT`] for its live mark. `None` while
    /// none waits. It starts at the first check at or past this time.
    pub backfill_due: Option<UtcMillis>,
    /// Replayed legs in doubt, held until the providers are asked for their block's logs: a
    /// check too few providers answered is asked again at the next check.
    pub doubtful_legs: usize,
}

/// One follow of a wallet: a new one each time its filter starts covering it again, so two
/// follows are told apart even when both start covering from one block, as while `finalized`
/// stands still.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Follow(u64);

/// Why the chain task ended.
#[derive(Debug, thiserror::Error)]
pub enum ChainError {
    /// The providers make no feed.
    #[error(transparent)]
    Feed(#[from] FeedError),
    /// The store failed: reading the cursor at start, or the revisions the engine recorded.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The engine stopped taking facts.
    #[error("the engine stopped")]
    EngineStopped,
}

/// The running chain task.
#[derive(Debug)]
pub struct ChainTask {
    /// Its health.
    pub health: watch::Receiver<ChainHealth>,
    /// Its counters and sizes.
    pub stats: watch::Receiver<ChainStats>,
    /// The task, which ends on stop or when the engine stops.
    pub task: JoinHandle<Result<(), ChainError>>,
    /// Where the reconciler asks for receipts.
    pub(crate) receipts: mpsc::Sender<ReceiptRequest>,
}

/// Starts the chain task.
pub fn spawn<S>(deps: ChainDeps<S>, stop: StopSignal) -> ChainTask
where
    S: ChainStore + SourceCursors + SeenFacts + 'static,
{
    let (health_tx, health) = watch::channel(ChainHealth::default());
    let (stats_tx, stats) = watch::channel(ChainStats::default());
    let (receipts, asked) = mpsc::channel(RECEIPT_REQUESTS);
    let chain = Chain::new(deps, health_tx, stats_tx, asked);
    ChainTask {
        health,
        stats,
        task: tokio::spawn(chain.run(stop)),
        receipts,
    }
}

/// A job's result.
enum Done {
    Probe(Result<(ChainBlock, ChainBlock), FetchError>),
    Backfill(Box<Backfill>, Result<BackfillLogs, FetchError>),
    Refetch(
        Refetch,
        Result<(ProviderName, Vec<(Subscription, RawLog)>), FetchError>,
    ),
    Swept(Result<Found, FetchError>),
    Checked(Result<Checked, FetchError>),
    Headers(Result<(ProviderName, Vec<ChainBlock>), FetchError>),
    CrossChecked(
        FactKey,
        Subscription,
        Vec<(ProviderName, Result<Vec<RawLog>, RpcError>)>,
    ),
    Ledger(LedgerRequestId, Result<LedgerRead, LedgerFailure>),
    Receipt(
        oneshot::Sender<ReceiptReply>,
        Result<(ProviderName, Option<Receipt>), FetchError>,
    ),
}

/// What a ledger request's job read. The task decodes a receipt's logs.
enum LedgerRead {
    Ready(LedgerAnswer),
    Receipt(ProviderName, Option<Receipt>),
}

/// What woke the task.
enum Wake {
    Stop,
    Job(Result<(Id, Done), JoinError>),
    Feed(FeedEvent),
    Fallback,
    Interest(bool),
    Receipt(Option<ReceiptRequest>),
    Tick,
}

/// A backfill to dispatch, built afresh from the head and cursor each time it is tried.
#[derive(Clone, Debug)]
struct Request {
    owing: Owing,
    /// A gap's first block; `None` from the coverage start.
    from: Option<BlockNumber>,
    wallets: Vec<Wallet>,
    tries: u32,
}

/// What made a batch of facts, which says whether the pending cap may drop it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Made {
    /// Logs the sequencer released: once it has forgotten their block, the sweep hands the block
    /// again as late logs, so what the cap drops comes back.
    Released,
    /// Late logs: nothing makes them again. The batch holds finality below it, so the sweep range
    /// bounds it.
    Swept,
    /// What the ledger made from an answer, from recorded positions or from its own reads:
    /// nothing makes it again either. The ledger bounds how long it holds its blocks.
    Answered,
}

/// Facts made but not sent yet. A batch waits for the block headers of its legs and position
/// drafts, so their `occurred_at` is their own block's time, never an estimate: the engine
/// records, and does not deliver, a fact from before a rule version's activation, comparing the
/// two exactly.
#[derive(Debug)]
struct Unsent {
    made: Made,
    updates: Vec<LegUpdate>,
    /// Position facts, sent after the legs.
    positions: Vec<PositionFact>,
    /// Facts at or below this block are final: the range a sweep applies, or the cursor.
    final_through: Option<BlockNumber>,
    /// The blocks and hashes of its legs that their round's numbered headers showed at or below
    /// `finalized`: those legs are final also past `final_through`.
    checked: BTreeSet<(BlockNumber, BlockHash)>,
    /// Made by a sweep, whose retractions are final.
    in_sweep: bool,
    /// Block times already known for it, by block and hash, such as the headers its sweep read.
    times: BTreeMap<(BlockNumber, BlockHash), UtcMillis>,
    /// The lowest and the highest block of the logs that made it and of its position facts,
    /// whatever it holds: legs, retractions or positions. Finality stays below the lowest while
    /// it waits, and the pending cap drops it, when released logs made it, once the highest is
    /// below the cap.
    blocks: Option<(BlockNumber, BlockNumber)>,
    /// Put back as its recorded revisions could not be read, or late logs made it and it waited,
    /// itself or behind another batch, for headers or revisions: S1's cap is judged again at the
    /// head before it goes, so a late leg the cap passed meanwhile is not sent.
    waited: bool,
    /// The answers to receipt requests that wait for it to be sent (see [`ReceiptReply::Found`]).
    /// Dropped with it unsent, they reach the asker as [`ReceiptReply::Failed`].
    acks: Vec<(oneshot::Sender<ReceiptReply>, ReceiptReply)>,
    /// Late legs no running filter covers any more that go only as what the engine holds of
    /// them, unchanged: set as the batch goes (see [`Chain::send_unsent`]).
    unchanged_only: HashSet<FactKey>,
    /// Released legs a followed wallet's filter covered when they were released, with that
    /// follow (see [`Follow`]): never S1's alone, so S1's cap never passes them, even once
    /// the wallet is unfollowed. Late legs the pending cap dropped from such a batch keep it
    /// (`Chain::covered_dropped`).
    wallet_covered: HashMap<FactKey, Follow>,
}

impl Unsent {
    /// Whether a leg or a position draft of it is at `header`.
    fn has_leg_at(&self, header: &ChainBlock) -> bool {
        let leg = self.updates.iter().any(|update| match update {
            LegUpdate::Revised { leg, .. } => {
                leg.block == header.number && leg.block_hash == Some(header.hash)
            }
            LegUpdate::Retracted { .. } | LegUpdate::Invalid { .. } => false,
        });
        leg || self
            .drafts()
            .any(|draft| draft.change.block == header.number && draft.block_hash == header.hash)
    }

    /// The blocks of its legs and position drafts, each with the hash it is at: a block's time
    /// is its own fork's.
    fn leg_blocks(&self) -> BTreeSet<(BlockNumber, BlockHash)> {
        self.updates
            .iter()
            .filter_map(|update| match update {
                LegUpdate::Revised { leg, .. } => Some((leg.block, leg.block_hash?)),
                LegUpdate::Retracted { .. } | LegUpdate::Invalid { .. } => None,
            })
            .chain(
                self.drafts()
                    .map(|draft| (draft.change.block, draft.block_hash)),
            )
            .collect()
    }

    fn drafts(&self) -> impl Iterator<Item = &PositionDraft> {
        self.positions.iter().filter_map(|fact| match fact {
            PositionFact::Changed(draft) => Some(draft),
            PositionFact::Retracted { .. } | PositionFact::Ready(_) => None,
        })
    }
}

/// A position change sent pending, until the finality step past its block.
#[derive(Debug)]
struct PendingPosition {
    block: BlockNumber,
    hash: BlockHash,
    envelope: Envelope,
    /// What made its batch: the pending cap forgets it only when released logs did, since the
    /// sweep hands those logs on again as late ones.
    made: Made,
}

/// What the engine recorded of a leg this run has not built yet: its block hash, content hash
/// and revision.
#[derive(Clone, Debug)]
struct Recorded {
    hash: BlockHash,
    content: ContentHash,
    revision: u16,
}

/// A leg in doubt is compared whole when it has more fills than this; up to it, every part of
/// its fills is too, to tell a replay that adds fills from one that lacks some.
const DOUBT_PARTS_UP_TO: usize = 10;

/// A replayed leg whose content differs from what the engine recorded of it at the same block
/// hash: a provider may have left one of its fills out. It is held, and finality below it,
/// until the providers were asked for the leg's logs in that block, so an incomplete replay
/// never replaces the complete leg. It is given up, keeping the recorded leg, once no filter
/// carries the leg or the head is [`PENDING_CAP_BLOCKS`] past where it was when the leg went in
/// doubt: a provider staying down never holds finality longer than the pending cap does.
#[derive(Debug)]
struct Doubt {
    block: BlockNumber,
    hash: BlockHash,
    /// The head when the leg went in doubt.
    since: BlockNumber,
    /// The newest envelope of the leg, not sent yet.
    envelope: Envelope,
    recorded: Recorded,
    checking: bool,
}

impl Doubt {
    /// What to send of the leg, given every fill of it the providers returned in its block: at
    /// the recorded revision when they make the recorded leg, at the next one when a part of
    /// them does (the replay adds fills), and nothing otherwise: the recorded leg may have a fill
    /// they all left out, so it is kept.
    fn resolve(&self, fills: &[SequencedLog]) -> Option<Envelope> {
        let all = self.envelope_of(fills, self.recorded.revision)?;
        if content_hash(&all).as_ref() == Some(&self.recorded.content) {
            return Some(all);
        }
        if fills.len() > DOUBT_PARTS_UP_TO {
            return None;
        }
        let whole = (1_u32 << fills.len()).saturating_sub(1);
        let recorded_part = (1..whole).any(|mask| {
            let part: Vec<SequencedLog> = fills
                .iter()
                .enumerate()
                .filter(|(index, _)| mask & (1_u32 << index) != 0)
                .map(|(_, fill)| fill.clone())
                .collect();
            self.envelope_of(&part, 0)
                .and_then(|envelope| content_hash(&envelope))
                .as_ref()
                == Some(&self.recorded.content)
        });
        recorded_part.then(|| Envelope {
            revision: self.recorded.revision.saturating_add(1),
            ..all
        })
    }

    /// The held envelope with the leg `fills` make, at `revision`.
    fn envelope_of(&self, fills: &[SequencedLog], revision: u16) -> Option<Envelope> {
        let EventKind::TradeLeg(held) = &self.envelope.kind else {
            return None;
        };
        let released: Vec<Release> = fills.iter().cloned().map(Release::Log).collect();
        let leg = LegAggregator::new()
            .apply(&released)
            .into_iter()
            .rev()
            .find_map(|update| match update {
                LegUpdate::Revised { leg, .. }
                    if leg.fact_key(ChainId::POLYGON) == self.envelope.fact_key =>
                {
                    Some(*leg)
                }
                LegUpdate::Revised { .. }
                | LegUpdate::Retracted { .. }
                | LegUpdate::Invalid { .. } => None,
            })?;
        Some(Envelope {
            revision,
            kind: EventKind::TradeLeg(TradeLeg {
                market: held.market.clone(),
                ..leg
            }),
            ..self.envelope.clone()
        })
    }
}

/// A started filter waiting for its subscriptions' live marks before its backfill.
#[derive(Debug)]
struct Awaiting {
    filter: ChainFilter,
    carried: BTreeSet<Carried>,
    since: UtcMillis,
}

/// A feed gap waiting for its subscription's live mark.
#[derive(Debug)]
struct OpenGap {
    from: Option<BlockNumber>,
    wallets: Vec<Wallet>,
}

/// S1 was not read live, from a resume from stored coverage or a feed gap, and no sweep has
/// judged all of it since.
#[derive(Clone, Copy, Debug)]
struct Missed {
    /// The first block it may have missed; `None`: its coverage start.
    from: Option<BlockNumber>,
}

/// A sweep out in its first phase.
#[derive(Debug, Default)]
struct Flight {
    /// The filters running when it was planned.
    started: BTreeSet<ChainFilter>,
    /// Blocks seen removed live meanwhile.
    removed: BTreeMap<BlockHash, BlockNumber>,
    /// It reads the head only because the sockets' head is stale: the head is taken past theirs
    /// as for any read (see [`Chain::swept`]), but finality lag keeps counting from `finalized`,
    /// as while no sweep reads the head (`Chain::swept_head`).
    stale_read: bool,
}

/// A swept range in its second phase.
#[derive(Debug)]
struct Round {
    provider: ProviderName,
    from: BlockNumber,
    to: ChainBlock,
    finalized: BlockNumber,
    flight: Flight,
    evidence: Evidence,
    lacking: Vec<Lacking>,
    resolutions: Vec<DecodedLog>,
    /// Logs the sequencer had forgotten, handed on once the headers of their blocks are read.
    late: Vec<DecodedLog>,
    /// Swept logs of a block whose hash a removal orphaned, the removed ones and the others the
    /// sequencer drops with them: included again once their block's checked header shows their
    /// hash.
    reinclude: Vec<(Subscription, DecodedLog)>,
    /// The first block whose logs were dropped as removed during the first phase.
    dropped: Option<BlockNumber>,
    /// The position changes `seen_facts` holds in the range, not retracted.
    positions: Vec<RecordedPosition>,
    /// Through where what S1 missed is judged once the round delivered it: the sweep fetched it
    /// within an hour of the head it read, or its cap left it out.
    trades_through: Option<BlockNumber>,
    /// The legs among `lacking` the engine recorded that S1's cap passed since (see
    /// [`Chain::cap_passed`]): no running filter covers them, yet their alert is out, so they are
    /// confirmed final from another provider's answer at their checked hash, or retracted.
    confirm: HashSet<FactKey>,
    /// The lowest block of a leg in `confirm` whose header showed its hash but whose logs no
    /// other provider answered with it: the step stays below it, so a later round asks again.
    /// The hold lasts while `seen_facts` keeps the leg's row, which the pruner deletes once it
    /// is two hours old, every ten minutes: within about 2 h 10 min of the live alert the leg
    /// lacks nothing, and stays pending as in [`Chain::lacking`]'s two-hour case.
    unconfirmed: Option<BlockNumber>,
}

/// What judging S1's cap left a sweep to do.
#[derive(Clone, Copy, Debug)]
enum TradesJudging {
    /// Go on; what S1 missed is judged through the block given once the round delivered it.
    Go(Option<BlockNumber>),
    /// Drop the range: it is swept again.
    Drop,
}

#[derive(Debug)]
enum SweepPhase {
    Idle { next_at: UtcMillis },
    Fetching(Flight),
    Checking(Box<Round>),
}

#[derive(Debug, Default)]
struct Counters {
    sweep_missing_total: u64,
    sweep_found_unseen_total: u64,
    s1_resubscribes: u64,
    unseen_resubscribes: u64,
    refused_resubscribes: u64,
    store_errors: u64,
    orphaned_drafts: u64,
}

struct Chain<S> {
    clock: Arc<dyn Clock>,
    providers: Vec<Arc<Provider>>,
    registry: ContractRegistry,
    filters: Filters,
    /// Shared with the checks' jobs, which decode what they ask for by hash.
    decoder: Arc<Decoder>,
    resolver: Arc<dyn MarketResolver>,
    facts: Arc<dyn FactSink>,
    store: Arc<S>,
    interest: watch::Receiver<Arc<SourceInterest>>,
    interest_closed: bool,
    receipts: mpsc::Receiver<ReceiptRequest>,
    receipts_closed: bool,
    ledger: Box<dyn WalletLedger>,
    resolutions: Option<broadcast::Sender<ChainResolution>>,
    feed_capacity: NonZeroUsize,
    health: watch::Sender<ChainHealth>,
    stats: watch::Sender<ChainStats>,

    feed: Option<Feed>,
    status: Option<watch::Receiver<FeedStatus>>,
    jobs: JoinSet<Done>,
    sweep_job: Option<Id>,
    probe_job: Option<Id>,
    header_job: Option<Id>,
    /// The ledger's requests out, by job.
    ledger_jobs: HashMap<Id, LedgerRequestId>,
    /// The provider that served the last headers read for facts: the next read asks it first.
    headers_from: Option<ProviderName>,

    parts: ChainParts,
    coverage: Coverage,
    /// Wanted filters whose stored coverage is still to be read.
    unread: BTreeSet<ChainFilter>,
    adding: BTreeSet<ChainFilter>,
    /// Stopped filters whose stored coverage is still to be deleted.
    stale: BTreeSet<ChainFilter>,
    probe_at: UtcMillis,
    chunks: WalletChunks,
    subscribed: BTreeMap<Carried, LogFilter>,
    /// The first block each subscription delivered live from, once the head after its live mark
    /// is known.
    live_from: BTreeMap<Carried, Option<BlockNumber>>,
    awaiting: Vec<Awaiting>,
    /// Wallets kept paused after a backfill, one pause each, until a sweep has delivered every
    /// block through the one given: those below a clamped backfill's range, or a given-up one's
    /// whole range. Their logs then go out in block order with the sweeps' older ones.
    recovering: Vec<(Wallet, BlockNumber)>,
    gaps: BTreeMap<Carried, OpenGap>,
    retries: Vec<(UtcMillis, Request)>,
    refused_at: BTreeMap<SubscriptionId, UtcMillis>,

    sequencer: Sequencer,
    legs: LegAggregator,
    /// Where the revisions of legs the engine had recorded before this aggregator first built
    /// them start, with the leg's block: a fresh aggregator (a restart, a late leg) counts from
    /// 0, and the engine rejects a revision below the one it recorded.
    bases: HashMap<FactKey, (BlockNumber, u16)>,
    pending: Pending,
    times: BlockTimes,
    cursor: Option<ChainBlock>,
    head: Option<ChainBlock>,
    /// The newest head a socket brought, with when it arrived: the head the health shows, since
    /// staleness is measured on the sockets' receipt time. A head a sweep read over HTTPS is not
    /// one, though it may be `head`.
    socket_head: Option<(ChainBlock, UtcMillis)>,
    /// The newest head a sweep read over HTTPS to judge S1's cap on: finality lag counts from it
    /// too, since the sockets' head may be stale. A read made only because they are stale is not
    /// one (`Flight::stale_read`).
    swept_head: Option<BlockNumber>,
    /// The newest head a sweep read over HTTPS only because the sockets' head is stale: S1's caps
    /// and the sweeps' order judge against it (`Chain::newest_head`), while finality lag keeps
    /// counting from `finalized` (`Chain::lag`), and the pending cap from the head taken.
    stale_head: Option<BlockNumber>,
    finalized: Option<BlockNumber>,
    last_trade_log_at: Option<UtcMillis>,
    sweep: SweepPhase,
    /// Facts waiting for their block times, in the order they were made.
    unsent: VecDeque<Unsent>,
    /// Fill rows, current or retracted, the store has not taken yet, in the order they were made,
    /// one per leg and block hash. Finality stays below their blocks until it has. The pending
    /// cap never drops them: their legs went out, and a provider may leave a log out of every
    /// later answer under its block's own hash, so nothing would make the row again. A crash
    /// loses them, and the replay or the sweep makes them again.
    fills_owed: Vec<StoredFill>,
    /// What the engine recorded of the legs first built here since their last batch: the
    /// block hash and content hash of each.
    recorded: HashMap<FactKey, Recorded>,
    doubtful: BTreeMap<FactKey, Doubt>,
    /// The newest pending envelope of each position change sent: the finality step past its
    /// block confirms it final when its hash is canonical there.
    positions_pending: HashMap<FactKey, PendingPosition>,
    /// Facts released at or below this block are final: the range a sweep is applying.
    final_through: Option<BlockNumber>,
    /// While a round hands its logs on: the blocks and hashes its numbered headers showed at or
    /// below `finalized`. A leg at one of them, as one S1's window fetched past the range, is
    /// final; every other fact only up to `final_through`.
    checked_blocks: BTreeSet<(BlockNumber, BlockHash)>,
    /// While a round hands its logs on: the legs it confirms though S1's cap passed them
    /// (`Round::confirm`).
    confirming: HashSet<FactKey>,
    /// The lowest block of a leg owed a confirmation (`Round::confirm`) that no round finished
    /// since got: one whose check is out or failed, or that could not get it
    /// (`Round::unconfirmed`). Later rounds read seen facts from there, also while no step went
    /// out yet, as the cap moved the range past it.
    owed_from: Option<BlockNumber>,
    /// Late logs handed on already, by key with their block, until finality passes it: a log
    /// two subscriptions matched, or a range swept again, is handed on once. A receipt the
    /// reconciler asked for hands its fills on again all the same (see [`Chain::receipt_read`]).
    late_handed: HashMap<LogKey, BlockNumber>,
    /// Logs no socket brought, by key with their block, that a checked header included again
    /// by taking one as live (see [`Chain::reinclude`]): each still goes as delayed once the
    /// sequencer releases it.
    found_unseen: HashMap<LogKey, BlockNumber>,
    silence: SilenceWatch,
    unseen: UnseenWatch,
    stalled: BTreeSet<Wallet>,
    /// What S1 missed live and no sweep judged yet: each sweep that succeeds caps it at an hour
    /// below the head it read, if it missed more, and delivers what the cap keeps of it, also
    /// past the other filters' range. Kept while its feed gap is open, which may go on missing
    /// logs, such as through an outage the gap absorbs, and until it is judged up to where S1 is
    /// live again.
    trades_missed: Option<Missed>,
    /// Through where what S1 missed is judged: the last block of it a round delivered, fetched
    /// within an hour of the head its sweep read, the cap leaving out what was older. Never a
    /// head a sweep only read, nor one a cap was judged at: S1 above what was delivered would
    /// otherwise go out more than an hour late once finality is held. A later gap from further
    /// back, such as one a provider opens before its first head after an outage, is not capped
    /// again.
    trades_judged: Option<BlockNumber>,
    /// The lowest and the highest block of S1 legs released live that the pending cap dropped
    /// unsent, until finality passes the highest: S1 missed them after all. The sweeps hand them
    /// on late; once the lowest is over an hour below the head, a sweep judges S1's cap for them
    /// as for any S1 missed live (`Chain::judge_dropped`), so none goes out over an hour below the
    /// head and none is fetched below the cap.
    trades_dropped: Option<(BlockNumber, BlockNumber)>,
    /// By wallet and the follow its filter covered them in, the lowest and the highest block
    /// of its released taker legs in S1's coverage that filter covered (`Unsent::wallet_covered`)
    /// and the pending cap dropped unsent, until finality passes the highest: one entry each time
    /// the wallet was followed, however long finality stalls, so a stretch where it was not
    /// followed lies in none. The sweeps hand them on late, through the wallet's filter where it
    /// covers them now, otherwise a fetch of its fills that S1's cap does not move
    /// (`SweepPlan::covered`); S1's hour caps no leg of the wallet in an entry's range. They are
    /// not among `trades_dropped`.
    covered_dropped: HashMap<(Wallet, Follow), (BlockNumber, BlockNumber)>,
    /// Each followed wallet's current follow (see [`Follow`]).
    follows: HashMap<Wallet, Follow>,
    /// The follow given out next.
    next_follow: Follow,
    counters: Counters,
    logs_read: u64,
    /// See [`ChainStats::frames_read`].
    frames_read: u64,
    /// See [`ChainStats::facts_sent`].
    facts_sent: u64,
    checked_at: Option<UtcMillis>,
}

impl<S> Chain<S>
where
    S: ChainStore + SourceCursors + SeenFacts + 'static,
{
    fn new(
        deps: ChainDeps<S>,
        health: watch::Sender<ChainHealth>,
        stats: watch::Sender<ChainStats>,
        receipts: mpsc::Receiver<ReceiptRequest>,
    ) -> Self {
        let now = deps.clock.now();
        Self {
            sequencer: Sequencer::new(Arc::clone(&deps.clock), &deps.registry),
            filters: Filters::new(&deps.registry),
            decoder: Arc::new(Decoder::new(deps.registry.clone())),
            registry: deps.registry,
            clock: deps.clock,
            providers: deps.providers,
            resolver: deps.resolver,
            facts: deps.facts,
            store: deps.store,
            interest: deps.interest,
            interest_closed: false,
            receipts,
            receipts_closed: false,
            ledger: deps.ledger,
            resolutions: deps.resolutions,
            feed_capacity: deps.feed_capacity,
            health,
            stats,
            feed: None,
            status: None,
            jobs: JoinSet::new(),
            sweep_job: None,
            probe_job: None,
            header_job: None,
            ledger_jobs: HashMap::new(),
            headers_from: None,
            parts: ChainParts::default(),
            coverage: Coverage::new(),
            unread: BTreeSet::new(),
            adding: BTreeSet::new(),
            stale: BTreeSet::new(),
            probe_at: now,
            chunks: WalletChunks::new(),
            subscribed: BTreeMap::new(),
            live_from: BTreeMap::new(),
            awaiting: Vec::new(),
            recovering: Vec::new(),
            gaps: BTreeMap::new(),
            retries: Vec::new(),
            refused_at: BTreeMap::new(),
            legs: LegAggregator::new(),
            bases: HashMap::new(),
            pending: Pending::new(),
            times: BlockTimes::new(),
            cursor: None,
            head: None,
            socket_head: None,
            swept_head: None,
            stale_head: None,
            finalized: None,
            last_trade_log_at: None,
            sweep: SweepPhase::Idle { next_at: now },
            unsent: VecDeque::new(),
            fills_owed: Vec::new(),
            recorded: HashMap::new(),
            doubtful: BTreeMap::new(),
            positions_pending: HashMap::new(),
            final_through: None,
            checked_blocks: BTreeSet::new(),
            confirming: HashSet::new(),
            owed_from: None,
            late_handed: HashMap::new(),
            found_unseen: HashMap::new(),
            silence: SilenceWatch::new(now),
            unseen: UnseenWatch::new(),
            stalled: BTreeSet::new(),
            trades_missed: None,
            trades_dropped: None,
            covered_dropped: HashMap::new(),
            follows: HashMap::new(),
            next_follow: Follow(0),
            trades_judged: None,
            counters: Counters::default(),
            logs_read: 0,
            frames_read: 0,
            facts_sent: 0,
            checked_at: None,
        }
    }

    async fn run(mut self, stop: StopSignal) -> Result<(), ChainError> {
        self.cursor = self.store.chain_cursor().await?;
        self.floor_at_cursor();
        self.apply_interest().await?;
        let mut tick_at = self.clock.now();
        loop {
            let fallback: Sleep = match self.fallback_due() {
                Some(at) => self.clock.sleep_until(at),
                None => Box::pin(std::future::pending()),
            };
            let tick = self.clock.sleep_until(tick_at);
            let stopped = stop.stopped();
            let feed = self.feed.as_ref();
            let next_event = async move {
                match feed {
                    Some(feed) => feed.next().await,
                    None => std::future::pending().await,
                }
            };
            let interest_open = !self.interest_closed;
            let receipts_open = !self.receipts_closed;
            let wake = tokio::select! {
                () = stopped => Wake::Stop,
                Some(done) = self.jobs.join_next_with_id(), if !self.jobs.is_empty() => Wake::Job(done),
                event = next_event => Wake::Feed(event),
                () = fallback => Wake::Fallback,
                changed = self.interest.changed(), if interest_open => Wake::Interest(changed.is_ok()),
                asked = self.receipts.recv(), if receipts_open => Wake::Receipt(asked),
                () = tick => Wake::Tick,
            };
            match wake {
                Wake::Stop => return Ok(()),
                Wake::Job(Ok((id, done))) => self.done(id, done).await?,
                Wake::Job(Err(error)) => self.job_failed(&error).await?,
                Wake::Feed(event) => self.on_feed(event).await?,
                Wake::Fallback => {
                    let refetches = self.sequencer.close_expired();
                    self.release().await?;
                    for refetch in refetches {
                        self.spawn_refetch(refetch);
                    }
                    self.release().await?;
                }
                Wake::Interest(true) => self.apply_interest().await?,
                Wake::Interest(false) => self.interest_closed = true,
                Wake::Receipt(Some(asked)) => self.spawn_receipt(asked),
                Wake::Receipt(None) => self.receipts_closed = true,
                Wake::Tick => {
                    let now = self.clock.now();
                    tick_at = tick_at.saturating_add(TICK).max(now.saturating_add(TICK));
                    self.tick(now).await?;
                    self.checked_at = Some(now);
                }
            }
            // A wallet resumed with nothing to fetch, or a filter stopped, lets the sequencer
            // release held logs outside any frame: they go out now, not with the next frame.
            self.release().await?;
            self.publish();
        }
    }

    // --- interest and subscriptions ---

    async fn apply_interest(&mut self) -> Result<(), ChainError> {
        let interest = Arc::clone(&*self.interest.borrow_and_update());
        let parts = ChainParts::of(&interest);
        if parts.is_idle() {
            self.go_idle().await;
            self.parts = parts;
            return Ok(());
        }
        if self.feed.is_none() {
            let feed = Feed::spawn(
                Arc::clone(&self.clock),
                self.providers.clone(),
                self.feed_capacity,
            )?;
            self.status = Some(feed.status());
            self.feed = Some(feed);
        }
        let wanted = parts.filters();
        self.parts = parts;
        let removed: Vec<ChainFilter> = self
            .coverage
            .filters()
            .filter(|filter| !wanted.contains(filter))
            .collect();
        self.stop_filters(&removed).await;
        self.adding.retain(|filter| wanted.contains(filter));
        self.unread.retain(|filter| wanted.contains(filter));
        let new: Vec<ChainFilter> = wanted
            .iter()
            .filter(|filter| {
                self.coverage.get(**filter).is_none()
                    && !self.adding.contains(filter)
                    && !self.unread.contains(filter)
            })
            .copied()
            .collect();
        for filter in new {
            // A filter stopped here whose stored coverage is not deleted yet starts afresh; the
            // coverage it is started with replaces the stale one.
            if self.stale.remove(&filter) {
                self.adding.insert(filter);
            } else {
                self.unread.insert(filter);
            }
        }
        let resumed = self.read_coverage().await;
        self.resubscribe();
        self.started(resumed);
        self.spawn_probe();
        Ok(())
    }

    /// Reads the stored coverage of the filters waiting for it: a stored one resumes, one with
    /// none starts at the head. A failed read leaves them waiting for the next tick: an error is
    /// not "no coverage", and a filter started at the head would skip what its stored coverage
    /// still owes. Returns the resumed filters.
    async fn read_coverage(&mut self) -> Vec<ChainFilter> {
        if self.unread.is_empty() {
            return Vec::new();
        }
        let keys: Vec<CursorKey> = self
            .unread
            .iter()
            .map(|filter| CursorKey::CoveredFrom(*filter))
            .collect();
        let stored = match self.store.source_cursors(&keys).await {
            Ok(cursors) => Coverage::stored(&cursors),
            Err(error) => {
                warn!(%error, "stored chain coverage could not be read; it is read again");
                self.store_failed();
                return Vec::new();
            }
        };
        let mut resumed = Vec::new();
        for filter in std::mem::take(&mut self.unread) {
            match stored.get(&filter) {
                Some(from) => {
                    self.cover(filter, *from);
                    if filter == ChainFilter::Trades {
                        self.note_trades_missed(None);
                    }
                    resumed.push(filter);
                }
                None => {
                    self.adding.insert(filter);
                }
            }
        }
        resumed
    }

    /// Deletes the stored coverage of stopped filters. A failed delete is tried again at the
    /// next tick: a filter followed again later must never resume from coverage with a hole.
    async fn delete_coverage(&mut self) {
        if self.stale.is_empty() {
            return;
        }
        let keys = self
            .stale
            .iter()
            .map(|filter| CursorKey::CoveredFrom(*filter))
            .collect();
        match self.store.delete_source_cursors(keys).await {
            Ok(_) => self.stale.clear(),
            Err(error) => {
                warn!(%error, "stopped chain filters' coverage could not be deleted; it is tried again");
                self.store_failed();
            }
        }
    }

    fn store_failed(&mut self) {
        self.counters.store_errors = self.counters.store_errors.saturating_add(1);
    }

    /// Covers `filter` from `from` in memory; its coverage is already stored.
    fn cover(&mut self, filter: ChainFilter, from: BlockNumber) {
        self.coverage.set(filter, from);
        if let ChainFilter::Wallet(wallet) = filter {
            self.ledger.covered(wallet, from);
        }
    }

    /// Stops `filters` and forgets their stored coverage, so a later start begins afresh.
    async fn stop_filters(&mut self, filters: &[ChainFilter]) {
        if filters.is_empty() {
            return;
        }
        for filter in filters {
            self.coverage.remove(*filter);
            if let ChainFilter::Wallet(wallet) = filter {
                self.ledger.dropped(*wallet);
                self.follows.remove(wallet);
            }
        }
        let stopped: Vec<Awaiting> = self
            .awaiting
            .extract_if(.., |waiting| filters.contains(&waiting.filter))
            .collect();
        for waiting in stopped {
            if let ChainFilter::Wallet(wallet) = waiting.filter {
                self.sequencer.resume_wallet(wallet);
            }
        }
        let recovering: Vec<(Wallet, BlockNumber)> = self
            .recovering
            .extract_if(.., |(wallet, _)| {
                filters.contains(&ChainFilter::Wallet(*wallet))
            })
            .collect();
        for (wallet, _) in recovering {
            self.sequencer.resume_wallet(wallet);
        }
        self.stale.extend(filters.iter().copied());
        self.delete_coverage().await;
    }

    /// Closes the feed and forgets every filter: no rule needs the chain.
    async fn go_idle(&mut self) {
        let running: Vec<ChainFilter> = self.coverage.filters().collect();
        if self.feed.is_none() && running.is_empty() && self.adding.is_empty() {
            return;
        }
        self.stop_filters(&running).await;
        let now = self.clock.now();
        self.unread.clear();
        self.feed = None;
        self.status = None;
        // The sockets' last head says nothing about a later run: kept, it would show renewed
        // demand as stale from the start, and start a failover episode before any socket could
        // bring a head.
        self.socket_head = None;
        self.jobs = JoinSet::new();
        self.sweep_job = None;
        self.probe_job = None;
        self.header_job = None;
        self.ledger_jobs.clear();
        self.adding.clear();
        self.chunks.clear();
        self.subscribed.clear();
        self.live_from.clear();
        self.awaiting.clear();
        self.recovering.clear();
        self.gaps.clear();
        self.retries.clear();
        self.refused_at.clear();
        self.sequencer = Sequencer::new(Arc::clone(&self.clock), &self.registry);
        self.floor_at_cursor();
        self.legs = LegAggregator::new();
        self.bases.clear();
        self.pending.clear();
        self.sweep = SweepPhase::Idle { next_at: now };
        self.unsent.clear();
        self.recorded.clear();
        self.doubtful.clear();
        self.positions_pending.clear();
        self.final_through = None;
        self.checked_blocks.clear();
        self.late_handed.clear();
        self.found_unseen.clear();
        self.trades_dropped = None;
        self.covered_dropped.clear();
        self.unseen = UnseenWatch::new();
        self.stalled.clear();
    }

    /// Puts a new sequencer's late floor above the durable cursor. A log at or below it is final
    /// and was handed on, before a restart or before the chain went idle: it arrives late, as it
    /// would have had the sequencer stayed, and a removal of it retracts nothing.
    fn floor_at_cursor(&mut self) {
        if let Some(cursor) = self.cursor {
            self.sequencer.prune_through(cursor.number);
        }
    }

    /// Asks the providers for the head and `finalized`, to start the filters being added.
    fn spawn_probe(&mut self) {
        if self.adding.is_empty() || self.probe_job.is_some() || self.clock.now() < self.probe_at {
            return;
        }
        let providers = self.providers.clone();
        let handle = self.jobs.spawn(async move {
            let probed = on_first(&providers, |provider| async move {
                let head = provider
                    .block(BlockTag::Latest)
                    .await?
                    .ok_or(FetchError::NoBlock(BlockTag::Latest))?;
                let finalized = provider
                    .block(BlockTag::Finalized)
                    .await?
                    .ok_or(FetchError::NoBlock(BlockTag::Finalized))?;
                Ok((head, finalized))
            })
            .await;
            Done::Probe(probed.map(|(_, blocks)| blocks))
        });
        self.probe_job = Some(handle.id());
    }

    /// Starts the filters being added: S1 and S4 at the head, a wallet after `finalized`; their
    /// coverage is stored before they are subscribed.
    async fn probed(&mut self, probed: Result<(ChainBlock, ChainBlock), FetchError>) {
        let now = self.clock.now();
        let (head, finalized) = match probed {
            Ok(blocks) => blocks,
            Err(error) => {
                warn!(%error, "the chain head could not be read to start a filter");
                self.probe_at = now.saturating_add(PROBE_RETRY);
                return;
            }
        };
        self.times.record(head);
        self.times.record(finalized);
        self.note_finalized(finalized.number);
        let cursor = self.cursor.map(|cursor| cursor.number);
        let wanted = self.parts.filters();
        let mut starts = Vec::new();
        let mut gaps = Vec::new();
        for filter in std::mem::take(&mut self.adding) {
            if !wanted.contains(&filter) {
                continue;
            }
            let start = match filter {
                ChainFilter::Trades | ChainFilter::Resolutions => head.number,
                ChainFilter::Wallet(_) => next(finalized.number),
            };
            let from = cursor.map_or(start, |cursor| start.max(next(cursor)));
            if !matches!(filter, ChainFilter::Wallet(_))
                && let Some((first, last)) = idle_gap(cursor, from)
            {
                gaps.push(Gap {
                    filter,
                    from: first,
                    through: last,
                    reason: GapReason::IdleStart,
                    recorded_at: now,
                });
            }
            starts.push((filter, from));
        }
        if starts.is_empty() {
            return;
        }
        // The gap goes first: a crash before the coverage leaves the filter to start again,
        // recording another gap, but never covered with its gap unrecorded.
        for gap in gaps {
            if let Err(error) = self.store.record_gap(gap).await {
                warn!(%error, "an idle start's gap could not be recorded; the filters start later");
                self.store_failed();
                self.adding.extend(starts.iter().map(|(filter, _)| *filter));
                self.probe_at = now.saturating_add(PROBE_RETRY);
                return;
            }
        }
        if let Err(error) = self.store.set_coverage(starts.clone()).await {
            warn!(%error, "chain coverage could not be stored; the filters start later");
            self.store_failed();
            self.adding.extend(starts.iter().map(|(filter, _)| *filter));
            self.probe_at = now.saturating_add(PROBE_RETRY);
            return;
        }
        for (filter, from) in &starts {
            self.cover(*filter, *from);
        }
        self.resubscribe();
        self.started(starts.into_iter().map(|(filter, _)| filter).collect());
    }

    /// Subscribes what the covered filters need and unsubscribes the rest.
    fn resubscribe(&mut self) {
        let wallets: BTreeSet<Wallet> = self
            .parts
            .wallets
            .iter()
            .filter(|wallet| self.coverage.get(ChainFilter::Wallet(**wallet)).is_some())
            .copied()
            .collect();
        self.chunks.set(&wallets);
        let covered = ChainParts {
            trades: self.parts.trades && self.coverage.get(ChainFilter::Trades).is_some(),
            // S4 has no live subscription: resolutions are published only once final, so the
            // sweep that reads them by range as finality advances is all they need, and a live
            // log would only wait for that sweep.
            resolutions: false,
            wallets,
        };
        let wanted = wanted(&covered, &self.chunks, &self.filters);
        let Some(feed) = &self.feed else {
            return;
        };
        let now = self.clock.now();
        for (carried, filter) in &wanted {
            if self.subscribed.get(carried) != Some(filter) {
                feed.subscribe(carried.id(), filter.clone());
                self.live_from.remove(carried);
                if *carried == Carried::Trades {
                    self.silence.heard(now);
                }
            }
        }
        for carried in self.subscribed.keys() {
            if !wanted.contains_key(carried) {
                feed.unsubscribe(carried.id());
            }
        }
        self.live_from
            .retain(|carried, _| wanted.contains_key(carried));
        let closed: Vec<Carried> = self
            .gaps
            .keys()
            .filter(|carried| !wanted.contains_key(carried))
            .copied()
            .collect();
        self.subscribed = wanted;
        for carried in closed {
            if let Some(gap) = self.gaps.remove(&carried) {
                self.resume(&gap.wallets);
            }
        }
    }

    /// Queues the backfill of each started filter until its subscriptions are live; a wallet
    /// is paused meanwhile, so its live logs wait for the older ones.
    fn started(&mut self, filters: Vec<ChainFilter>) {
        let now = self.clock.now();
        for filter in filters {
            let carried = match filter {
                ChainFilter::Trades => BTreeSet::from([Carried::Trades]),
                ChainFilter::Resolutions => continue,
                ChainFilter::Wallet(wallet) => {
                    let Some(chunk) = self.chunks.chunk_of(&wallet) else {
                        continue;
                    };
                    self.sequencer.pause_wallet(wallet);
                    BTreeSet::from([
                        Carried::Fills(chunk),
                        Carried::TransfersFrom(chunk),
                        Carried::TransfersTo(chunk),
                    ])
                }
            };
            self.awaiting.push(Awaiting {
                filter,
                carried,
                since: now,
            });
        }
    }

    fn resume(&mut self, wallets: &[Wallet]) {
        for wallet in wallets {
            self.sequencer.resume_wallet(*wallet);
        }
    }

    /// Keeps `wallets` paused until a sweep has delivered every block through `through`; at
    /// once resumes them if finality already passed it.
    fn recover(&mut self, wallets: &[Wallet], through: BlockNumber) {
        if self.cursor.is_some_and(|cursor| cursor.number >= through) {
            self.resume(wallets);
            return;
        }
        self.recovering
            .extend(wallets.iter().map(|wallet| (*wallet, through)));
    }

    /// Resumes each recovering wallet `round` delivered whole through its block, planned with
    /// the wallet followed. Called after the round's late logs reached the ledger, so the
    /// wallet's held logs follow them.
    fn recovered(&mut self, round: &Round, canonical: &BTreeMap<BlockNumber, BlockHash>) {
        let Some(delivered) = self.delivered(round, canonical) else {
            return;
        };
        let started = &round.flight.started;
        let resumed: Vec<(Wallet, BlockNumber)> = self
            .recovering
            .extract_if(.., |(wallet, through)| {
                *through <= delivered && started.contains(&ChainFilter::Wallet(*wallet))
            })
            .collect();
        for (wallet, _) in resumed {
            self.sequencer.resume_wallet(wallet);
        }
    }

    /// Releases what the paused wallets hold through the last block `round` delivered whole, of
    /// each wallet the round was planned with followed and that holds nothing past that block:
    /// those are all of its logs there, in block order, and none waits behind them for the gap's
    /// backfill, which may also settle what the ledger holds of the wallet; one that went out
    /// before the pause holds nothing back. The pause stays on what comes later. Without it, a feed
    /// gap whose live mark never comes, as while the sockets are stale or refuse its
    /// subscription, holds its wallets' logs, and every finality step, below their first held
    /// block until the sockets are back. All go at once, so a transfer between two of them goes
    /// too. Called where [`Self::recovered`] is.
    fn drain(&mut self, round: &Round, canonical: &BTreeMap<BlockNumber, BlockHash>) {
        let Some(delivered) = self.delivered(round, canonical) else {
            return;
        };
        let clear = self.sequencer.paused_clear_above(delivered);
        if clear.is_empty() {
            return;
        }
        let drained: BTreeSet<Wallet> = round
            .flight
            .started
            .iter()
            .filter_map(|filter| match filter {
                ChainFilter::Wallet(wallet) => Some(*wallet),
                ChainFilter::Trades | ChainFilter::Resolutions => None,
            })
            .filter(|wallet| {
                clear.contains(wallet) && self.coverage.get(ChainFilter::Wallet(*wallet)).is_some()
            })
            .collect();
        if !drained.is_empty() {
            self.sequencer.release_paused_through(&drained, delivered);
        }
    }

    // --- the feed ---

    async fn on_feed(&mut self, event: FeedEvent) -> Result<(), ChainError> {
        match event {
            FeedEvent::Head {
                provider,
                head,
                received_at,
            } => {
                self.on_head(&provider, head, received_at).await?;
                self.frames_read = self.frames_read.saturating_add(1);
            }
            FeedEvent::Log {
                provider,
                subscription,
                log,
                received_at,
            } => {
                self.logs_read = self.logs_read.saturating_add(1);
                self.on_log(&provider, subscription, &log, received_at)
                    .await?;
                self.frames_read = self.frames_read.saturating_add(1);
            }
            FeedEvent::Live { subscription, .. } => self.on_live(Carried::of(subscription)),
            FeedEvent::Gap { subscription, from } => self.on_gap(Carried::of(subscription), from),
        }
        Ok(())
    }

    /// When the task next closes expired groups: [`REFETCH_GRACE`] past the sequencer's next
    /// fallback.
    fn fallback_due(&self) -> Option<UtcMillis> {
        self.sequencer
            .next_fallback()
            .map(|at| at.saturating_add(REFETCH_GRACE))
    }

    /// When the check next starts a backfill held back: a retry, or a filter whose subscription
    /// has not shown live within [`LIVE_WAIT`].
    fn backfill_due(&self) -> Option<UtcMillis> {
        let retries = self.retries.iter().map(|(at, _)| *at);
        let unlive = self
            .awaiting
            .iter()
            .map(|waiting| waiting.since.saturating_add(LIVE_WAIT));
        retries.chain(unlive).min()
    }

    /// A head `provider`'s socket brought, received at `received_at`: it closes that provider's
    /// groups of earlier blocks.
    async fn on_head(
        &mut self,
        provider: &ProviderName,
        head: ChainBlock,
        received_at: UtcMillis,
    ) -> Result<(), ChainError> {
        if self
            .socket_head
            .is_none_or(|(known, _)| head.number > known.number)
        {
            self.socket_head = Some((head, received_at));
        }
        self.sequencer.on_head(provider, head.number);
        self.take_head(head).await
    }

    /// Where the chain is: a socket's head, or one a sweep read far past the sockets' stale one
    /// (see [`Self::swept`]).
    async fn take_head(&mut self, head: ChainBlock) -> Result<(), ChainError> {
        self.times.record(head);
        if self.head.is_none_or(|known| head.number > known.number) {
            for from in self.live_from.values_mut() {
                from.get_or_insert(next(head.number));
            }
            self.head = Some(head);
            self.silence.head();
        }
        self.release().await?;
        self.cap_pending();
        Ok(())
    }

    /// `wallet`'s current follow: a new one once its filter started again since the last.
    fn follow_of(&mut self, wallet: Wallet) -> Follow {
        let next = &mut self.next_follow;
        *self.follows.entry(wallet).or_insert_with(|| {
            let given = *next;
            *next = Follow(given.0.saturating_add(1));
            given
        })
    }

    /// Whether `log` moves a wallet in the range of its wallet-covered legs the pending cap
    /// dropped (`Self::covered_dropped`).
    fn covered_by_dropped(&self, log: &DecodedLog) -> bool {
        wallets_of(log)
            .into_iter()
            .any(|wallet| self.dropped_cover(wallet, log.block).is_some())
    }

    /// The follow in which `wallet`'s filter covered a leg of it at `block` that the pending cap
    /// dropped, if an entry of `Self::covered_dropped` holds `block`.
    fn dropped_cover(&self, wallet: Wallet, block: BlockNumber) -> Option<Follow> {
        self.covered_dropped
            .iter()
            .find(|((dropped, _), (lowest, highest))| {
                *dropped == wallet && (*lowest..=*highest).contains(&block)
            })
            .map(|((_, since), _)| *since)
    }

    async fn on_log(
        &mut self,
        provider: &ProviderName,
        id: SubscriptionId,
        raw: &RawLog,
        received_at: UtcMillis,
    ) -> Result<(), ChainError> {
        let carried = Carried::of(id);
        let (Some(subscription), true) = (
            carried.subscription(),
            self.subscribed.contains_key(&carried),
        ) else {
            return Ok(());
        };
        if carried == Carried::Trades {
            self.silence.heard(received_at);
            self.last_trade_log_at = Some(received_at);
        }
        // A log that does not decode is counted by the decoder; it is not a fact.
        let Ok(log) = self.decoder.decode(raw) else {
            return Ok(());
        };
        if log.removed {
            if let SweepPhase::Fetching(Flight { removed, .. }) = &mut self.sweep {
                removed.insert(raw.block_hash, raw.block);
            }
            if let SweepPhase::Checking(round) = &mut self.sweep {
                round.flight.removed.insert(raw.block_hash, raw.block);
            }
        } else if !self.coverage.covers(&log) {
            return Ok(());
        }
        let wallet_log = (subscription.stream != Stream::Trades).then(|| log.clone());
        let arrival = self.sequencer.on_log(provider, subscription, log);
        if arrival == Arrival::Late
            && let Some(log) = wallet_log
        {
            self.ledger.arrived_late(&log);
        }
        self.release().await
    }

    fn on_live(&mut self, carried: Carried) {
        if !self.subscribed.contains_key(&carried) {
            return;
        }
        // A resubscribe confirms its new generation before the old one goes, so the stream stays
        // whole: only a gap or a new filter moves where it is live from.
        let head = self.status_head();
        self.live_from
            .entry(carried)
            .or_insert_with(|| head.map(next));
        for waiting in &mut self.awaiting {
            waiting.carried.remove(&carried);
        }
        let ready: Vec<Awaiting> = self
            .awaiting
            .extract_if(.., |waiting| waiting.carried.is_empty())
            .collect();
        for waiting in ready {
            self.dispatch(Request::filter(waiting.filter));
        }
        if let Some(gap) = self.gaps.remove(&carried) {
            self.dispatch(Request {
                owing: Owing::Gap(carried),
                from: gap.from,
                wallets: gap.wallets,
                tries: 0,
            });
        }
    }

    fn on_gap(&mut self, carried: Carried, from: Option<BlockNumber>) {
        if !self.subscribed.contains_key(&carried) {
            return;
        }
        self.live_from.remove(&carried);
        if carried == Carried::Trades {
            self.note_trades_missed(from);
        }
        if let Some(gap) = self.gaps.get_mut(&carried) {
            gap.from = gap.from.zip(from).map(|(open, new)| open.min(new));
            return;
        }
        let wallets = carried
            .chunk()
            .map(|chunk| self.chunks.wallets(chunk))
            .unwrap_or_default();
        for wallet in &wallets {
            self.sequencer.pause_wallet(*wallet);
        }
        self.gaps.insert(carried, OpenGap { from, wallets });
    }

    // --- jobs ---

    async fn done(&mut self, id: Id, done: Done) -> Result<(), ChainError> {
        match done {
            Done::Probe(probed) => {
                self.probe_job = None;
                self.probed(probed).await;
                self.spawn_probe();
            }
            Done::Backfill(backfill, fetched) => self.backfilled(*backfill, fetched).await?,
            Done::Refetch(refetch, fetched) => self.refetched(&refetch, fetched).await?,
            Done::Swept(swept) => {
                if self.sweep_job == Some(id) {
                    self.sweep_job = None;
                    self.swept(swept).await?;
                }
            }
            Done::Checked(checked) => {
                if self.sweep_job == Some(id) {
                    self.sweep_job = None;
                    self.checked(checked).await?;
                }
            }
            Done::Headers(read) => {
                if self.header_job == Some(id) {
                    self.header_job = None;
                }
                self.headers_read(read).await?;
            }
            Done::CrossChecked(key, subscription, answers) => {
                self.cross_checked(key, subscription, answers).await?;
            }
            Done::Ledger(request, read) => {
                self.ledger_jobs.remove(&id);
                let answer = read.map(|read| self.ledger_answer(read));
                let out = self.ledger.answered(request, answer);
                self.take_ledger(out, Made::Answered).await?;
            }
            Done::Receipt(reply, read) => self.receipt_read(reply, read).await?,
        }
        Ok(())
    }

    /// A job ended without a result. A ledger request's still gets its one answer.
    async fn job_failed(&mut self, error: &JoinError) -> Result<(), ChainError> {
        warn!(%error, "a chain job ended without a result");
        if self.sweep_job == Some(error.id()) {
            self.sweep_job = None;
            self.sweep = SweepPhase::Idle {
                next_at: self.clock.now().saturating_add(SWEEP_EVERY),
            };
        }
        if self.probe_job == Some(error.id()) {
            self.probe_job = None;
        }
        if self.header_job == Some(error.id()) {
            self.header_job = None;
        }
        if let Some(request) = self.ledger_jobs.remove(&error.id()) {
            let out = self.ledger.answered(request, Err(LedgerFailure::JobEnded));
            self.take_ledger(out, Made::Answered).await?;
        }
        Ok(())
    }

    /// Runs each of the ledger's requests as a job, whose answer goes to
    /// [`WalletLedger::answered`].
    fn spawn_ledger_requests(&mut self, requests: Vec<(LedgerRequestId, LedgerRequest)>) {
        for (request, asked) in requests {
            let handle = match asked {
                LedgerRequest::Balances {
                    ledger,
                    holdings,
                    at,
                } => {
                    let contract = self
                        .registry
                        .contracts()
                        .iter()
                        .find(|contract| contract.role == ContractRole::Ledger(ledger))
                        .map(|contract| contract.address);
                    let providers = self.balance_providers();
                    self.jobs.spawn(async move {
                        let read = match contract {
                            Some(contract) => read_balances(&providers, contract, &holdings, at)
                                .await
                                .map_err(LedgerFailure::from),
                            None => Err(LedgerFailure::NoLedgerContract(ledger)),
                        };
                        Done::Ledger(request, read.map(LedgerRead::Ready))
                    })
                }
                LedgerRequest::Receipt { tx, block } => {
                    let providers = self.receipt_providers();
                    self.jobs.spawn(async move {
                        let read = read_receipt(&providers, tx, block).await;
                        Done::Ledger(
                            request,
                            read.map(|(provider, receipt)| LedgerRead::Receipt(provider, receipt))
                                .map_err(LedgerFailure::from),
                        )
                    })
                }
            };
            self.ledger_jobs.insert(handle.id(), request);
        }
    }

    /// The providers to read balances from: the hot ones in configuration order, then the
    /// standby.
    fn balance_providers(&self) -> Vec<Arc<Provider>> {
        let mut providers = self.providers.clone();
        providers.sort_by_key(|provider| provider.config().role() == ProviderRole::Standby);
        providers
    }

    /// The providers to ask for a receipt: the standby, which serves receipts, first.
    fn receipt_providers(&self) -> Vec<Arc<Provider>> {
        let mut providers = self.providers.clone();
        providers.sort_by_key(|provider| provider.config().role() != ProviderRole::Standby);
        providers
    }

    /// Reads the receipt the reconciler asked for as a job, like a ledger's: the standby first,
    /// and only from a provider final through the cursor, since the reconciler asks only about
    /// rows timed at or below it.
    fn spawn_receipt(&mut self, asked: ReceiptRequest) {
        let ReceiptRequest { tx, reply } = asked;
        let Some(cursor) = self.cursor else {
            let _unheard = reply.send(ReceiptReply::Failed);
            return;
        };
        let providers = self.receipt_providers();
        self.jobs.spawn(async move {
            let read = read_receipt(&providers, tx, cursor.number).await;
            Done::Receipt(reply, read)
        });
    }

    /// A receipt the reconciler asked for landed. One in a block above the cursor is no evidence
    /// yet, since a reorg may still take the block: it fails, and the sweeps read its block
    /// anyway. Otherwise only its logs a running filter covers go on, so other wallets' logs drop
    /// out here, as late logs do: fills as delayed final legs, transfers to the ledger as arrived
    /// late, since it has finalized past them (A §3.3). A fill handed on late already goes again:
    /// the engine takes an identical replay as the same sighting, and only a replay replaces a
    /// provisional leg the reconciler retracts for it (U13h). A transfer reaches the ledger once.
    /// The answer waits for the fills' batch to be sent when the engine recorded any of their
    /// legs already: the reconciler cannot see that replay land, and acts on the answer for good.
    async fn receipt_read(
        &mut self,
        reply: oneshot::Sender<ReceiptReply>,
        read: Result<(ProviderName, Option<Receipt>), FetchError>,
    ) -> Result<(), ChainError> {
        let (provider, receipt) = match read {
            Ok((provider, Some(receipt))) => (provider, self.decode_receipt(receipt)),
            Ok((_, None)) => {
                let _unheard = reply.send(ReceiptReply::NotFound);
                return Ok(());
            }
            Err(error) => {
                warn!(%error, "a receipt the reconciler asked for could not be read");
                let _unheard = reply.send(ReceiptReply::Failed);
                return Ok(());
            }
        };
        if self
            .cursor
            .is_none_or(|cursor| receipt.block > cursor.number)
        {
            let _unheard = reply.send(ReceiptReply::Failed);
            return Ok(());
        }
        let found = ReceiptReply::Found {
            legs: receipt_legs(&receipt.logs, &self.coverage),
            whole: receipt.malformed == 0,
        };
        let late: Vec<DecodedLog> = receipt
            .logs
            .into_iter()
            .filter(|log| {
                !log.removed
                    && self.coverage.covers(log)
                    && (matches!(log.event, ChainEvent::Fill(_))
                        || !self.late_handed.contains_key(&log.key))
            })
            .collect();
        for log in &late {
            if self.late_handed.insert(log.key, log.block).is_none()
                && matches!(log.event, ChainEvent::Transfer(_))
            {
                self.ledger.arrived_late(log);
            }
        }
        let fills: Vec<Release> = late
            .iter()
            .filter(|log| matches!(log.event, ChainEvent::Fill(_)))
            .map(|log| {
                Release::Log(SequencedLog {
                    provider: provider.clone(),
                    subscription: TRADES,
                    log: log.clone(),
                    delayed: true,
                    observed: 0,
                })
            })
            .collect();
        let updates = LegAggregator::new().apply(&fills);
        let blocks = bounds(late.iter().map(|log| log.block));
        let acked = self.recorded_any(&updates).await;
        let queued = self.queue(Made::Swept, updates, Vec::new(), BTreeMap::new(), blocks);
        let unacked = match self.unsent.back_mut() {
            Some(batch) if queued && acked => {
                batch.acks.push((reply, found));
                None
            }
            Some(_) | None => Some((reply, found)),
        };
        self.send_unsent().await?;
        if let Some((reply, found)) = unacked {
            let _unheard = reply.send(found);
        }
        Ok(())
    }

    /// Whether the engine recorded a leg `updates` revise already, or that could not be read.
    async fn recorded_any(&mut self, updates: &[LegUpdate]) -> bool {
        let keys: Vec<FactKey> = updates
            .iter()
            .filter_map(|update| match update {
                LegUpdate::Revised { leg, .. } => Some(leg.fact_key(ChainId::POLYGON)),
                LegUpdate::Retracted { .. } | LegUpdate::Invalid { .. } => None,
            })
            .collect();
        if keys.is_empty() {
            return false;
        }
        match self.store.lookup(&keys, self.clock.now()).await {
            Ok(recorded) => !recorded.is_empty(),
            Err(error) => {
                warn!(%error, "recorded legs could not be read; a receipt's answer waits for its legs to go");
                self.store_failed();
                true
            }
        }
    }

    fn ledger_answer(&self, read: LedgerRead) -> LedgerAnswer {
        match read {
            LedgerRead::Ready(answer) => answer,
            LedgerRead::Receipt(provider, receipt) => LedgerAnswer::Receipt {
                provider,
                receipt: receipt.map(|receipt| self.decode_receipt(receipt)),
            },
        }
    }

    /// `receipt` with the logs the decoder reads; it leaves out the others and counts those of
    /// a decoded event that did not fit it.
    fn decode_receipt(&self, receipt: Receipt) -> DecodedReceipt {
        let mut logs = Vec::with_capacity(receipt.logs.len());
        let mut malformed = 0_usize;
        for raw in &receipt.logs {
            match self.decoder.decode(raw) {
                Ok(log) => logs.push(log),
                Err(DecodeError::Malformed { .. } | DecodeError::Fill(_)) => {
                    malformed = malformed.saturating_add(1);
                }
                Err(
                    DecodeError::NoTopic
                    | DecodeError::UnknownTopic
                    | DecodeError::UnexpectedContract { .. },
                ) => {}
            }
        }
        DecodedReceipt {
            tx: receipt.tx,
            block: receipt.block,
            block_hash: receipt.block_hash,
            outcome: receipt.outcome,
            logs,
            malformed,
        }
    }

    fn status_head(&self) -> Option<BlockNumber> {
        let status = self
            .status
            .as_ref()
            .and_then(|status| status.borrow().head.map(|head| head.number));
        status.max(self.head.map(|head| head.number))
    }

    /// The first block the filters of `carried` cover after the cursor.
    fn carried_start(&self, carried: Carried) -> Option<BlockNumber> {
        let cursor = self.cursor.map(|cursor| cursor.number);
        match carried.chunk() {
            None => self.coverage.start(ChainFilter::Trades, cursor),
            Some(chunk) => self
                .chunks
                .wallets(chunk)
                .into_iter()
                .filter_map(|wallet| self.coverage.start(ChainFilter::Wallet(wallet), cursor))
                .min(),
        }
    }

    /// Starts `request`'s backfill from its start, the cursor and the backfill window up to the
    /// feed's current head; with nothing to fetch its wallets resume at once.
    fn dispatch(&mut self, request: Request) {
        let Some(head) = self.status_head() else {
            let at = self.clock.now().saturating_add(BACKFILL_RETRY);
            self.retries.push((at, request));
            return;
        };
        let cursor = self.cursor.map(|cursor| cursor.number);
        let found: Option<(BlockNumber, Vec<(Subscription, LogFilter)>)> = match request.owing {
            Owing::Filter(ChainFilter::Trades) => self
                .coverage
                .start(ChainFilter::Trades, cursor)
                .zip(self.filters.trades())
                .map(|(start, filter)| (start, vec![(TRADES, filter)])),
            Owing::Filter(filter @ ChainFilter::Wallet(wallet)) => {
                self.coverage.start(filter, cursor).map(|start| {
                    let filters = self
                        .filters
                        .wallet(wallet)
                        .into_iter()
                        .map(|(stream, filter)| (fetch_subscription(stream), filter))
                        .collect();
                    (start, filters)
                })
            }
            Owing::Filter(ChainFilter::Resolutions) => None,
            Owing::Gap(carried) => carried
                .subscription()
                .zip(self.subscribed.get(&carried).cloned())
                .zip(request.from.or_else(|| self.carried_start(carried)))
                .map(|((subscription, filter), start)| (start, vec![(subscription, filter)])),
        };
        let floor = BlockNumber::new(head.get().saturating_sub(BACKFILL_WINDOW));
        let Some((start, filters)) = found else {
            self.resume(&request.wallets);
            return;
        };
        let from = start.max(floor).max(cursor.map_or(start, next));
        if from > head {
            self.resume(&request.wallets);
            return;
        }
        let backfill = Backfill {
            owing: request.owing,
            filters,
            start,
            from,
            to: head,
            wallets: request.wallets,
            tries: request.tries,
        };
        let providers = self.providers.clone();
        self.jobs.spawn(async move {
            let fetched = fetch(&providers, &backfill).await;
            Done::Backfill(Box::new(backfill), fetched)
        });
    }

    async fn backfilled(
        &mut self,
        backfill: Backfill,
        fetched: Result<BackfillLogs, FetchError>,
    ) -> Result<(), ChainError> {
        match fetched {
            Ok((provider, logs)) => {
                let cursor = self.cursor.map(|cursor| cursor.number);
                let mut keys = HashSet::new();
                let mut blocks = FetchedBlocks::new();
                for (subscription, raws) in logs {
                    for log in raws.iter().filter_map(|raw| self.decoder.decode(raw).ok()) {
                        let swept = cursor.is_some_and(|cursor| log.block <= cursor);
                        if log.removed || swept || !self.coverage.covers(&log) {
                            continue;
                        }
                        if keys.insert((subscription, log.key)) {
                            blocks
                                .entry((log.block, log.key.block_hash))
                                .or_default()
                                .push((subscription, log));
                        }
                    }
                }
                // A log the sequencer finds late is below its floor, in a block the sweep
                // delivers once final.
                let _fetched = self.deliver_blocks(&provider, blocks, Fetch::Unchecked);
                match previous(backfill.from).filter(|_| backfill.from > backfill.start) {
                    Some(below) => self.recover(&backfill.wallets, below),
                    None => self.resume(&backfill.wallets),
                }
            }
            Err(error) => {
                let tries = backfill.tries.saturating_add(1);
                if tries < BACKFILL_TRIES {
                    let at = self.clock.now().saturating_add(BACKFILL_RETRY);
                    // The first block owed, not the window's: a retry clamps again, and its
                    // wallets recover through the sweeps below what it fetches.
                    let from = matches!(backfill.owing, Owing::Gap(_)).then_some(backfill.start);
                    self.retries.push((
                        at,
                        Request {
                            owing: backfill.owing,
                            from,
                            wallets: backfill.wallets,
                            tries,
                        },
                    ));
                } else {
                    warn!(%error, owing = ?backfill.owing, "a backfill is given up; sweeps deliver its blocks once final");
                    self.recover(&backfill.wallets, backfill.to);
                }
            }
        }
        self.release().await
    }

    /// Refetches a block the fallback timer closed a group of, on its provider first.
    fn spawn_refetch(&mut self, refetch: Refetch) {
        let subscription = refetch.subscription;
        let filters: Vec<(Subscription, LogFilter)> = match subscription.stream {
            Stream::Trades => Vec::new(),
            Stream::WalletFills => self
                .filters
                .fills(&self.chunks.wallets(subscription.chunk))
                .map(|filter| (subscription, filter))
                .into_iter()
                .collect(),
            Stream::WalletTransfers => self
                .chunks
                .chunks()
                .flat_map(|chunk| {
                    let wallets = self.chunks.wallets(chunk);
                    let transfers = Subscription {
                        stream: Stream::WalletTransfers,
                        chunk,
                    };
                    [
                        self.filters.transfers_from(&wallets),
                        self.filters.transfers_to(&wallets),
                    ]
                    .into_iter()
                    .flatten()
                    .map(move |filter| (transfers, filter))
                })
                .collect(),
        };
        if filters.is_empty() {
            self.sequencer.give_up(&refetch);
            return;
        }
        let mut providers = self.providers.clone();
        providers.sort_by_key(|provider| provider.config().name() != &refetch.provider);
        self.jobs.spawn(async move {
            let hash = refetch.block_hash;
            let fetched = on_first(&providers, |provider| {
                let filters = &filters;
                async move {
                    let mut logs = Vec::new();
                    for (subscription, filter) in filters {
                        for raw in provider.get_logs_at(filter, hash).await? {
                            logs.push((*subscription, raw));
                        }
                    }
                    Ok(logs)
                }
            })
            .await;
            Done::Refetch(refetch, fetched)
        });
    }

    async fn refetched(
        &mut self,
        refetch: &Refetch,
        fetched: Result<(ProviderName, Vec<(Subscription, RawLog)>), FetchError>,
    ) -> Result<(), ChainError> {
        match fetched {
            Ok((provider, raws)) => {
                let mut keys = HashSet::new();
                let logs: Vec<(Subscription, DecodedLog)> = raws
                    .iter()
                    .filter_map(|(subscription, raw)| {
                        let log = self.decoder.decode(raw).ok()?;
                        let fresh =
                            self.coverage.covers(&log) && keys.insert((*subscription, log.key));
                        fresh.then_some((*subscription, log))
                    })
                    .collect();
                // A refetched block is recent: a late log here is one the sweep delivers.
                let _fetched = self.sequencer.on_refetched(&provider, refetch, logs);
            }
            Err(error) => {
                warn!(%error, block = refetch.block.get(), "a held block could not be refetched; it is given up");
                self.sequencer.give_up(refetch);
            }
        }
        self.release().await
    }

    // --- the tick ---

    async fn tick(&mut self, now: UtcMillis) -> Result<(), ChainError> {
        let due: Vec<Awaiting> = self
            .awaiting
            .extract_if(.., |waiting| {
                now.saturating_duration_since(waiting.since) >= LIVE_WAIT
            })
            .collect();
        for waiting in due {
            self.dispatch(Request::filter(waiting.filter));
        }
        let (due, later): (Vec<_>, Vec<_>) = std::mem::take(&mut self.retries)
            .into_iter()
            .partition(|(at, _)| *at <= now);
        self.retries = later;
        for (_, request) in due {
            self.dispatch(request);
        }
        let resumed = self.read_coverage().await;
        if !resumed.is_empty() {
            self.resubscribe();
            self.started(resumed);
        }
        self.delete_coverage().await;
        let polled = self.ledger.poll(now);
        self.take_ledger(polled, Made::Answered).await?;
        self.send_unsent().await?;
        self.store_fills().await;
        self.spawn_cross_checks();
        self.spawn_probe();
        self.watchdogs(now);
        if matches!(self.sweep, SweepPhase::Idle { next_at } if now >= next_at) {
            self.start_sweep(now);
        }
        Ok(())
    }

    fn watchdogs(&mut self, now: UtcMillis) {
        let Some(feed) = &self.feed else {
            return;
        };
        if self.subscribed.contains_key(&Carried::Trades) && self.silence.due(now) {
            feed.resubscribe(SubscriptionId::Trades);
            self.counters.s1_resubscribes = self.counters.s1_resubscribes.saturating_add(1);
        }
        let refused: BTreeSet<SubscriptionId> =
            self.status.as_ref().map_or_else(BTreeSet::new, |status| {
                status
                    .borrow()
                    .providers
                    .iter()
                    .flat_map(|provider| provider.refused.iter().copied())
                    .collect()
            });
        self.refused_at.retain(|id, _| refused.contains(id));
        for id in refused {
            let due = self
                .refused_at
                .get(&id)
                .is_none_or(|at| now.saturating_duration_since(*at) >= REFUSED_RETRY);
            if due && self.subscribed.contains_key(&Carried::of(id)) {
                feed.resubscribe(id);
                self.refused_at.insert(id, now);
                self.counters.refused_resubscribes =
                    self.counters.refused_resubscribes.saturating_add(1);
            }
        }
    }

    // --- sweeps ---

    /// S1 may have missed logs live from `from` on (`None`: its coverage start).
    fn note_trades_missed(&mut self, from: Option<BlockNumber>) {
        // `None`, the coverage start, sorts before every block.
        let from = self
            .trades_missed
            .map_or(from, |missed| missed.from.min(from));
        self.trades_missed = Some(Missed { from });
    }

    /// What S1's cap is judged on, while S1 runs and missed logs no sweep judged: from its start
    /// after the cursor, what it missed from (`None`: that start), past what is judged already.
    fn trades_cap(&self) -> Option<TradesCap> {
        let missed = self.trades_missed?;
        let cursor = self.cursor.map(|cursor| cursor.number);
        let start = self.coverage.start(ChainFilter::Trades, cursor)?;
        let missed = [missed.from, self.trades_judged.map(next)]
            .into_iter()
            .flatten()
            .fold(start, BlockNumber::max);
        Some(TradesCap { start, missed })
    }

    /// Judges S1's cap where a sweep that succeeded judged it (`judged`): at `head`, the head it
    /// read, once what S1 missed was final. A failed sweep judges nothing, so what S1 missed
    /// meanwhile is still judged once a sweep succeeds. Only an S1 that was not read live is
    /// capped (a resume, a feed gap): one read live all along was delivered as it happened,
    /// however far its sweep lags.
    /// Drops the sweep's range when the cap's gap could not be recorded, so finality never
    /// passes S1 the cap leaves out before its gap is recorded, or when S1's coverage or what it
    /// missed changed while the sweep was out, so S1 was swept from a stale start.
    async fn judge_trades(
        &mut self,
        head: BlockNumber,
        judged: Option<TradesJudged>,
    ) -> TradesJudging {
        if self.coverage.get(ChainFilter::Trades).is_none() {
            if !self.gaps.contains_key(&Carried::Trades) {
                self.trades_missed = None;
            }
            return TradesJudging::Go(None);
        }
        let Some(judged) = judged else {
            return TradesJudging::Go(None);
        };
        if self.trades_cap() != Some(judged.cap) {
            warn!(
                "S1's coverage or what it missed changed while a sweep was out; its range is \
                 swept again"
            );
            return TradesJudging::Drop;
        }
        if let (capped, Some(left_out)) = judged.cap.at(head)
            && !self.cap_trades(capped, left_out).await
        {
            return TradesJudging::Drop;
        }
        TradesJudging::Go(judged.through)
    }

    /// Through where `round` delivered what S1 missed: below `disputed`, the first block of its
    /// window it cannot vouch for. The rest is fetched again from there, by a sweep that caps S1
    /// at its own head.
    fn trades_judged_through(round: &Round, disputed: Option<BlockNumber>) -> Option<BlockNumber> {
        let through = round.trades_through?;
        match disputed {
            Some(block) => Some(through.min(previous(block)?)),
            None => Some(through),
        }
    }

    /// Caps S1 at the newest head a provider shows again, as a sweep judging it would, before a
    /// batch that waited goes while what S1 missed is not all judged, S1 legs the pending cap
    /// dropped among it once they are over an hour below that head (`judge_dropped`), though no
    /// sweep started since: its late legs the cap passes are not sent (`send_unsent`), so none
    /// goes out over an hour below the head. Both are judged at one head, so a leg judged old is
    /// capped. False when the gap could not be recorded.
    async fn recap_trades(&mut self) -> bool {
        let Some(head) = self.newest_head() else {
            return true;
        };
        self.judge_dropped(head);
        let cursor = self.cursor.map(|cursor| cursor.number);
        let start = self.coverage.start(ChainFilter::Trades, cursor);
        match (self.trades_missed, start) {
            (Some(_), Some(start)) => match capped_start(start, head) {
                (capped, Some(left_out)) => self.cap_trades(capped, left_out).await,
                (_, None) => true,
            },
            _ => true,
        }
    }

    /// A round delivered what S1 missed through `through`: it is judged up to there. Once S1 is
    /// live again from no later than the block after, with its feed gap closed, nothing it missed
    /// is left to judge.
    fn trades_delivered(&mut self, through: BlockNumber) {
        self.trades_judged = self.trades_judged.max(Some(through));
        let live_from = self.live_from.get(&Carried::Trades).copied().flatten();
        let judged = self.trades_judged.map(next);
        // A late batch still waiting may yet be capped (`recap_trades`): what S1 missed stays
        // open until it went.
        let waiting = self.unsent.iter().any(|batch| batch.made == Made::Swept);
        if !waiting
            && !self.gaps.contains_key(&Carried::Trades)
            && live_from.is_some_and(|from| judged.is_some_and(|judged| from <= judged))
        {
            self.trades_missed = None;
        }
    }

    /// Caps S1's coverage at `capped`, recording `left_out`, what the cap leaves out, as a gap.
    /// Returns false when the gap could not be recorded, so nothing was capped.
    async fn cap_trades(
        &mut self,
        capped: BlockNumber,
        (from, through): (BlockNumber, BlockNumber),
    ) -> bool {
        let gap = Gap {
            filter: ChainFilter::Trades,
            from,
            through,
            reason: GapReason::BackfillCap,
            recorded_at: self.clock.now(),
        };
        if let Err(error) = self.store.record_gap(gap).await {
            warn!(%error, "S1's backfill cap gap could not be recorded; the sweep waits");
            self.store_failed();
            return false;
        }
        self.coverage.set(ChainFilter::Trades, capped);
        if let Err(error) = self
            .store
            .set_coverage(vec![(ChainFilter::Trades, capped)])
            .await
        {
            // The gap is recorded: a restart from the older coverage caps it again, recording an
            // overlapping gap, which hides nothing.
            warn!(%error, "S1's capped coverage could not be stored; it is capped again after a restart");
            self.store_failed();
        }
        true
    }

    /// S1 legs the pending cap dropped (`trades_dropped`) count as missed live once the lowest is
    /// over an hour below `head`, from there on even when S1 missed live only later: the sweep
    /// then judges S1's cap at the head it reads and fetches S1 from the start that sets, as for
    /// any S1 missed live, rather than from below it, which a provider may refuse, and a late
    /// batch that waited is capped again before it goes (`recap_trades`). Until then the sweeps
    /// fetch them like any S1 within the hour.
    fn judge_dropped(&mut self, head: BlockNumber) {
        let Some((lowest, _)) = self.trades_dropped else {
            return;
        };
        if capped_start(lowest, head).1.is_some() {
            self.note_trades_missed(Some(lowest));
        }
    }

    fn start_sweep(&mut self, now: UtcMillis) {
        let Some(head) = self.newest_head() else {
            return;
        };
        self.judge_dropped(head);
        let cursor = self.cursor.map(|cursor| cursor.number);
        let mut filters = Vec::new();
        for (carried, filter, built) in [
            (Carried::Trades, ChainFilter::Trades, self.filters.trades()),
            (
                Carried::Resolutions,
                ChainFilter::Resolutions,
                self.filters.resolutions(),
            ),
        ] {
            if let (Some(start), Some(built)) = (self.coverage.start(filter, cursor), built) {
                filters.push((carried, built, start));
            }
        }
        for chunk in self.chunks.chunks() {
            let Some(start) = self.carried_start(Carried::Fills(chunk)) else {
                continue;
            };
            for carried in [
                Carried::Fills(chunk),
                Carried::TransfersFrom(chunk),
                Carried::TransfersTo(chunk),
            ] {
                if let Some(built) = self.filters.of(carried, &self.chunks) {
                    filters.push((carried, built, start));
                }
            }
        }
        let covered = self.covered_fills(cursor);
        let Some(from) = filters
            .iter()
            .map(|(_, _, start)| *start)
            .chain(covered.as_ref().map(|(_, start)| *start))
            .min()
        else {
            self.sweep = SweepPhase::Idle {
                next_at: now.saturating_add(SWEEP_EVERY),
            };
            return;
        };
        // The sweep reads the head S1's cap is judged at itself: one from the sockets may be from
        // before an outage, and waiting for a fresher one would hold every filter's sweeps. It
        // reads the head too while the sockets' head is stale, whatever runs: the caps, the late
        // floor and the sweeps' order then follow the chain, not the sockets' last head.
        let stale_read = self.trades_missed.is_none() && self.sockets_stale(now);
        let head = match (self.trades_missed, self.trades_cap()) {
            (None, _) if stale_read => HeadRead::Stale,
            (None, _) => HeadRead::Skip,
            (Some(_), None) => HeadRead::Read,
            (Some(_), Some(cap)) => HeadRead::Judge(cap),
        };
        let plan = SweepPlan {
            from,
            filters,
            head,
            covered,
            seen_from: cursor
                .map_or(from, next)
                .min(from)
                .min(self.owed_from.unwrap_or(from)),
        };
        let providers = self.sweep_providers();
        let store = Arc::clone(&self.store);
        let handle = self
            .jobs
            .spawn(async move { Done::Swept(finality::sweep(&providers, &*store, &plan).await) });
        self.sweep_job = Some(handle.id());
        self.sweep = SweepPhase::Fetching(Flight {
            started: self.coverage.filters().collect(),
            removed: BTreeMap::new(),
            stale_read,
        });
    }

    /// The fills of unfollowed wallets whose wallet-covered legs the pending cap dropped
    /// (`Self::covered_dropped`), from the first of those legs after `cursor`: what S1's cap
    /// leaves out, the sweeps fetch them from there all the same (`SweepPlan::covered`).
    fn covered_fills(&self, cursor: Option<BlockNumber>) -> Option<(LogFilter, BlockNumber)> {
        let mut wallets = BTreeSet::new();
        let mut start: Option<BlockNumber> = None;
        for ((wallet, _), (lowest, _)) in &self.covered_dropped {
            if !self
                .coverage
                .covers_block(ChainFilter::Wallet(*wallet), *lowest)
            {
                wallets.insert(*wallet);
                start = Some(start.map_or(*lowest, |start| start.min(*lowest)));
            }
        }
        let start = start?;
        let wallets: Vec<Wallet> = wallets.into_iter().collect();
        let start = cursor.map_or(start, |cursor| start.max(next(cursor)));
        Some((self.filters.fills(&wallets)?, start))
    }

    /// The providers in sweep order: the standby first while finality is far behind the newest
    /// height known, also one read only because the sockets' head is stale.
    fn sweep_providers(&self) -> Vec<Arc<Provider>> {
        let mut providers = self.providers.clone();
        let far = self
            .lag_to(self.newest_head())
            .is_some_and(|lag| FinalityState::of(lag) == FinalityState::OtherProvider);
        if far {
            providers.sort_by_key(|provider| provider.config().role() == ProviderRole::Hot);
        }
        providers
    }

    /// The newest height known: the newest of the sockets' head, the heads sweeps read over
    /// HTTPS and `finalized`. Sockets stale since an outage would hide how far the chain went.
    fn newest_head(&self) -> Option<BlockNumber> {
        self.status_head()
            .max(self.swept_head)
            .max(self.stale_head)
            .max(self.finalized)
    }

    /// Learns how far the chain went from `head`, a head a sweep read over HTTPS (`stale_read`:
    /// only because the sockets' head is stale), also when nothing new was final.
    async fn read_head(
        &mut self,
        head: Option<ChainBlock>,
        stale_read: bool,
    ) -> Result<(), ChainError> {
        let Some(head) = head else {
            return Ok(());
        };
        let read = if stale_read {
            &mut self.stale_head
        } else {
            &mut self.swept_head
        };
        *read = (*read).max(Some(head.number));
        if self
            .status_head()
            .is_none_or(|known| head.number.get() > known.get().saturating_add(RETAINED_BLOCKS))
        {
            // The sockets' head is that stale only after an outage they have not caught up
            // with: taken as a head, it makes what the sweeps hand from that far back late, as
            // it is once their heads come. Read over HTTPS, it closes no group, since the socket
            // under the sweep's provider name may still be sending those blocks' logs; it only
            // raises the late floor, as a socket's head would. A nearer one is left to the
            // sockets.
            self.sequencer.raise_floor(head.number);
            return self.take_head(head).await;
        }
        Ok(())
    }

    /// Whether the sockets brought no head for [`STALE_AFTER`] at `now`, or none at all.
    fn sockets_stale(&self, now: UtcMillis) -> bool {
        self.heads()
            .1
            .is_none_or(|received_at| now.saturating_duration_since(received_at) >= STALE_AFTER)
    }

    /// Blocks between the newest head known (see [`Self::newest_head`]) and the cursor (or the
    /// block before the earliest coverage, before there is one), but for a head read only because
    /// the sockets' head is stale: the lag shown counts from `finalized` past their stale head.
    fn lag(&self) -> Option<u64> {
        self.lag_to(self.status_head().max(self.swept_head).max(self.finalized))
    }

    /// Blocks between `head` and the cursor (or the block before the earliest coverage, before
    /// there is one).
    fn lag_to(&self, head: Option<BlockNumber>) -> Option<u64> {
        let head = head?;
        let base = match self.cursor {
            Some(cursor) => cursor.number,
            None => previous(
                self.coverage
                    .filters()
                    .filter_map(|filter| self.coverage.get(filter))
                    .min()?,
            )?,
        };
        Some(head.get().saturating_sub(base.get()))
    }

    fn note_finalized(&mut self, finalized: BlockNumber) {
        self.finalized = self.finalized.max(Some(finalized));
    }

    async fn swept(&mut self, swept: Result<Found, FetchError>) -> Result<(), ChainError> {
        let now = self.clock.now();
        let idle = SweepPhase::Idle {
            next_at: now.saturating_add(SWEEP_EVERY),
        };
        let flight = match std::mem::replace(&mut self.sweep, idle) {
            SweepPhase::Fetching(flight) => flight,
            other => {
                self.sweep = other;
                return Ok(());
            }
        };
        let swept = match swept {
            Ok(Found::Swept(swept)) => swept,
            Ok(Found::Unfinal(head)) => return self.read_head(head, flight.stale_read).await,
            Err(error) => {
                warn!(%error, "a finality sweep failed; it runs again");
                return Ok(());
            }
        };
        self.read_head(swept.head, flight.stale_read).await?;
        let trades_through = match swept.head {
            Some(head) if self.trades_missed.is_some() => {
                match self.judge_trades(head.number, swept.judged).await {
                    TradesJudging::Go(through) => through,
                    TradesJudging::Drop => return Ok(()),
                }
            }
            _ => None,
        };
        self.times.record(swept.to);
        self.note_finalized(swept.finalized);
        let cursor = self.cursor.map(|cursor| cursor.number);
        let mut dropped: Option<BlockNumber> = None;
        let mut keys = HashSet::new();
        let mut kept: Vec<(Carried, DecodedLog)> = Vec::new();
        for (carried, raws) in swept.logs {
            for raw in raws {
                if raw.removed {
                    continue;
                }
                if flight.removed.contains_key(&raw.block_hash) {
                    dropped = Some(dropped.map_or(raw.block, |block| block.min(raw.block)));
                    continue;
                }
                let Ok(log) = self.decoder.decode(&raw) else {
                    continue;
                };
                let behind = cursor.is_some_and(|cursor| log.block <= cursor);
                if behind
                    || !(self.coverage.covers(&log) || self.covered_by_dropped(&log))
                    || !keys.insert((carried.subscription(), log.key))
                {
                    continue;
                }
                kept.push((carried, log));
            }
        }
        // S1 fetched past the range, through what its cap judged, is delivered now; it is
        // evidence only for the later round that sweeps its blocks.
        let evidence = Evidence::of(
            kept.iter()
                .map(|(_, log)| log)
                .filter(|log| log.block <= swept.to.number),
        );
        let mut resolutions = Vec::new();
        let mut blocks: BTreeMap<(BlockNumber, BlockHash), Vec<(Carried, DecodedLog)>> =
            BTreeMap::new();
        for (carried, log) in kept {
            if carried.subscription().is_none() {
                resolutions.push(log);
            } else {
                blocks
                    .entry((log.block, log.key.block_hash))
                    .or_default()
                    .push((carried, log));
            }
        }
        // A removal orphans its whole block: the sequencer drops every fetched log of the block's
        // hash, not only the removed one, so each waits for the checked header to be included
        // again. A sweep can leave the removed log out, so a log new to the sequencer that it
        // dropped shows the orphan too; only new ones are kept aside, as the others went out.
        let (mut reinclude, unknown): (Vec<_>, Vec<_>) = blocks
            .values()
            .flat_map(|logs| {
                let removed = logs
                    .iter()
                    .any(|(_, log)| self.sequencer.state(&log.key) == Some(LogState::Removed));
                logs.iter().map(move |log| (removed, log))
            })
            .filter(|(removed, (_, log))| *removed || self.sequencer.state(&log.key).is_none())
            .filter_map(|(removed, (carried, log))| {
                Some((removed, (carried.subscription()?, log.clone())))
            })
            .partition(|(removed, _)| *removed);
        self.final_through = Some(swept.to.number);
        let delivered = self.deliver_swept(&swept.provider, blocks).await;
        self.final_through = None;
        let late = delivered?;
        let forgotten: HashSet<LogKey> = late.iter().map(|log| log.key).collect();
        reinclude.extend(unknown.into_iter().filter(|(_, (_, log))| {
            self.sequencer.state(&log.key).is_none() && !forgotten.contains(&log.key)
        }));
        let reinclude: Vec<(Subscription, DecodedLog)> =
            reinclude.into_iter().map(|(_, log)| log).collect();
        let (lacking, confirm) = self.lacking(
            (swept.seen_from, swept.from),
            swept.to.number,
            &evidence,
            &swept.seen,
        );
        let positions = swept
            .seen
            .iter()
            .filter(|fact| !fact.retracted)
            .filter_map(|fact| {
                let block = fact.state.block?.number;
                let (wallet, token, tx) = position_identity(&fact.fact_key)?;
                (swept.from <= block && block <= swept.to.number).then(|| RecordedPosition {
                    key: fact.fact_key.clone(),
                    wallet,
                    token,
                    tx,
                    block,
                })
            })
            .collect();
        let round = Round {
            provider: swept.provider,
            from: swept.from,
            to: swept.to,
            finalized: swept.finalized,
            flight,
            evidence,
            lacking,
            resolutions,
            late,
            reinclude,
            dropped,
            positions,
            trades_through,
            confirm,
            unconfirmed: None,
        };
        // Owed from here until a round that finishes confirms or retracts them: one whose check
        // fails is never finished, and the cap moved coverage past them.
        self.owed_from = round
            .lacking
            .iter()
            .filter_map(|lacking| match lacking {
                Lacking::Seen { key, block, .. } if round.confirm.contains(key) => Some(*block),
                Lacking::Seen { .. }
                | Lacking::Held(_)
                | Lacking::Lapsed(_)
                | Lacking::Retracted { .. } => None,
            })
            .chain(self.owed_from)
            .min();
        // Every lacking block gets its numbered header: a hash a log showed is no evidence of
        // which fork is final.
        let mut checks = Checks::default();
        let mut retries: HashMap<(BlockHash, LogFilter), usize> = HashMap::new();
        for lacking in &round.lacking {
            checks.headers.insert(lacking.block());
            let Some((subscription, filter)) = self.retry_filter(lacking) else {
                continue;
            };
            let at = *retries
                .entry((lacking.hash(), filter.clone()))
                .or_insert_with(|| {
                    checks.retries.push((
                        lacking.block(),
                        lacking.hash(),
                        subscription,
                        filter,
                        BTreeSet::new(),
                    ));
                    checks.retries.len() - 1
                });
            // A lapsed log was never released: an answer that lacks it proves nothing while
            // another provider may still have it.
            if let (Lacking::Lapsed(log), Some(retry)) = (lacking, checks.retries.get_mut(at)) {
                retry.4.insert(log.log.key);
            }
        }
        if let Some(through) = self.through(&round, &round.evidence.canonical)
            && through < round.to.number
        {
            checks.headers.insert(through);
        }
        checks
            .headers
            .extend(round.reinclude.iter().map(|(_, log)| log.block));
        // The headers of late fills and of resolutions carry the times they are sent with.
        checks.headers.extend(
            round
                .late
                .iter()
                .filter(|log| matches!(log.event, ChainEvent::Fill(_)))
                .chain(&round.resolutions)
                .map(|log| log.block),
        );
        // The headers of the position changes sent pending up to the range's end, and of the
        // drafts of answers still waiting at a final block, show whether their hashes are
        // canonical: the step confirms the one, and the other is given up when a reorg orphaned
        // it. Their blocks need not hold a log the sweep reads, nor be in the range: a change
        // sent before the first step can be below where coverage starts, and a waiting draft
        // holds every step below its block, and the batches behind it, also while the range
        // catches up short of it. Each holds the step below its block until its header is read.
        // Giving a draft up rests on its block's numbered header alone, also where a log showed a
        // hash: that is no evidence of which fork is final.
        checks.headers.extend(
            self.positions_pending
                .values()
                .map(|pending| pending.block)
                .filter(|block| {
                    *block <= round.to.number && !round.evidence.canonical.contains_key(block)
                }),
        );
        checks.headers.extend(
            self.unsent
                .iter()
                .filter(|batch| batch.made == Made::Answered)
                .flat_map(Unsent::drafts)
                .map(|draft| draft.change.block)
                .filter(|block| *block <= round.finalized),
        );
        if checks.headers.is_empty() && checks.retries.is_empty() {
            return self.finish(round, Checked::default()).await;
        }
        let providers = self.sweep_providers();
        let swept_by = round.provider.clone();
        let decoder = Arc::clone(&self.decoder);
        let handle = self.jobs.spawn(async move {
            Done::Checked(finality::check(&providers, &swept_by, &checks, &decoder).await)
        });
        self.sweep_job = Some(handle.id());
        self.sweep = SweepPhase::Checking(Box::new(round));
        Ok(())
    }

    /// Hands a sweep's logs to the sequencer: a log missed live goes out `delayed`, one the
    /// sequencer holds as removed waits for its block's checked header in the second phase, and
    /// one it had forgotten goes on as late, also in the second phase. Counts the subscriptions that missed a log after they went
    /// live, and returns the late logs.
    async fn deliver_swept(
        &mut self,
        provider: &ProviderName,
        blocks: BTreeMap<(BlockNumber, BlockHash), Vec<(Carried, DecodedLog)>>,
    ) -> Result<Vec<DecodedLog>, ChainError> {
        let mut missed: Vec<(Carried, LogKey)> = Vec::new();
        let mut fetched: FetchedBlocks = BTreeMap::new();
        // Below the sequencer's floor a key is forgotten, so a log there was not missed live.
        let floor = self
            .status_head()
            .map(|head| BlockNumber::new(head.get().saturating_sub(RETAINED_BLOCKS)));
        for ((block, hash), logs) in blocks {
            for (carried, log) in logs {
                let Some(subscription) = carried.subscription() else {
                    continue;
                };
                let live_from = self.live_from.get(&carried).copied().flatten();
                if self.sequencer.state(&log.key).is_none()
                    && live_from.is_some_and(|from| block >= from)
                    && floor.is_none_or(|floor| block >= floor)
                {
                    missed.push((carried, log.key));
                }
                fetched
                    .entry((block, hash))
                    .or_default()
                    .push((subscription, log));
            }
        }
        let late = self
            .deliver_blocks(provider, fetched, Fetch::Unchecked)
            .late;
        // A log the sequencer had forgotten was not missed live: its block is past its floor.
        let forgotten: HashSet<LogKey> = late.iter().map(|log| log.key).collect();
        let unseen: BTreeSet<Carried> = missed
            .into_iter()
            .filter(|(_, key)| !forgotten.contains(key))
            .map(|(carried, _)| carried)
            .collect();
        self.release().await?;
        if !unseen.is_empty() {
            self.counters.sweep_found_unseen_total =
                self.counters.sweep_found_unseen_total.saturating_add(1);
            metrics::counter!("sweep_found_unseen_total").increment(1);
        }
        let again = self.unseen.sweep(unseen);
        if let Some(feed) = &self.feed {
            for carried in again {
                if self.subscribed.contains_key(&carried) {
                    feed.resubscribe(carried.id());
                    self.counters.unseen_resubscribes =
                        self.counters.unseen_resubscribes.saturating_add(1);
                }
            }
        }
        Ok(late)
    }

    /// Hands on final logs the sequencer had forgotten, each once by key whichever subscriptions
    /// matched it or however often its range is swept: their legs as delayed final facts, their
    /// transfers to the ledger, in block and log index order. `times` holds the headers the
    /// sweep read for their blocks. A fill confirming a leg S1's cap passed (`Chain::confirming`)
    /// goes again: the cap may have kept its earlier hand-off from being sent. No wallet filter
    /// covers it, so it never reaches the ledger. A lapsed log still owed that one of them passes
    /// in a followed (wallet, token) pair's order is given up and its wallets stalled first
    /// ([`Chain::give_up_passed`]): nothing waits for it, and nothing passes it unflagged. A
    /// transfer whose block is still above the late floor counts as released from then on
    /// ([`Chain::track_retained_late`]).
    async fn apply_late(
        &mut self,
        mut late: Vec<DecodedLog>,
        provider: &ProviderName,
        times: BTreeMap<(BlockNumber, BlockHash), UtcMillis>,
    ) -> Result<(), ChainError> {
        for log in late.iter().filter(|log| !log.removed) {
            self.settle_lapsed(log.block, &log.key);
        }
        let confirms =
            |log: &DecodedLog| leg_key(log).is_some_and(|key| self.confirming.contains(&key));
        late.retain(|log| {
            !log.removed && (!self.late_handed.contains_key(&log.key) || confirms(log))
        });
        late.sort_by_key(|log| (log.block, log.key.log_index));
        late.dedup_by_key(|log| log.key);
        if late.is_empty() {
            return Ok(());
        }
        let passed: BTreeSet<LogKey> = late
            .iter()
            .filter(|log| !confirms(log))
            .flat_map(|log| {
                self.sequencer.lapses_before(log, |wallet| {
                    self.coverage.get(ChainFilter::Wallet(wallet)).is_some()
                })
            })
            .collect();
        self.give_up_passed(&passed);
        self.track_retained_late(&late, provider);
        let confirms =
            |log: &DecodedLog| leg_key(log).is_some_and(|key| self.confirming.contains(&key));
        for log in &late {
            self.late_handed.insert(log.key, log.block);
        }
        let fills: Vec<Release> = late
            .iter()
            .filter(|log| matches!(log.event, ChainEvent::Fill(_)))
            .map(|log| {
                Release::Log(SequencedLog {
                    provider: provider.clone(),
                    subscription: TRADES,
                    log: log.clone(),
                    delayed: true,
                    observed: 0,
                })
            })
            .collect();
        let updates = LegAggregator::new().apply(&fills);
        let unconfirming: Vec<DecodedLog>;
        let ledger: &[DecodedLog] = if self.confirming.is_empty() {
            &late
        } else {
            unconfirming = late.iter().filter(|log| !confirms(log)).cloned().collect();
            &unconfirming
        };
        let out = self.ledger.apply(LedgerLogs::Late {
            provider,
            logs: ledger,
        });
        self.spawn_ledger_requests(out.requests);
        let blocks = bounds(late.iter().map(|log| log.block));
        self.emit(Made::Swept, updates, out.facts, times, blocks)
            .await
    }

    /// Takes the late transfers of `late` whose block is still above the late floor (their block's
    /// S3 refetch was given up before they were seen) as released, in the sequencer and among the
    /// pending logs, before they reach the ledger. A removal notified for one is then retracted
    /// from the ledger before any copy that includes it again, under its own hash or another, is
    /// handed on. A reorg no removal is notified for is found by a sweep whose checked header shows
    /// another hash, which removes it as it does a released log; until then the ledger may hold it
    /// beside the copy that replaces it, which the sweep can hand on first. A fill is never late
    /// above the floor.
    fn track_retained_late(&mut self, late: &[DecodedLog], provider: &ProviderName) {
        let retained: Vec<Release> = late
            .iter()
            .filter(|log| {
                matches!(log.event, ChainEvent::Transfer(_)) && self.sequencer.released_late(log)
            })
            .map(|log| {
                Release::Log(SequencedLog {
                    provider: provider.clone(),
                    subscription: fetch_subscription(Stream::WalletTransfers),
                    log: log.clone(),
                    delayed: true,
                    observed: 0,
                })
            })
            .collect();
        self.pending.track(&retained);
    }

    /// Gives up each lapsed log still owed in `passed`, whose followed (wallet, token) pair a
    /// later late log is about to reach the ledger in: it can no longer come in that pair's
    /// order, so its wallets covered at its block are stalled, as when it is missing, rather
    /// than the later log waiting for it.
    fn give_up_passed(&mut self, passed: &BTreeSet<LogKey>) {
        if passed.is_empty() {
            return;
        }
        let given_up: Vec<SequencedLog> = self
            .pending
            .lapsed()
            .filter(|owed| passed.contains(&owed.log.key) && self.coverage.covers(&owed.log))
            .cloned()
            .collect();
        if !given_up.is_empty() {
            warn!(
                given_up = given_up.len(),
                "later logs reach the ledger before lapsed held logs of their pairs; their wallets are stalled"
            );
        }
        for owed in given_up {
            self.settle_lapsed(owed.log.block, &owed.log.key);
            self.stall_covered_at(&owed.log);
        }
    }

    /// What the swept range `from..=to` lacks: released logs still pending, lapsed held logs
    /// still owed up to `to`, and legs `seen_facts` holds, current or retracted, that are not
    /// pending here. Also the current legs from `seen_from` on that S1's cap passed
    /// (`Chain::cap_passed`), whose keys come back too: once alerted, each still needs confirming
    /// or retracting.
    ///
    /// Seen facts last two hours, the engine's lookup window: past it the pruner deletes them, so
    /// a leg that alerted live and that finality reaches over two hours later lacks nothing here.
    /// It stays pending, and one a reorg took is not retracted either. Sending it again then
    /// would not alert the rules that alerted on it, but every rule without an alert on it would
    /// take it as a new fact and could fire, over the cap.
    fn lacking(
        &self,
        (seen_from, from): (BlockNumber, BlockNumber),
        to: BlockNumber,
        evidence: &Evidence,
        seen: &[SeenFact],
    ) -> (Vec<Lacking>, HashSet<FactKey>) {
        let mut lacking = Vec::new();
        let mut confirm = HashSet::new();
        let mut held = HashSet::new();
        for log in self.pending.logs_between(from, to) {
            if log.log.removed || !self.coverage.covers(&log.log) {
                continue;
            }
            held.extend(leg_key(&log.log));
            if !evidence.keys.contains(&log.log.key) {
                lacking.push(Lacking::Held(log.clone()));
            }
        }
        // Owed from below the range too: finality stays below each (`Chain::through`).
        for log in self.pending.lapsed_through(to) {
            if self.coverage.covers(&log.log) && !evidence.keys.contains(&log.log.key) {
                lacking.push(Lacking::Lapsed(log.clone()));
            }
        }
        for fact in seen {
            let Some(SeenBlock {
                number: block,
                hash: Some(hash),
            }) = fact.state.block
            else {
                continue;
            };
            let Some((wallet, role)) = leg_parts(&fact.fact_key) else {
                continue;
            };
            let key = fact.fact_key.clone();
            if block < seen_from
                || block > to
                || held.contains(&key)
                || evidence.legs.contains(&(key.clone(), hash))
            {
                continue;
            }
            let in_range = block >= from;
            if !fact.retracted {
                if in_range && self.coverage.covers_leg(wallet, role, block) {
                    lacking.push(Lacking::Seen { key, block, hash });
                } else if self.cap_passed(wallet, role, block) {
                    confirm.insert(key.clone());
                    lacking.push(Lacking::Seen { key, block, hash });
                }
            } else if in_range && self.coverage.get(ChainFilter::Wallet(wallet)).is_some() {
                lacking.push(Lacking::Retracted { key, block, hash });
            }
        }
        (lacking, confirm)
    }

    /// Whether S1's cap passed the leg of `wallet` as `role` at `block`: a taker leg below where S1
    /// runs from, which no wallet filter covers. The sweeps no longer fetch S1 there, so nothing
    /// would hand it on again, and an alert sent for it pending would stay pending.
    fn cap_passed(&self, wallet: Wallet, role: Role, block: BlockNumber) -> bool {
        role == Role::Taker
            && !self
                .coverage
                .covers_block(ChainFilter::Wallet(wallet), block)
            && self
                .coverage
                .get(ChainFilter::Trades)
                .is_some_and(|from| block < from)
    }

    /// The subscription and filter to ask another provider for a lacking fact with.
    fn retry_filter(&self, lacking: &Lacking) -> Option<(Subscription, LogFilter)> {
        let trades = self.coverage.get(ChainFilter::Trades).is_some();
        match lacking {
            Lacking::Held(log) | Lacking::Lapsed(log) => match &log.log.event {
                ChainEvent::Fill(_) if trades && log.subscription.stream == Stream::Trades => {
                    self.filters.trades()
                }
                ChainEvent::Fill(fill) => self.filters.fills(&[fill.maker]),
                ChainEvent::Transfer(transfer) => {
                    if self
                        .coverage
                        .get(ChainFilter::Wallet(transfer.from))
                        .is_some()
                    {
                        self.filters.transfers_from(&[transfer.from])
                    } else {
                        self.filters.transfers_to(&[transfer.to])
                    }
                }
                ChainEvent::Resolution(_) | ChainEvent::Settlement(_) => None,
            }
            .map(|filter| (log.subscription, filter)),
            Lacking::Retracted { .. } => None,
            Lacking::Seen { key, .. } => {
                let (wallet, role) = leg_parts(key)?;
                if self.coverage.get(ChainFilter::Wallet(wallet)).is_some() {
                    let fills = fetch_subscription(Stream::WalletFills);
                    self.filters.fills(&[wallet]).map(|filter| (fills, filter))
                } else if trades && role == Role::Taker {
                    self.filters.trades().map(|filter| (TRADES, filter))
                } else {
                    None
                }
            }
        }
    }

    async fn checked(&mut self, checked: Result<Checked, FetchError>) -> Result<(), ChainError> {
        let now = self.clock.now();
        let idle = SweepPhase::Idle {
            next_at: now.saturating_add(SWEEP_EVERY),
        };
        let round = match std::mem::replace(&mut self.sweep, idle) {
            SweepPhase::Checking(round) => round,
            other => {
                self.sweep = other;
                return Ok(());
            }
        };
        match checked {
            Ok(checked) => self.finish(*round, checked).await,
            Err(error) => {
                warn!(%error, "a sweep's blocks could not be checked; it runs again");
                Ok(())
            }
        }
    }

    /// The last block `round` delivered whole: its last block, below a block whose swept logs a
    /// removal dropped, one removed while it was out, and one answered from another fork.
    fn delivered(
        &self,
        round: &Round,
        canonical: &BTreeMap<BlockNumber, BlockHash>,
    ) -> Option<BlockNumber> {
        let removed = round
            .flight
            .removed
            .iter()
            .filter(|(hash, block)| canonical.get(block) == Some(hash))
            .map(|(_, block)| *block);
        // A checked header that shows another hash than the swept logs did means the provider
        // answered from another fork there: what the final block holds is not known yet.
        let off_fork = round
            .evidence
            .canonical
            .iter()
            .filter(|(block, hash)| canonical.get(block) != Some(hash))
            .map(|(block, _)| *block);
        let mut delivered = round.to.number;
        for cap in round.dropped.into_iter().chain(removed).chain(off_fork) {
            delivered = delivered.min(previous(cap)?);
        }
        Some(delivered)
    }

    /// Where the finality step of `round` may go: through what it delivered whole, below the
    /// sequencer's lowest held block, below a lapsed held log still owed to the ledger, below what
    /// the ledger holds, below a leg it still owes a confirmation and below every filter that
    /// started since it was planned.
    fn through(
        &self,
        round: &Round,
        canonical: &BTreeMap<BlockNumber, BlockHash>,
    ) -> Option<BlockNumber> {
        let mut through = self.delivered(round, canonical)?;
        let caps = self
            .sequencer
            .lowest_held_block()
            .into_iter()
            .chain(
                self.unsent
                    .iter()
                    .filter_map(|batch| batch.blocks.map(|(lowest, _)| lowest)),
            )
            .chain(self.fills_owed.iter().map(|row| row.block))
            .chain(self.doubtful.values().map(|doubt| doubt.block))
            .chain(
                self.pending
                    .lapsed()
                    .filter(|log| self.coverage.covers(&log.log))
                    .map(|log| log.log.block),
            )
            .chain(self.ledger.held_from())
            .chain(round.unconfirmed)
            .chain(
                self.coverage
                    .filters()
                    .filter(|filter| !round.flight.started.contains(filter))
                    .filter_map(|filter| self.coverage.get(filter)),
            );
        for cap in caps {
            through = through.min(previous(cap)?);
        }
        (through >= round.from).then_some(through)
    }

    /// Settles a checked round: retracts what a reorg took, counts what a provider left out,
    /// hands the ledger the position changes the engine recorded, confirms the range's pending
    /// legs and position changes, sends its resolutions and then its finality step.
    async fn finish(&mut self, mut round: Round, mut checked: Checked) -> Result<(), ChainError> {
        let now = self.clock.now();
        for header in checked.headers.values() {
            self.times.record(*header);
        }
        let headers: BTreeMap<BlockNumber, BlockHash> = checked
            .headers
            .iter()
            .map(|(number, header)| (*number, header.hash))
            .collect();
        let mut canonical = round.evidence.canonical.clone();
        canonical.extend(headers.iter().map(|(number, hash)| (*number, *hash)));
        let refetched = std::mem::take(&mut checked.refetched);
        let found = Evidence::of(refetched.iter().map(|(_, _, log)| log));
        // Only a live copy recovers a lapsed log: one marked removed is never handed on, and one
        // that does not decode never came this far.
        let recovered: HashSet<LogKey> = refetched
            .iter()
            .filter(|(_, _, log)| !log.removed)
            .map(|(_, _, log)| log.key)
            .collect();
        let mut missing = 0_u64;
        let mut lapsed_missing = 0_u64;
        let mut retracted = Vec::new();
        let mut unconfirmed: Option<BlockNumber> = None;
        for lacking in &round.lacking {
            let Some(canonical_hash) = headers.get(&lacking.block()) else {
                continue;
            };
            let reorged = *canonical_hash != lacking.hash();
            match lacking {
                Lacking::Held(log) => {
                    if !self.pending.holds(log.log.block, &log.log.key) {
                        continue;
                    }
                    if reorged {
                        let mut removed = log.log.clone();
                        removed.removed = true;
                        let _arrival =
                            self.sequencer
                                .on_log(&log.provider, log.subscription, removed);
                    } else if !found.keys.contains(&log.log.key) {
                        missing = missing.saturating_add(1);
                    }
                }
                Lacking::Seen { key, block, hash } => {
                    if reorged {
                        if !round.evidence.leg_keys.contains(key) {
                            retracted.push((key.clone(), *block, *hash));
                        }
                    } else if !found.legs.contains(&(key.clone(), *hash)) {
                        missing = missing.saturating_add(1);
                        if round.confirm.contains(key) {
                            unconfirmed =
                                Some(unconfirmed.map_or(*block, |lowest| lowest.min(*block)));
                        }
                    }
                }
                // Never released, so only the ledger lacks it: a canonical hash that still lacks
                // it leaves the wallets' positions unknown, never `Known` and wrong. A log found
                // goes on late below, which settles it.
                Lacking::Lapsed(log) => {
                    if reorged {
                        self.settle_lapsed(log.log.block, &log.log.key);
                    } else if !recovered.contains(&log.log.key) {
                        missing = missing.saturating_add(1);
                        if self.settle_lapsed(log.log.block, &log.log.key) {
                            lapsed_missing = lapsed_missing.saturating_add(1);
                            self.stall_covered_at(&log.log);
                        }
                    }
                }
                // The engine holds the leg retracted already; its stored row goes too, also when
                // its retraction was still owed when the process stopped.
                Lacking::Retracted { key, block, hash } => {
                    if reorged {
                        self.owe_retraction(key, *block, *hash);
                    }
                }
            }
        }
        round.unconfirmed = unconfirmed;
        self.owed_from = unconfirmed;
        if lapsed_missing > 0 {
            warn!(
                lapsed_missing,
                "lapsed held logs are missing under canonical hashes; their wallets are stalled"
            );
        }
        if missing > 0 {
            warn!(
                missing,
                "a sweep lacks logs under canonical hashes; nothing is retracted"
            );
            self.counters.sweep_missing_total =
                self.counters.sweep_missing_total.saturating_add(missing);
            metrics::counter!("sweep_missing_total").increment(missing);
        }
        self.final_through = Some(round.to.number);
        self.checked_blocks = checked
            .headers
            .iter()
            .filter(|(number, _)| **number <= round.finalized)
            .map(|(number, header)| (*number, header.hash))
            .collect();
        self.confirming = std::mem::take(&mut round.confirm);
        let mut settled = match self.redeliver(&round, refetched).await {
            Ok(refetched_late) => {
                let mut late = std::mem::take(&mut round.late);
                late.extend(refetched_late);
                let reinclude = std::mem::take(&mut round.reinclude);
                let disputed = disputed(&round, &checked, &late, &reinclude);
                late.extend(self.reinclude(&round, &checked, reinclude).await?);
                // Not final after all: such a log waits for a sweep of its canonical block, which
                // finality stays below (`delivered`).
                late.retain(|log| !gone(&round, &checked, log));
                let times = checked
                    .headers
                    .iter()
                    .map(|(number, header)| ((*number, header.hash), header.time))
                    .collect();
                let applied = self.apply_late(late, &round.provider, times).await;
                if applied.is_ok()
                    && let Some(through) = Self::trades_judged_through(&round, disputed)
                {
                    self.trades_delivered(through);
                }
                applied
            }
            Err(error) => Err(error),
        };
        self.checked_blocks.clear();
        self.confirming.clear();
        if settled.is_ok() {
            settled = self
                .settle(&round, retracted, &canonical, &checked.headers, now)
                .await;
        }
        self.final_through = None;
        settled
    }

    /// Includes again the swept logs the sequencer held as removed whose block's checked header
    /// shows their hash, unless a removal orphaned the hash while the round was out or no running
    /// filter covers them any more. Returns the logs the sequencer had forgotten.
    async fn reinclude(
        &mut self,
        round: &Round,
        checked: &Checked,
        logs: Vec<(Subscription, DecodedLog)>,
    ) -> Result<Vec<DecodedLog>, ChainError> {
        let mut blocks = FetchedBlocks::new();
        for (subscription, log) in logs {
            let hash = log.key.block_hash;
            let canonical = checked.headers.get(&log.block).map(|header| header.hash);
            if canonical == Some(hash)
                && !round.flight.removed.contains_key(&hash)
                && self.coverage.covers(&log)
            {
                blocks
                    .entry((log.block, hash))
                    .or_default()
                    .push((subscription, log));
            }
        }
        if blocks.is_empty() {
            return Ok(Vec::new());
        }
        // The checked header includes each block again before any of its logs is fetched, which
        // the orphan would drop: by every log of it held as removed, else, where the sweep left
        // those out, by its first log, taken as live.
        for logs in blocks.values() {
            let removed: Vec<&(Subscription, DecodedLog)> = logs
                .iter()
                .filter(|(_, log)| self.sequencer.state(&log.key) == Some(LogState::Removed))
                .collect();
            let first = logs.iter().min_by_key(|(_, log)| log.key.log_index);
            let including = if removed.is_empty() {
                first.into_iter().collect()
            } else {
                removed
            };
            for (subscription, log) in including {
                // Taken as live only to include the block again: no socket brought it.
                if self.sequencer.state(&log.key).is_none() {
                    self.found_unseen.insert(log.key, log.block);
                }
                let _arrival = self
                    .sequencer
                    .on_log(&round.provider, *subscription, log.clone());
            }
        }
        let late = self
            .deliver_blocks(&round.provider, blocks, Fetch::Checked)
            .late;
        self.release().await?;
        Ok(late)
    }

    /// Hands what another provider returned for a lacking block to the sequencer like the
    /// sweep's own logs: a log the swept provider left out is present, so a recorded fact only
    /// the other provider had is confirmed, and reaches the ledger, before the step. A leg S1's
    /// cap passed is taken only when it confirms one alerted (`Chain::confirming`). Returns the
    /// logs the sequencer had forgotten, which go on with the sweep's own late logs.
    async fn redeliver(
        &mut self,
        round: &Round,
        refetched: Vec<(ProviderName, Subscription, DecodedLog)>,
    ) -> Result<Vec<DecodedLog>, ChainError> {
        let cursor = self.cursor.map(|cursor| cursor.number);
        let mut keys = HashSet::new();
        let mut blocks: BTreeMap<ProviderName, FetchedBlocks> = BTreeMap::new();
        for (provider, subscription, log) in refetched {
            let behind = cursor.is_some_and(|cursor| log.block <= cursor);
            // A block a removal orphaned while the round was out is not taken from anyone.
            let orphaned = round.flight.removed.contains_key(&log.key.block_hash);
            // A leg S1's cap passed is taken only to confirm the one alerted.
            let confirms = leg_key(&log).is_some_and(|key| self.confirming.contains(&key));
            if log.removed
                || orphaned
                || behind
                || log.block > round.to.number
                || !(self.coverage.covers(&log) || confirms)
                || !keys.insert((subscription, log.key))
            {
                continue;
            }
            blocks
                .entry(provider)
                .or_default()
                .entry((log.block, log.key.block_hash))
                .or_default()
                .push((subscription, log));
        }
        let mut late = Vec::new();
        if blocks.is_empty() {
            return Ok(late);
        }
        for (provider, blocks) in blocks {
            late.extend(self.deliver_blocks(&provider, blocks, Fetch::Checked).late);
        }
        self.release().await?;
        Ok(late)
    }

    /// Hands fetched logs to the sequencer block by block and, within a block, in log index
    /// order across subscriptions, so a wallet's fills and transfers go in as they happened:
    /// the sequencer releases what is ready as it arrives.
    fn deliver_blocks(
        &mut self,
        provider: &ProviderName,
        blocks: FetchedBlocks,
        fetch: Fetch,
    ) -> Fetched {
        let mut all = Fetched::default();
        for ((_, hash), mut logs) in blocks {
            logs.sort_by_key(|(_, log)| log.key.log_index);
            let mut runs: Vec<(Subscription, Vec<DecodedLog>)> = Vec::new();
            for (subscription, log) in logs {
                match runs.last_mut() {
                    Some((last, run)) if *last == subscription => run.push(log),
                    _ => runs.push((subscription, vec![log])),
                }
            }
            for (subscription, run) in runs {
                let fetched = self.fetched_block(provider, subscription, hash, run, fetch);
                all.new = all.new.saturating_add(fetched.new);
                all.late.extend(fetched.late);
            }
        }
        all
    }

    /// Hands one block's fetched logs of `subscription` to the sequencer. A checked fetch includes
    /// a log the sequencer holds as removed again first; an unchecked one never does.
    fn fetched_block(
        &mut self,
        provider: &ProviderName,
        subscription: Subscription,
        hash: BlockHash,
        logs: Vec<DecodedLog>,
        fetch: Fetch,
    ) -> Fetched {
        if fetch == Fetch::Checked {
            for log in &logs {
                if self.sequencer.state(&log.key) == Some(LogState::Removed) {
                    let _arrival = self.sequencer.on_log(provider, subscription, log.clone());
                }
            }
        }
        self.sequencer
            .on_fetched(provider, subscription, hash, logs)
    }

    async fn settle(
        &mut self,
        round: &Round,
        retracted: Vec<(FactKey, BlockNumber, BlockHash)>,
        canonical: &BTreeMap<BlockNumber, BlockHash>,
        headers: &BTreeMap<BlockNumber, ChainBlock>,
        now: UtcMillis,
    ) -> Result<(), ChainError> {
        self.recovered(round, canonical);
        self.drain(round, canonical);
        self.release().await?;
        for (key, block, hash) in retracted {
            self.pending.forget_leg(&key);
            self.owe_retraction(&key, block, hash);
            let envelope = retraction(
                now,
                chain_source(&round.provider),
                key,
                RetractReason::Reorg,
                Finality::Final,
            );
            self.send(FactsItem::Fact(Box::new(envelope))).await?;
        }
        self.store_fills().await;
        self.give_up_orphaned(headers);
        self.send_unsent().await?;
        // Every log at or below the bound has reached the ledger: it judges the recorded changes
        // there before the step, which a retraction it makes goes out before and a hold it takes
        // stops. The step goes no further than the bound, also when the ledger released a hold:
        // a key above the bound comes in a later round, before the step passes it.
        let Some(bound) = self.through(round, canonical) else {
            return Ok(());
        };
        let recorded: Vec<RecordedPosition> = round
            .positions
            .iter()
            .filter(|position| position.block <= bound)
            .cloned()
            .collect();
        let out = self.ledger.recorded(&recorded, bound);
        self.take_ledger(out, Made::Answered).await?;
        let through = self
            .through(round, canonical)
            .map(|through| through.min(bound))
            .and_then(|through| self.below_unconfirmed(through, canonical))
            .filter(|through| *through >= round.from);
        let through_block = through.and_then(|through| {
            if through == round.to.number {
                Some(round.to)
            } else {
                headers.get(&through).copied()
            }
        });
        let Some(through_block) = through_block else {
            return Ok(());
        };
        let through = through_block.number;
        for (block, envelope) in self.pending.take_legs_through(through) {
            let hash = match &envelope.kind {
                EventKind::TradeLeg(leg) => leg.block_hash,
                _ => None,
            };
            if hash.is_some() && hash == canonical.get(&block).copied() {
                let confirmed = Envelope {
                    id: EventId::new(now),
                    observed_at: now,
                    finality: Finality::Final,
                    ..envelope
                };
                self.send(FactsItem::Fact(Box::new(confirmed))).await?;
            }
        }
        let mut positions: Vec<PendingPosition> = self
            .positions_pending
            .extract_if(|_, pending| pending.block <= through)
            .map(|(_, pending)| pending)
            .collect();
        positions.sort_unstable_by(|first, second| {
            (first.block, &first.envelope.fact_key).cmp(&(second.block, &second.envelope.fact_key))
        });
        for pending in positions {
            if canonical.get(&pending.block) == Some(&pending.hash) {
                let confirmed = Envelope {
                    id: EventId::new(now),
                    observed_at: now,
                    finality: Finality::Final,
                    ..pending.envelope
                };
                self.send(FactsItem::Fact(Box::new(confirmed))).await?;
            }
        }
        for log in round.resolutions.iter().filter(|log| log.block <= through) {
            if let ChainEvent::Resolution(resolution) = &log.event {
                // The sweep read the header of every resolution's block.
                let Some(header) = headers.get(&log.block) else {
                    error!(
                        block = log.block.get(),
                        "a resolution's block header is unknown; it is not sent"
                    );
                    continue;
                };
                let block = ChainBlock {
                    number: log.block,
                    hash: log.key.block_hash,
                    time: header.time,
                };
                self.resolve(resolution.clone().at(log.key.tx, block));
            }
        }
        let positions = self.ledger.finalize(through);
        self.send(FactsItem::Finality(FinalityCommit {
            through_block,
            positions,
        }))
        .await?;
        self.cursor = Some(through_block);
        self.sequencer.prune_through(through);
        self.legs.prune_through(through);
        self.bases.retain(|_, (block, _)| *block > through);
        self.late_handed.retain(|_, block| *block > through);
        self.found_unseen.retain(|_, block| *block > through);
        self.trades_dropped = self
            .trades_dropped
            .filter(|(_, highest)| *highest > through);
        self.covered_dropped.retain(|_, (lowest, highest)| {
            *lowest = (*lowest).max(next(through));
            *highest > through
        });
        self.pending.prune_through(through);
        let caught_up = through == round.to.number && round.to.number < round.finalized;
        self.sweep = SweepPhase::Idle {
            next_at: if caught_up {
                now
            } else {
                now.saturating_add(SWEEP_EVERY)
            },
        };
        if self
            .status_head()
            .is_some_and(|head| head.get().saturating_sub(through.get()) <= PENDING_CAP_BLOCKS)
        {
            self.stalled.clear();
        }
        Ok(())
    }

    /// `through`, or right below the lowest position change sent pending at or below it whose
    /// block `canonical` holds no hash of: one sent while the round's check was out, at a block it
    /// read no header of. A later round reads that header and confirms the change before its step
    /// passes the block.
    fn below_unconfirmed(
        &self,
        through: BlockNumber,
        canonical: &BTreeMap<BlockNumber, BlockHash>,
    ) -> Option<BlockNumber> {
        let unknown = self
            .positions_pending
            .values()
            .map(|pending| pending.block)
            .filter(|block| *block <= through && !canonical.contains_key(block))
            .min();
        match unknown {
            Some(block) => previous(block),
            None => Some(through),
        }
    }

    /// Gives up the position drafts of answers whose block's numbered header, from a provider
    /// final through it, shows another hash; a log's hash never does. No provider need serve the
    /// header of an orphaned block, and their batch would hold the facts lane and finality until
    /// one did. Nothing makes a draft of a released log at an orphaned hash wait that long: the
    /// pending cap drops its batch.
    fn give_up_orphaned(&mut self, headers: &BTreeMap<BlockNumber, ChainBlock>) {
        let mut orphaned = 0_usize;
        for batch in &mut self.unsent {
            if batch.made != Made::Answered {
                continue;
            }
            let before = batch.positions.len();
            batch.positions.retain(|fact| match fact {
                PositionFact::Changed(draft) => headers
                    .get(&draft.change.block)
                    .is_none_or(|header| header.hash == draft.block_hash),
                PositionFact::Retracted { .. } | PositionFact::Ready(_) => true,
            });
            let dropped = before.saturating_sub(batch.positions.len());
            if dropped > 0 {
                orphaned = orphaned.saturating_add(dropped);
                // An answer's batch holds no logs: its facts are all its blocks.
                batch.blocks = bounds(batch.positions.iter().filter_map(fact_block));
            }
        }
        if orphaned == 0 {
            return;
        }
        warn!(
            orphaned,
            "position drafts at a block hash a reorg orphaned are given up"
        );
        let orphaned = u64::try_from(orphaned).unwrap_or(u64::MAX);
        self.counters.orphaned_drafts = self.counters.orphaned_drafts.saturating_add(orphaned);
        metrics::counter!("chain_orphaned_drafts_total").increment(orphaned);
    }

    /// Publishes a final resolution. A broadcast never waits, so a lifecycle that lags loses its
    /// oldest resolutions rather than holding back the chain task, and a receiver that
    /// subscribes later still gets the next ones.
    fn resolve(&self, resolution: ChainResolution) {
        let Some(sender) = &self.resolutions else {
            return;
        };
        if sender.send(resolution).is_err() {
            warn!("no lifecycle receiver took a chain resolution");
        }
    }

    // --- releases and facts ---

    async fn release(&mut self) -> Result<(), ChainError> {
        self.pending.owe(self.sequencer.take_lapsed());
        let mut released = self.sequencer.drain();
        if released.is_empty() {
            return Ok(());
        }
        if !self.found_unseen.is_empty() {
            for release in &mut released {
                if let Release::Log(log) = release
                    && self.found_unseen.remove(&log.log.key).is_some()
                {
                    log.delayed = true;
                }
            }
        }
        for release in &released {
            // The ledger undoes a removed log, so a late copy of it is new to it again: once the
            // late floor passes its block, a sweep finds it canonical as a late log, not through
            // the sequencer.
            if let Release::Removed(log) = release {
                self.late_handed.remove(&log.log.key);
            }
        }
        self.pending.track(&released);
        let updates = self.legs.apply(&released);
        let out = self.ledger.apply(LedgerLogs::Released(&released));
        self.spawn_ledger_requests(out.requests);
        let blocks = bounds(released.iter().map(|release| match release {
            Release::Log(log) | Release::Removed(log) => log.log.block,
            Release::Lapsed(pair) => pair.block,
            Release::GaveUp(refetch) => refetch.block,
        }));
        self.emit(Made::Released, updates, out.facts, BTreeMap::new(), blocks)
            .await
    }

    /// Runs the requests the ledger handed back and queues its facts as one batch `made` made,
    /// after every batch before it.
    async fn take_ledger(&mut self, out: LedgerOutput, made: Made) -> Result<(), ChainError> {
        self.spawn_ledger_requests(out.requests);
        self.emit(made, Vec::new(), out.facts, BTreeMap::new(), None)
            .await
    }

    /// Queues leg updates and `positions` as one batch, with the block times already known for
    /// it, and sends what can go. `blocks` are those of the logs that made it; the batch's
    /// bounds take in its position facts' too.
    async fn emit(
        &mut self,
        made: Made,
        updates: Vec<LegUpdate>,
        positions: Vec<PositionFact>,
        times: BTreeMap<(BlockNumber, BlockHash), UtcMillis>,
        blocks: Option<(BlockNumber, BlockNumber)>,
    ) -> Result<(), ChainError> {
        self.queue(made, updates, positions, times, blocks);
        self.send_unsent().await
    }

    /// Queues leg updates and `positions` as one batch, as [`Chain::emit`] does, without sending.
    /// False when there is nothing to queue.
    fn queue(
        &mut self,
        made: Made,
        updates: Vec<LegUpdate>,
        positions: Vec<PositionFact>,
        times: BTreeMap<(BlockNumber, BlockHash), UtcMillis>,
        blocks: Option<(BlockNumber, BlockNumber)>,
    ) -> bool {
        if updates.is_empty() && positions.is_empty() {
            return false;
        }
        let blocks = bounds(
            blocks
                .into_iter()
                .flat_map(|(lowest, highest)| [lowest, highest])
                .chain(positions.iter().filter_map(fact_block)),
        );
        let checked = updates
            .iter()
            .filter_map(|update| match update {
                LegUpdate::Revised { leg, .. } => Some((leg.block, leg.block_hash?)),
                LegUpdate::Retracted { .. } | LegUpdate::Invalid { .. } => None,
            })
            .filter(|at| self.checked_blocks.contains(at))
            .collect();
        let mut wallet_covered = HashMap::new();
        for update in &updates {
            let LegUpdate::Revised { leg, .. } = update else {
                continue;
            };
            let follow = match made {
                Made::Released => self
                    .coverage
                    .covers_block(ChainFilter::Wallet(leg.wallet), leg.block)
                    .then(|| self.follow_of(leg.wallet)),
                Made::Swept => self.dropped_cover(leg.wallet, leg.block),
                Made::Answered => None,
            };
            if let Some(follow) = follow {
                wallet_covered.insert(leg.fact_key(ChainId::POLYGON), follow);
            }
        }
        self.unsent.push_back(Unsent {
            made,
            updates,
            positions,
            final_through: self
                .final_through
                .or(self.cursor.map(|cursor| cursor.number)),
            checked,
            in_sweep: self.final_through.is_some(),
            times,
            blocks,
            waited: false,
            acks: Vec::new(),
            unchanged_only: HashSet::new(),
            wallet_covered,
        });
        true
    }

    /// Sends the waiting batches in order, each once its legs' block headers are known. Headers
    /// not remembered are read by a job, so a slow or rate-limited provider never holds the task
    /// back; the batch, and every later one, waits for it, and finality stays below their legs.
    async fn send_unsent(&mut self) -> Result<(), ChainError> {
        while let Some(front) = self.unsent.front_mut() {
            let mut missing = BTreeSet::new();
            for (block, hash) in front.leg_blocks() {
                if front.times.contains_key(&(block, hash)) {
                    continue;
                }
                match self.times.get(block).filter(|header| header.hash == hash) {
                    Some(header) => {
                        front.times.insert((block, hash), header.time);
                    }
                    None => {
                        missing.insert(hash);
                    }
                }
            }
            if !missing.is_empty() {
                self.spawn_headers(missing);
                self.late_waited();
                return Ok(());
            }
            let Some(mut batch) = self.unsent.pop_front() else {
                break;
            };
            if let Err(error) = self.seed_revisions(&batch.updates, &batch.positions).await {
                warn!(%error, "recorded revisions could not be read; the facts wait");
                self.store_failed();
                batch.waited = true;
                self.unsent.push_front(batch);
                self.late_waited();
                return Ok(());
            }
            if batch.waited && !self.recap_trades().await {
                self.unsent.push_front(batch);
                return Ok(());
            }
            // A sweep can hand a log the sockets never brought to the sequencer inside its window,
            // released rather than late, while a socket that lags the chain keeps its head there
            // without a gap: that log obeys the hour too.
            let swept_or_released = matches!(batch.made, Made::Swept | Made::Released);
            if swept_or_released && !self.cap_late_trades(&batch).await {
                self.unsent.push_front(batch);
                return Ok(());
            }
            if swept_or_released {
                // A late leg no running filter covers by the time it can go is not sent: S1's
                // cap passed it while it waited, or its filter stopped. A released leg was
                // covered when it came, and a rule may match it whatever filter brought it, as
                // one with no wallet selector does a maker leg: only S1's hour stops it, as a
                // taker leg no filter covers over an hour below the newest head that S1 alone
                // brought (`Unsent::wallet_covered`). One the engine
                // holds, which went out before, still goes unchanged, to confirm what went out;
                // changed, it would be a new fact for every rule without an alert on it, over
                // the cap.
                let (coverage, recorded) = (&self.coverage, &self.recorded);
                let (made, head) = (batch.made, self.newest_head());
                let wallet_covered = &batch.wallet_covered;
                let mut unchanged_only = HashSet::new();
                batch.updates.retain(|update| match update {
                    LegUpdate::Revised { leg, .. } => {
                        let key = leg.fact_key(ChainId::POLYGON);
                        let stopped = !coverage.covers_leg(leg.wallet, leg.role, leg.block)
                            && !wallet_covered.contains_key(&key)
                            && (made == Made::Swept
                                || leg.role == Role::Taker
                                    && head.is_some_and(|head| {
                                        capped_start(leg.block, head).1.is_some()
                                    }));
                        if !stopped {
                            return true;
                        }
                        let held = recorded.contains_key(&key);
                        if held {
                            unchanged_only.insert(key);
                        }
                        held
                    }
                    LegUpdate::Retracted { .. } | LegUpdate::Invalid { .. } => true,
                });
                batch.unchanged_only = unchanged_only;
            }
            self.send_batch(batch).await?;
        }
        Ok(())
    }

    /// Caps S1 at the newest head a provider shows before a swept or released `batch` goes when it
    /// holds an S1 leg over an hour below that head, as a sweep judging S1's cap would: a trade the
    /// live provider left out, found by a sweep that lags, obeys the same hour as one S1 missed live,
    /// so it is not sent and lies in the cap's `BackfillCap` gap. A leg a wallet filter covers is
    /// never capped, nor a released one a wallet filter covered when it was released
    /// (`Unsent::wallet_covered`), nor one the engine holds (`Chain::recorded`, read for the
    /// batch), which alerted when it first went out. False when the gap could not be recorded.
    async fn cap_late_trades(&mut self, batch: &Unsent) -> bool {
        let Some(head) = self.newest_head() else {
            return true;
        };
        let old = batch.updates.iter().any(|update| match update {
            LegUpdate::Revised { leg, .. } => {
                let key = leg.fact_key(ChainId::POLYGON);
                leg.role == Role::Taker
                    && self.coverage.covers_block(ChainFilter::Trades, leg.block)
                    && !self
                        .coverage
                        .covers_block(ChainFilter::Wallet(leg.wallet), leg.block)
                    && !batch.wallet_covered.contains_key(&key)
                    && !self.recorded.contains_key(&key)
                    && capped_start(leg.block, head).1.is_some()
            }
            LegUpdate::Retracted { .. } | LegUpdate::Invalid { .. } => false,
        });
        let cursor = self.cursor.map(|cursor| cursor.number);
        match (old, self.coverage.start(ChainFilter::Trades, cursor)) {
            (true, Some(start)) => match capped_start(start, head) {
                (capped, Some(left_out)) => self.cap_trades(capped, left_out).await,
                (_, None) => true,
            },
            _ => true,
        }
    }

    /// Marks the late batches still queued as waited: they go no sooner than the next try, and
    /// S1's cap is judged again before each goes.
    fn late_waited(&mut self) {
        for batch in &mut self.unsent {
            if batch.made == Made::Swept {
                batch.waited = true;
            }
        }
    }

    /// Reads the headers of the `missing` block hashes, first from the provider that served the
    /// last ones, unless a read is already out. A header is read by hash, since the block at a
    /// leg's height may since be another fork's, with another time.
    fn spawn_headers(&mut self, missing: BTreeSet<BlockHash>) {
        if self.header_job.is_some() {
            return;
        }
        let mut providers = self.providers.clone();
        if let Some(served) = &self.headers_from {
            providers.sort_by_key(|provider| provider.config().name() != served);
        }
        let handle = self.jobs.spawn(async move {
            let read = on_first(&providers, |provider| {
                let missing = &missing;
                async move {
                    let mut headers = Vec::with_capacity(missing.len());
                    for hash in missing {
                        headers.push(backfill::header(&provider, *hash).await?);
                    }
                    Ok(headers)
                }
            })
            .await;
            Done::Headers(read)
        });
        self.header_job = Some(handle.id());
    }

    /// Remembers the headers a job read and sends what can go. A read that failed leaves the
    /// batches waiting for the next tick.
    async fn headers_read(
        &mut self,
        read: Result<(ProviderName, Vec<ChainBlock>), FetchError>,
    ) -> Result<(), ChainError> {
        match read {
            Ok((provider, headers)) => {
                self.headers_from = Some(provider);
                // A batch keeps its headers itself: one far below the head is not remembered.
                for header in headers {
                    for batch in &mut self.unsent {
                        if batch.has_leg_at(&header) {
                            batch
                                .times
                                .entry((header.number, header.hash))
                                .or_insert(header.time);
                        }
                    }
                    self.times.record(header);
                }
                self.send_unsent().await
            }
            Err(error) => {
                warn!(%error, "block headers for facts could not be read; the facts wait");
                Ok(())
            }
        }
    }

    /// Sends one batch's leg updates, then its position facts, the drafts among them completed
    /// like legs: their markets enriched in one lookup with the legs'. Stores the fills of
    /// followed wallets. Every leg's and draft's block time is in `batch.times`.
    async fn send_batch(&mut self, batch: Unsent) -> Result<(), ChainError> {
        let Unsent {
            made,
            updates,
            positions,
            final_through,
            checked,
            in_sweep,
            times,
            acks,
            unchanged_only,
            ..
        } = batch;
        let now = self.clock.now();
        let mut tokens: Vec<TokenId> = updates
            .iter()
            .filter_map(|update| match update {
                LegUpdate::Revised { leg, .. } if leg.market == MarketLink::Unknown => {
                    Some(leg.token)
                }
                LegUpdate::Revised { .. }
                | LegUpdate::Retracted { .. }
                | LegUpdate::Invalid { .. } => None,
            })
            .chain(positions.iter().filter_map(|fact| match fact {
                PositionFact::Changed(draft) if draft.change.market == MarketLink::Unknown => {
                    Some(draft.change.token)
                }
                PositionFact::Changed(_)
                | PositionFact::Retracted { .. }
                | PositionFact::Ready(_) => None,
            }))
            .collect();
        tokens.sort_unstable();
        tokens.dedup();
        let markets: HashMap<TokenId, MarketLink> = if tokens.is_empty() {
            HashMap::new()
        } else {
            let links = self.resolver.markets(&tokens).await;
            tokens.into_iter().zip(links).collect()
        };
        let mut envelopes = Vec::with_capacity(updates.len() + positions.len());
        let mut fills = Vec::new();
        let retracted = if in_sweep {
            Finality::Final
        } else {
            Finality::Pending
        };
        for update in updates {
            match update {
                LegUpdate::Revised {
                    leg,
                    revision,
                    provider,
                    delayed,
                } => {
                    let mut leg = *leg;
                    let at = leg.block_hash.map(|hash| (leg.block, hash));
                    let Some(occurred_at) = at.and_then(|at| times.get(&at).copied()) else {
                        // send_unsent reads every leg's header before it sends a batch.
                        error!(
                            block = leg.block.get(),
                            "a leg's block time is unknown; it is not sent"
                        );
                        continue;
                    };
                    let fact_key = leg.fact_key(ChainId::POLYGON);
                    let revision = self
                        .bases
                        .get(&fact_key)
                        .map_or(revision, |(_, base)| base.saturating_add(revision));
                    if leg.market == MarketLink::Unknown
                        && let Some(link) = markets.get(&leg.token)
                    {
                        leg.market = link.clone();
                    }
                    let proven = leg
                        .block_hash
                        .is_some_and(|hash| checked.contains(&(leg.block, hash)));
                    let finality =
                        if proven || final_through.is_some_and(|through| leg.block <= through) {
                            Finality::Final
                        } else {
                            Finality::Pending
                        };
                    let row = if self.coverage.get(ChainFilter::Wallet(leg.wallet)).is_some() {
                        fill_row(&leg, revision, occurred_at, FillState::Current)
                    } else {
                        None
                    };
                    let block = leg.block;
                    let hash = leg.block_hash;
                    let envelope = Envelope {
                        schema: SchemaVersion::V1,
                        id: EventId::new(now),
                        fact_key,
                        revision,
                        scope: Scope::Public,
                        source: SourceRef::Chain {
                            provider: provider.to_string(),
                        },
                        occurred_at,
                        observed_at: now,
                        finality,
                        delayed,
                        kind: EventKind::TradeLeg(leg),
                    };
                    if unchanged_only.contains(&envelope.fact_key) {
                        let unchanged =
                            self.recorded
                                .get(&envelope.fact_key)
                                .is_some_and(|recorded| {
                                    hash == Some(recorded.hash)
                                        && content_hash(&envelope).as_ref()
                                            == Some(&recorded.content)
                                });
                        // Changed covers any field of the payload, the market's metadata too:
                        // one resolved or edited after the live alert drops the leg as well.
                        if !unchanged {
                            warn!(
                                fact_key = %envelope.fact_key,
                                "a leg S1's cap passed changed since it went out; it stays \
                                 pending, in the cap's gap"
                            );
                            self.recorded.remove(&envelope.fact_key);
                            continue;
                        }
                    }
                    let Some(envelope) = self.doubt(envelope, block, hash) else {
                        continue;
                    };
                    fills.extend(row);
                    self.pending.leg(&envelope, block);
                    envelopes.push(envelope);
                }
                LegUpdate::Retracted { id, provider } => {
                    let key = id.fact_key(ChainId::POLYGON);
                    self.doubtful.remove(&key);
                    self.recorded.remove(&key);
                    if let Some(envelope) = self.pending.forget_leg(&key)
                        && let EventKind::TradeLeg(leg) = &envelope.kind
                        && self.coverage.get(ChainFilter::Wallet(leg.wallet)).is_some()
                    {
                        fills.extend(fill_row(
                            leg,
                            ANY_REVISION,
                            envelope.occurred_at,
                            FillState::Retracted,
                        ));
                    }
                    envelopes.push(retraction(
                        now,
                        chain_source(&provider),
                        key,
                        RetractReason::Reorg,
                        retracted,
                    ));
                }
                LegUpdate::Invalid { id, error } => {
                    warn!(%error, leg = %id.fact_key(ChainId::POLYGON), "a leg's fills make no leg");
                }
            }
        }
        for fact in positions {
            match fact {
                PositionFact::Changed(draft) => {
                    let (block, hash) = (draft.change.block, draft.block_hash);
                    let Some(envelope) =
                        self.position_envelope(draft, &times, &markets, final_through, now)
                    else {
                        continue;
                    };
                    if envelope.finality == Finality::Pending {
                        let pending = PendingPosition {
                            block,
                            hash,
                            envelope: envelope.clone(),
                            made,
                        };
                        self.positions_pending
                            .insert(envelope.fact_key.clone(), pending);
                    } else {
                        self.positions_pending.remove(&envelope.fact_key);
                    }
                    envelopes.push(envelope);
                }
                PositionFact::Retracted { key, provider, .. } => {
                    self.positions_pending.remove(&key);
                    let finality = if made == Made::Answered {
                        Finality::Final
                    } else {
                        retracted
                    };
                    envelopes.push(retraction(
                        now,
                        chain_source(&provider),
                        key,
                        RetractReason::Reorg,
                        finality,
                    ));
                }
                PositionFact::Ready(envelope) => envelopes.push(envelope),
            }
        }
        for row in fills {
            self.owe_fill(row);
        }
        self.store_fills().await;
        for envelope in envelopes {
            self.send(FactsItem::Fact(Box::new(envelope))).await?;
        }
        for (reply, answer) in acks {
            let _unheard = reply.send(answer);
        }
        Ok(())
    }

    /// The envelope of `draft`, completed like a leg: its block's time, the market the batch
    /// looked up when the ledger did not know it, and its revision after the one the engine
    /// recorded.
    fn position_envelope(
        &self,
        draft: PositionDraft,
        times: &BTreeMap<(BlockNumber, BlockHash), UtcMillis>,
        markets: &HashMap<TokenId, MarketLink>,
        final_through: Option<BlockNumber>,
        now: UtcMillis,
    ) -> Option<Envelope> {
        let PositionDraft {
            mut change,
            block_hash,
            revision,
            provider,
            delayed,
        } = draft;
        let Some(occurred_at) = times.get(&(change.block, block_hash)).copied() else {
            // send_unsent reads every draft's header before it sends a batch.
            error!(
                block = change.block.get(),
                "a position change's block time is unknown; it is not sent"
            );
            return None;
        };
        let fact_key = change.fact_key();
        let revision = self
            .bases
            .get(&fact_key)
            .map_or(revision, |(_, base)| base.saturating_add(revision));
        if change.market == MarketLink::Unknown
            && let Some(link) = markets.get(&change.token)
        {
            change.market = link.clone();
        }
        let finality = if final_through.is_some_and(|through| change.block <= through) {
            Finality::Final
        } else {
            Finality::Pending
        };
        Some(Envelope {
            schema: SchemaVersion::V1,
            id: EventId::new(now),
            fact_key,
            revision,
            scope: Scope::Public,
            source: SourceRef::Chain {
                provider: provider.to_string(),
            },
            occurred_at,
            observed_at: now,
            finality,
            delayed,
            kind: EventKind::PositionChanged(change),
        })
    }

    /// Holds `envelope` while its leg is in doubt, or puts it in doubt when it is the first build
    /// here of a leg the engine recorded at the same block hash with other content; hands it
    /// back to be sent otherwise.
    fn doubt(
        &mut self,
        envelope: Envelope,
        block: BlockNumber,
        hash: Option<BlockHash>,
    ) -> Option<Envelope> {
        if let Some(doubt) = self.doubtful.get_mut(&envelope.fact_key) {
            doubt.envelope = envelope;
            return None;
        }
        let Some(recorded) = self.recorded.remove(&envelope.fact_key) else {
            return Some(envelope);
        };
        let Some(hash) = hash.filter(|hash| *hash == recorded.hash) else {
            return Some(envelope);
        };
        if content_hash(&envelope).as_ref() == Some(&recorded.content) {
            return Some(envelope);
        }
        self.doubtful.insert(
            envelope.fact_key.clone(),
            Doubt {
                block,
                hash,
                since: self.head.map_or(block, |head| head.number),
                envelope,
                recorded,
                checking: false,
            },
        );
        self.spawn_cross_checks();
        None
    }

    /// Asks every provider for the logs in its block of each leg in doubt that no job is
    /// asking for yet.
    fn spawn_cross_checks(&mut self) {
        let due: Vec<(FactKey, BlockNumber, BlockHash)> = self
            .doubtful
            .iter()
            .filter(|(_, doubt)| !doubt.checking)
            .map(|(key, doubt)| (key.clone(), doubt.block, doubt.hash))
            .collect();
        for (key, block, hash) in due {
            let lacking = Lacking::Seen {
                key: key.clone(),
                block,
                hash,
            };
            let Some((subscription, filter)) = self.retry_filter(&lacking) else {
                self.doubtful.remove(&key);
                warn!(leg = %key, "no filter carries a replayed leg in doubt any more; the recorded leg is kept");
                continue;
            };
            let providers = self.providers.clone();
            let asked = key.clone();
            self.jobs.spawn(async move {
                let mut answers = Vec::with_capacity(providers.len());
                for provider in &providers {
                    let logs = provider.get_logs_at(&filter, hash).await;
                    answers.push((provider.config().name().clone(), logs));
                }
                Done::CrossChecked(asked, subscription, answers)
            });
            if let Some(doubt) = self.doubtful.get_mut(&key) {
                doubt.checking = true;
            }
        }
    }

    /// Settles a leg in doubt with every fill of it the providers returned in its block (see
    /// [`Doubt::resolve`]), late ones included; they also go to the sequencer, so the live legs
    /// stay whole. Unless every provider, or at least two, answered, the leg stays in doubt for
    /// the next tick, up to the cap (see [`Doubt`]).
    async fn cross_checked(
        &mut self,
        key: FactKey,
        subscription: Subscription,
        answers: Vec<(ProviderName, Result<Vec<RawLog>, RpcError>)>,
    ) -> Result<(), ChainError> {
        let Some(doubt) = self.doubtful.get_mut(&key) else {
            return Ok(());
        };
        doubt.checking = false;
        let (block, hash) = (doubt.block, doubt.hash);
        let answered = answers.iter().filter(|(_, logs)| logs.is_ok()).count();
        if answered < self.providers.len().min(2) {
            warn!(leg = %key, "a replayed leg could not be checked with the providers; it waits");
            return Ok(());
        }
        let cursor = self.cursor.map(|cursor| cursor.number);
        let mut fills: Vec<SequencedLog> = Vec::new();
        let mut taken = HashSet::new();
        for (provider, logs) in answers {
            let Ok(raws) = logs else {
                continue;
            };
            let logs: Vec<(Subscription, DecodedLog)> = raws
                .iter()
                .filter_map(|raw| self.decoder.decode(raw).ok())
                .filter(|log| {
                    !log.removed
                        && log.key.block_hash == hash
                        && cursor.is_none_or(|cursor| log.block > cursor)
                        && self.coverage.covers(log)
                })
                .map(|log| (subscription, log))
                .collect();
            for (_, log) in &logs {
                if leg_key(log).as_ref() == Some(&key) && taken.insert(log.key) {
                    fills.push(SequencedLog {
                        provider: provider.clone(),
                        subscription,
                        log: log.clone(),
                        delayed: true,
                        observed: 0,
                    });
                }
            }
            if !logs.is_empty() {
                let blocks = FetchedBlocks::from([((block, hash), logs)]);
                let _late = self.deliver_blocks(&provider, blocks, Fetch::Unchecked);
            }
        }
        self.release().await?;
        let Some(doubt) = self.doubtful.remove(&key) else {
            return Ok(());
        };
        fills.sort_by_key(|fill| fill.log.key.log_index);
        let Some(envelope) = doubt.resolve(&fills) else {
            warn!(leg = %key, "the providers' fills of a replayed leg make neither the recorded leg nor more of it; the recorded leg is kept");
            return Ok(());
        };
        if let EventKind::TradeLeg(leg) = &envelope.kind
            && self.coverage.get(ChainFilter::Wallet(leg.wallet)).is_some()
        {
            let row = fill_row(
                leg,
                envelope.revision,
                envelope.occurred_at,
                FillState::Current,
            );
            if let Some(row) = row {
                self.owe_fill(row);
            }
        }
        self.store_fills().await;
        self.pending.leg(&envelope, doubt.block);
        self.send(FactsItem::Fact(Box::new(envelope))).await
    }

    /// Stores the fill rows owed. What fails stays owed, holding finality below it, and is tried
    /// again at the next tick.
    async fn store_fills(&mut self) {
        if self.fills_owed.is_empty() {
            return;
        }
        let owed = std::mem::take(&mut self.fills_owed);
        if let Err(error) = self.store.record_fills(owed.clone()).await {
            warn!(%error, "followed wallets' fills could not be stored; finality waits for them");
            self.store_failed();
            self.fills_owed = owed;
        }
    }

    /// Owes the retraction of the stored row of the leg `key` at `hash` when the leg is a
    /// followed wallet's. It names the row by leg and hash, so it needs nothing read back, and
    /// repeating it changes nothing.
    fn owe_retraction(&mut self, key: &FactKey, block: BlockNumber, hash: BlockHash) {
        let Some(mark) = retraction_mark(key, block, hash) else {
            return;
        };
        if self
            .coverage
            .get(ChainFilter::Wallet(mark.wallet))
            .is_some()
        {
            self.owe_fill(mark);
        }
    }

    /// Owes `row`. It takes the place of a row of its leg at its block hash owed already, unless
    /// that one is a newer revision: the store would end with `row` either way.
    fn owe_fill(&mut self, row: StoredFill) {
        self.fills_owed.retain(|owed| {
            (
                owed.tx,
                owed.wallet,
                owed.token,
                owed.side,
                owed.role,
                owed.block_hash,
            ) != (
                row.tx,
                row.wallet,
                row.token,
                row.side,
                row.role,
                row.block_hash,
            ) || owed.revision > row.revision
        });
        self.fills_owed.push(row);
    }

    /// Reads the revision the engine recorded of each leg `updates` builds, and each position
    /// change `positions` drafts, for the first time here, so its revisions go on from the one
    /// after it. A read that fails leaves the batch waiting, and finality below it, for the next
    /// try.
    async fn seed_revisions(
        &mut self,
        updates: &[LegUpdate],
        positions: &[PositionFact],
    ) -> Result<(), StoreError> {
        let now = self.clock.now();
        let first: HashMap<FactKey, BlockNumber> = updates
            .iter()
            .filter_map(|update| match update {
                LegUpdate::Revised {
                    leg, revision: 0, ..
                } => Some((leg.fact_key(ChainId::POLYGON), leg.block)),
                LegUpdate::Revised { .. }
                | LegUpdate::Retracted { .. }
                | LegUpdate::Invalid { .. } => None,
            })
            .collect();
        let drafts: HashMap<FactKey, BlockNumber> = positions
            .iter()
            .filter_map(|fact| match fact {
                PositionFact::Changed(draft) if draft.revision == 0 => {
                    Some((draft.change.fact_key(), draft.change.block))
                }
                PositionFact::Changed(_)
                | PositionFact::Retracted { .. }
                | PositionFact::Ready(_) => None,
            })
            .collect();
        if first.is_empty() && drafts.is_empty() {
            return Ok(());
        }
        let keys: Vec<FactKey> = first.keys().chain(drafts.keys()).cloned().collect();
        let recorded = self.store.lookup(&keys, now).await?;
        for key in &keys {
            self.bases.remove(key);
            self.recorded.remove(key);
        }
        for fact in recorded {
            let base = fact.state.revision.saturating_add(1);
            if let Some(block) = drafts.get(&fact.fact_key) {
                self.bases.insert(fact.fact_key, (*block, base));
            } else if let Some(block) = first.get(&fact.fact_key) {
                if let (
                    Some(SeenBlock {
                        hash: Some(hash), ..
                    }),
                    false,
                ) = (fact.state.block, fact.retracted)
                {
                    self.recorded.insert(
                        fact.fact_key.clone(),
                        Recorded {
                            hash,
                            content: fact.state.content_hash,
                            revision: fact.state.revision,
                        },
                    );
                }
                self.bases.insert(fact.fact_key, (*block, base));
            }
        }
        Ok(())
    }

    /// Sends `item` on the facts lane, waiting while it is full (`engine_backpressure`).
    async fn send(&mut self, item: FactsItem) -> Result<(), ChainError> {
        let facts = Arc::clone(&self.facts);
        let mut sending = facts.send(item);
        let sent = match (&mut sending).now_or_never() {
            Some(sent) => sent,
            None => {
                self.health
                    .send_modify(|health| health.engine_backpressure = true);
                let sent = self.wait_sent(sending).await;
                self.health
                    .send_modify(|health| health.engine_backpressure = false);
                sent
            }
        };
        sent.map_err(|_| ChainError::EngineStopped)?;
        self.facts_sent = self.facts_sent.saturating_add(1);
        Ok(())
    }

    /// Drops pending state below the head's 400-block cap; its wallets' positions become
    /// `Unknown(finality_stalled)`. Facts not sent that released logs made go with it: those logs
    /// were pending too, so their wallets are among these, and the sweep hands their blocks again
    /// as late logs. An S1 leg among them was never sent, so it is capped like what S1 missed
    /// live (`trades_dropped`), unless a followed wallet's filter covered it when it was released
    /// (`covered_dropped`). Fill rows owed stay (`fills_owed`). A leg in doubt that long is given
    /// up (see [`Doubt`]).
    fn cap_pending(&mut self) {
        let Some(head) = self.head else {
            return;
        };
        let floor = BlockNumber::new(head.number.get().saturating_sub(PENDING_CAP_BLOCKS));
        for wallet in self.pending.drop_below(floor) {
            self.stall(wallet);
        }
        // While finality stalls, a log lapses with every block whose held logs the late floor
        // passes; once more than a cap of blocks owe some, the lowest are given up and their
        // wallets stalled, so what is owed stays bounded however long the stall lasts.
        let given_up = self.pending.take_lapsed_over(PENDING_CAP_BLOCKS);
        if !given_up.is_empty() {
            warn!(
                given_up = given_up.len(),
                "lapsed held logs were owed past the cap; their wallets are stalled"
            );
        }
        for log in given_up {
            self.sequencer.settle_lapsed(&log.log.key);
            self.stall_covered_at(&log.log);
        }
        let s1_from = self.coverage.get(ChainFilter::Trades);
        let mut dropped = self.trades_dropped;
        let covered_dropped = &mut self.covered_dropped;
        self.unsent.retain(|batch| {
            let kept = matches!(batch.made, Made::Swept | Made::Answered)
                || batch.blocks.is_none_or(|(_, highest)| highest >= floor);
            if !kept {
                let mut s1 = Vec::new();
                for update in &batch.updates {
                    let LegUpdate::Revised { leg, .. } = update else {
                        continue;
                    };
                    if leg.role != Role::Taker || s1_from.is_none_or(|from| leg.block < from) {
                        continue;
                    }
                    if let Some(follow) = batch.wallet_covered.get(&leg.fact_key(ChainId::POLYGON))
                    {
                        let range = covered_dropped
                            .entry((leg.wallet, *follow))
                            .or_insert((leg.block, leg.block));
                        *range = (range.0.min(leg.block), range.1.max(leg.block));
                    } else {
                        s1.push(leg.block);
                    }
                }
                dropped = bounds(
                    dropped
                        .into_iter()
                        .flat_map(|(lowest, highest)| [lowest, highest])
                        .chain(s1),
                );
            }
            kept
        });
        if let Some((lowest, _)) = dropped
            && dropped != self.trades_dropped
        {
            // What S1 missed from there was not delivered after all.
            self.trades_judged = previous(lowest)
                .and_then(|before| self.trades_judged.map(|judged| judged.min(before)));
        }
        self.trades_dropped = dropped;
        self.positions_pending
            .retain(|_, pending| pending.made != Made::Released || pending.block >= floor);
        self.doubtful.retain(|key, doubt| {
            let held = doubt.since.get().saturating_add(PENDING_CAP_BLOCKS) >= head.number.get();
            if !held {
                warn!(leg = %key, "a replayed leg stayed in doubt past the cap; the recorded leg is kept");
            }
            held
        });
    }

    /// Owes the lapsed log `key` of `block` no more, and lets the later logs of its wallets and
    /// tokens go out. Returns whether it was owed.
    fn settle_lapsed(&mut self, block: BlockNumber, key: &LogKey) -> bool {
        let owed = self.pending.settle_lapsed(block, key);
        let held = self.sequencer.settle_lapsed(key);
        owed || held
    }

    /// Stalls the wallets of the lapsed `log`, given up, whose coverage held its block: a wallet
    /// first followed after it was seeded past it, and its positions are not in doubt.
    fn stall_covered_at(&mut self, log: &DecodedLog) {
        for wallet in wallets_of(log) {
            if self
                .coverage
                .covers_block(ChainFilter::Wallet(wallet), log.block)
            {
                self.stall(wallet);
            }
        }
    }

    /// Makes a followed `wallet`'s positions `Unknown(finality_stalled)` through the ledger, once
    /// until finality catches up again.
    fn stall(&mut self, wallet: Wallet) {
        if self.coverage.get(ChainFilter::Wallet(wallet)).is_some() && self.stalled.insert(wallet) {
            self.ledger.stalled(wallet);
        }
    }

    /// Waits for `sending`, publishing the heads and providers again on every change of the
    /// feed's status meanwhile: the providers go on delivering heads while the engine is behind,
    /// and a wait on the engine is no stale chain (A §3.9). It takes `&mut self` only to stay
    /// `Send`: the chain is not `Sync`.
    async fn wait_sent<F: Future + Unpin>(&mut self, mut sending: F) -> F::Output {
        let Some(mut status) = self.status.clone() else {
            return sending.await;
        };
        loop {
            tokio::select! {
                biased;
                sent = &mut sending => return sent,
                changed = status.changed() => {
                    if changed.is_err() {
                        // The feed is gone: no head comes until the send ends.
                        return sending.await;
                    }
                    self.publish_heads();
                }
            }
        }
    }

    /// The newest head a socket brought, when it arrived, and every provider's health, from the
    /// feed's status. A head a sweep read over HTTPS is left out: published as just received, it
    /// would hide sockets gone stale.
    fn heads(&self) -> (Option<ChainBlock>, Option<UtcMillis>, Vec<ProviderHealth>) {
        let status = self.status.as_ref().map(|status| status.borrow().clone());
        let (head, head_received_at) = match status
            .as_ref()
            .and_then(|status| status.head.zip(status.head_received_at))
        {
            Some((head, at))
                if self
                    .socket_head
                    .is_none_or(|(known, _)| head.number >= known.number) =>
            {
                (Some(head), Some(at))
            }
            _ => self.socket_head.unzip(),
        };
        let providers = status
            .map(|status| {
                status
                    .providers
                    .into_iter()
                    .map(|provider| provider.health)
                    .collect()
            })
            .unwrap_or_default();
        (head, head_received_at, providers)
    }

    /// Publishes the heads and providers alone, as [`Self::heads`] reads them.
    fn publish_heads(&self) {
        let (head, head_received_at, providers) = self.heads();
        self.health.send_if_modified(|health| {
            let changed = health.head != head
                || health.head_received_at != head_received_at
                || health.providers != providers;
            health.head = head;
            health.head_received_at = head_received_at;
            health.providers = providers;
            changed
        });
    }

    fn publish(&self) {
        let (head, head_received_at, providers) = self.heads();
        self.health.send_if_modified(|health| {
            let next = ChainHealth {
                head,
                head_received_at,
                finalized: self.finalized,
                cursor: self.cursor,
                providers,
                oldest_open_group: self.sequencer.oldest_open_group(),
                last_trade_log_at: self.last_trade_log_at,
                engine_backpressure: health.engine_backpressure,
                sweep_found_unseen_total: self.counters.sweep_found_unseen_total,
            };
            let changed = *health != next;
            *health = next;
            changed
        });
        let lag = self.lag();
        if let Some(lag) = lag {
            // Saturates: u32::MAX blocks is centuries of Polygon, and f64 holds every u32 exactly.
            let blocks = u32::try_from(lag).unwrap_or(u32::MAX);
            metrics::gauge!("finality_lag_blocks").set(f64::from(blocks));
        }
        let stats = ChainStats {
            finality_lag_blocks: lag,
            finality: lag.map_or(FinalityState::Healthy, FinalityState::of),
            connected: self.feed.is_some(),
            head: self.head.map(|head| head.number),
            logs_read: self.logs_read,
            jobs: self.jobs.len(),
            checked_at: self.checked_at,
            subscriptions: self.subscribed.len(),
            sweep_missing_total: self.counters.sweep_missing_total,
            sweep_found_unseen_total: self.counters.sweep_found_unseen_total,
            s1_resubscribes: self.counters.s1_resubscribes,
            unseen_resubscribes: self.counters.unseen_resubscribes,
            refused_resubscribes: self.counters.refused_resubscribes,
            store_errors: self.counters.store_errors,
            retained_keys: self.sequencer.retained_keys(),
            retained_markers: self.sequencer.retained_markers(),
            retained_legs: self.legs.retained_legs(),
            pending_blocks: self.pending.blocks(),
            pending_facts: self.pending.facts(),
            lapsed_owed: self.pending.lapsed_count(),
            unsent_facts: self
                .unsent
                .iter()
                .map(|batch| batch.updates.len().saturating_add(batch.positions.len()))
                .sum(),
            owed_fills: self.fills_owed.len(),
            block_times: self.times.len(),
            stalled_wallets: self.stalled.len(),
            orphaned_drafts: self.counters.orphaned_drafts,
            covered_dropped: self.covered_dropped.len(),
            frames_read: self.frames_read,
            fallback_due: self.fallback_due(),
            facts_sent: self.facts_sent,
            held_logs: self.sequencer.held_logs(),
            backfill_due: self.backfill_due(),
            doubtful_legs: self.doubtful.len(),
        };
        self.stats.send_if_modified(|current| {
            let changed = *current != stats;
            *current = stats;
            changed
        });
    }
}

impl Request {
    /// The backfill of a started filter; a wallet resumes when it ends.
    fn filter(filter: ChainFilter) -> Self {
        let wallets = match filter {
            ChainFilter::Wallet(wallet) => vec![wallet],
            ChainFilter::Trades | ChainFilter::Resolutions => Vec::new(),
        };
        Self {
            owing: Owing::Filter(filter),
            from: None,
            wallets,
            tries: 0,
        }
    }
}

/// The first block `round` cannot vouch for: a log there was dropped as removed while the sweep
/// was out, or its checked header shows another fork, so its canonical logs are still to be
/// fetched. Any such block counts, in S1's window or in the range it overlaps.
fn disputed(
    round: &Round,
    checked: &Checked,
    late: &[DecodedLog],
    reinclude: &[(Subscription, DecodedLog)],
) -> Option<BlockNumber> {
    late.iter()
        .chain(reinclude.iter().map(|(_, log)| log))
        .filter(|log| gone(round, checked, log))
        .map(|log| log.block)
        .chain(round.dropped)
        .min()
}

/// Whether `log`'s hash is gone by what `round` learnt while it was out: a removal orphaned it,
/// or its block's checked header shows another hash.
fn gone(round: &Round, checked: &Checked, log: &DecodedLog) -> bool {
    let hash = log.key.block_hash;
    round.flight.removed.contains_key(&hash)
        || checked
            .headers
            .get(&log.block)
            .is_some_and(|header| header.hash != hash)
}

/// The balances of `holdings` on `ledger` from the first of `providers` that answers, read at
/// `at` as that provider resolves it: the header it serves for `at`, a number too, names the
/// block and its hash there. Every call reads the state of that hash, never of what is at its
/// number later: a provider that lacks it fails, and the next one is asked.
async fn read_balances(
    providers: &[Arc<Provider>],
    ledger: Wallet,
    holdings: &[(Wallet, TokenId)],
    at: BlockTag,
) -> Result<LedgerAnswer, FetchError> {
    let (provider, (header, balances)) = on_first(providers, |provider| async move {
        let header = provider.block(at).await?.ok_or(FetchError::NoBlock(at))?;
        let balances = provider
            .balance_of_batch_at_hash(ledger, holdings, header.hash)
            .await?;
        Ok((header, balances))
    })
    .await?;
    Ok(LedgerAnswer::Balances {
        provider,
        at: header.number,
        hash: header.hash,
        balances,
    })
}

/// The receipt of `tx` from the first of `providers` final through `block` that answers;
/// `None` when it does not know the transaction. One behind the block is passed over: it could
/// still lack a transaction the block holds. Its `finalized` block is read before the receipt,
/// so the receipt is no older than that.
async fn read_receipt(
    providers: &[Arc<Provider>],
    tx: TxHash,
    block: BlockNumber,
) -> Result<(ProviderName, Option<Receipt>), FetchError> {
    on_first(providers, |provider| async move {
        let finalized = provider
            .block(BlockTag::Finalized)
            .await?
            .ok_or(FetchError::NoBlock(BlockTag::Finalized))?
            .number;
        if finalized < block {
            return Err(FetchError::NotFinal { block, finalized });
        }
        Ok(provider.receipt(tx).await?)
    })
    .await
}

/// The legs the fills among `logs` make, each once, covered when a running filter covers one of
/// its fills. A removed log makes none: it shows no role the transaction has, and it is not sent.
fn receipt_legs(logs: &[DecodedLog], coverage: &Coverage) -> Vec<ReceiptLeg> {
    let mut legs: Vec<ReceiptLeg> = Vec::new();
    for log in logs.iter().filter(|log| !log.removed) {
        let (ChainEvent::Fill(fill), Some(key)) = (&log.event, leg_key(log)) else {
            continue;
        };
        let covered = coverage.covers(log);
        match legs.iter_mut().find(|leg| leg.key == key) {
            Some(leg) => leg.covered |= covered,
            None => legs.push(ReceiptLeg {
                key,
                role: fill.role(),
                covered,
            }),
        }
    }
    legs
}

/// The source of a fact `provider` served.
fn chain_source(provider: &ProviderName) -> SourceRef {
    SourceRef::Chain {
        provider: provider.to_string(),
    }
}

/// A retraction of the fact `of` for `reason`: a chain leg's after a reorg, or a provisional
/// Data API leg the reconciler found on chain in the other role, or not at all.
pub(crate) fn retraction(
    now: UtcMillis,
    source: SourceRef,
    of: FactKey,
    reason: RetractReason,
    finality: Finality,
) -> Envelope {
    Envelope {
        schema: SchemaVersion::V1,
        id: EventId::new(now),
        fact_key: of.clone(),
        revision: 0,
        scope: Scope::Public,
        source,
        occurred_at: now,
        observed_at: now,
        finality,
        delayed: false,
        kind: EventKind::Retraction { of, reason },
    }
}

/// The content hash the engine keeps of `envelope`: its payload's, without the envelope.
fn content_hash(envelope: &Envelope) -> Option<ContentHash> {
    let event = event_v1(envelope).ok()?;
    Some(ContentHash::of_json(event.get("payload")?))
}

/// The retraction of the stored row of the leg `key` at `hash`, at any revision.
/// `record_fills` reads nothing else of a retraction: the row's content is not known here and
/// is left empty.
fn retraction_mark(key: &FactKey, block: BlockNumber, hash: BlockHash) -> Option<StoredFill> {
    let (tx, wallet, token, side, role) = leg_identity(key)?;
    Some(StoredFill {
        tx,
        wallet,
        token,
        side,
        role,
        revision: ANY_REVISION,
        protocol: ProtocolVersion::CtfV1,
        exchange: Wallet::from_bytes([0; 20]),
        block,
        block_hash: hash,
        occurred_at: UtcMillis::from_millis(0),
        shares: Shares::ZERO,
        notional: Usdc::ZERO,
        price: Price::from_micros(0)?,
        fill_count: 0,
        condition_id: None,
        state: FillState::Retracted,
    })
}

/// The wallet, token and transaction of a position change's fact key,
/// `pos:<wallet>:<token>:<tx>`.
fn position_identity(key: &FactKey) -> Option<(Wallet, TokenId, TxHash)> {
    let parts: Vec<&str> = key.as_str().split(':').collect();
    let ["pos", wallet, token, tx] = parts.as_slice() else {
        return None;
    };
    Some((wallet.parse().ok()?, token.parse().ok()?, tx.parse().ok()?))
}

/// The block of a position fact the ledger made itself.
const fn fact_block(fact: &PositionFact) -> Option<BlockNumber> {
    match fact {
        PositionFact::Changed(draft) => Some(draft.change.block),
        PositionFact::Retracted { block, .. } => Some(*block),
        PositionFact::Ready(_) => None,
    }
}

/// The lowest and the highest of `blocks`.
fn bounds(blocks: impl IntoIterator<Item = BlockNumber>) -> Option<(BlockNumber, BlockNumber)> {
    blocks.into_iter().fold(None, |bounds, block| match bounds {
        None => Some((block, block)),
        Some((lowest, highest)) => Some((lowest.min(block), highest.max(block))),
    })
}

/// The revision of every retraction mark: the highest, so the mark retracts the stored row at
/// its hash whatever revision it is at. A replay of identical content stores a revision the
/// engine never took, and a crash can leave a row the engine never committed; neither is current
/// at a hash a removal or a checked header took. A reinstatement at that hash stores its row
/// after the mark.
const ANY_REVISION: u16 = u16::MAX;

/// The stored row of a followed wallet's leg.
fn fill_row(
    leg: &TradeLeg,
    revision: u16,
    occurred_at: UtcMillis,
    state: FillState,
) -> Option<StoredFill> {
    Some(StoredFill {
        tx: leg.tx,
        wallet: leg.wallet,
        token: leg.token,
        side: leg.side,
        role: leg.role,
        revision,
        protocol: leg.protocol,
        exchange: leg.exchange,
        block: leg.block,
        block_hash: leg.block_hash?,
        occurred_at,
        shares: leg.shares,
        notional: leg.notional,
        price: leg.price,
        fill_count: leg.fills,
        condition_id: match &leg.market {
            MarketLink::Known(market) => Some(market.condition_id),
            MarketLink::Combo { condition_id } => Some(*condition_id),
            MarketLink::Unknown => None,
        },
        state,
    })
}
