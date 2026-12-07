//! The position tracker (A §5): the chain task's [`WalletLedger`]. Finalized rows per wallet and
//! token plus an in-memory pending suffix of changes, folded in at each finality step; position
//! changes as drafts for the chain task to send; `Unknown` reasons and re-baselines.
//!
//! **Baselines.** A wallet is covered from block `from`. Its stored rows are read first,
//! holding finality at `from` meanwhile. A wallet with a row at or after `from - 1` resumes from
//! its rows, drafting the changes that arrived while they were read, and reads its older rows'
//! tokens again like a token first seen at `from`; one without is seeded: its OPEN tokens (and those of stale rows) get
//! `balanceOfBatch` at `from - 1`, still holding at `from`, and no row of it is written until
//! every one of those reads has settled, so a crash between them seeds it again. A token first seen at block `n` gets its balance at
//! `n - 1`, holding at `n`: the tracker sees every transfer of a covered wallet, so that balance
//! is the same at any block from `from - 1` on. A point read that fails (a provider keeps about
//! 95 blocks of state) falls back to a balance at the provider's head `R` less the transfers
//! logged in `[n, R]`, without a hold, settled once every log through `R` has arrived (the bound
//! of [`WalletLedger::recorded`] or a finality step). Until then a step that passes one of its
//! changes, or any step for a seed that nothing else would read again, stores it as
//! `Unknown(baseline_failed)`: a restart re-baselines it instead of losing what the step passed.
//! A step through `T` writes rows applied through `T`, every log through `T` having arrived; a
//! balance read at a later block waits for the step that reaches it. A re-baseline, the only way back from
//! `Unknown`, reads the same way and keeps only the transfers after `R`. A read given up after
//! bounded retries leaves the position `Unknown(baseline_failed)`; the next audit tries again.
//!
//! **Facts.** Each transaction's net change to a wallet's token is one fact, drafted when its
//! position is `Known` and its kind decided, again (a new revision) when a fill, a late log or a
//! removal changes it, and retracted when a removal leaves no change. An `Unknown` position makes
//! no facts (A §5: open and close alerts need `Known`); its changes are folded into its last size.
//! A settlement's kind waits for its transaction's receipt, holding finality at its block. A
//! trade's change waits for the wallet's own fill of it, so that its first draft carries the fill:
//! until the fill comes, a later block's log is released (the sequencer releases a block only
//! once no earlier block's group is open), a step's bound reaches its block, or [`FILL_WAIT`]
//! passes. A fill later still, which a refetch can add, makes a revision that changes only the
//! fill and the cost; the engine's deduplication does not tell that revision from the first.
//!
//! **Downtime reorgs (I8).** A change the engine recorded in a range a sweep read, whose logs did
//! not reach the tracker in this run, is judged by its transaction's receipt, holding finality at
//! its block meanwhile. The chain task asks only a provider final through that block, so its
//! answer is evidence: the change is retracted when the transaction is unknown, reverted or moved
//! none of that wallet's token. Anything else keeps the change and is counted: a receipt showing
//! the transfer (a provider left the log out), one with a malformed log (the transfer may be the
//! log that did not decode), and a read that failed, a lagging provider's `NotFinal` too, once
//! its bounded tries are spent.
//!
//! **Lapsed logs.** A held log the sequencer discarded unreleased (`Release::Lapsed`) is
//! recorded by wallet, token and block, for a wallet whose coverage holds the block (one followed
//! later was seeded past it, as the pipeline rules when it stalls wallets); a sweep handing that
//! pair's log at that block through [`LedgerLogs::Late`] clears it, and a finality step at or
//! past the block that finds it still there makes the position `Unknown(finality_stalled)` and
//! re-baselines it. While more than [`PENDING_CAP_BLOCKS`] blocks hold such pairs, those of the
//! lowest are given up the same way at once, so a cursor that stays put keeps no more. A position
//! whose lapse finality passed or gave up is owed a balance read at or after that block (the
//! highest such): no read below it settles the position, through any later probe answer, late
//! log, row load, retry or audit, until one at or past it does or the wallet is dropped; each
//! step stores it `Unknown` through that step meanwhile, so a restart, which forgets what is owed,
//! still re-baselines past it. A probe's zero counts only at or past every lapse it is for, a
//! later lapse included, which reads the token again when the zero came before it. A probe
//! holds finality only at its lapses not given up yet. Reads that ran out prove nothing absent:
//! a given-up lapse's token whose ledger they never named is read again at audits of its wallet,
//! [`AUDIT_PROBES`] at most per audit, those asked longest ago first, until one does, or reads
//! none of it past every lapse; until then it has no row. Once the wallet has a position of the
//! token, or a read past every given-up lapse paid what was owed, those reads stop. A
//! position with no row whose given-up lapse the probe found nothing of after it is not protected
//! across a restart (no ledger to store a row on). A lapse the
//! pipeline proved reorged away is not told apart: it goes `Unknown` too, on the safe side. A held fill's pair is
//! cleared by its fill once the transfer at that block is known. A token the tracker has not seen
//! has its balance read on both ledgers at the head first, holding finality at the block, to learn
//! which ledger to re-baseline on; when neither holds any, there is nothing to track until it
//! moves. A log below the cursor ([`WalletLedger::arrived_late`]) makes its position
//! `Unknown(late_log)`, a token not seen before included.
//!
//! **`Unknown(chain_down)` is a display state, never a stored one.** While the failover runs
//! (A §3.8), the tracker shows every followed position as `Unknown(chain_down)`, and never
//! writes that reason into a `FinalizedPosition` row; once [`chain_down`] is false again the
//! positions show their own state without a re-baseline. Re-baselining after an outage would
//! only reproduce what the logs already give: the backfill and the sweeps deliver every S2 and
//! S3 log of the outage in block order, and a wallet stays paused until they have (A §3.3), so
//! the sizes stay exact. The outages that do lose order already store their own reason and are
//! re-baselined: `finality_stalled` when the 400-block cap drops pending state, `late_log` for a
//! log below the cursor, `gap` for coverage the backfill could not close. A stored `chain_down`
//! could only be written by a `FinalityCommit`, which runs only once a provider is back, so it
//! would record a state that had already ended and cost a `balanceOfBatch` re-baseline of every
//! followed position after each outage.
//!
//! **Pruning.** A dropped wallet's state leaves memory at once and its OPEN walk or audit in
//! flight is stopped; its stored rows are global and go by the pruner's last-reference rule
//! through `PositionStore::forget_wallets` (A §10.4).
//!
//! **The wallet board.** Each [`WalletLedger::poll`] ends by publishing every followed wallet as
//! the wallet page shows it ([`WalletBoard`]): its seeding stage, coverage, when and how its last
//! audit ended, and positions with the changes not final yet, `Unknown(chain_down)` while the
//! chain is down. Beyond noting each audit's outcome it only reads the tracker's state, so the
//! tracker works the same with or without a reader.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::mem::discriminant;
use std::num::NonZeroU32;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_core::event::fact::FactKey;
use polyzing_core::event::kinds::{MarketLink, PositionChange, PositionFill};
use polyzing_core::ids::{
    BlockHash, BlockNumber, ConditionId, ProtocolVersion, TokenId, TxHash, Wallet,
};
use polyzing_core::money::{Shares, Side, Usdc, notional_and_price};
use polyzing_core::seams::{
    AuditOutcome, ChainBlock, FinalizedPosition, PositionState, Seeding, UnknownReason,
    WalletPosition, WalletStatus,
};
use polyzing_store::error::StoreResult;
use polyzing_store::positions::PositionStore;
use tokio::sync::watch;
use tokio::task::{AbortHandle, Id, JoinSet};
use tracing::warn;

use crate::chain::backfill::FetchError;
use crate::chain::contracts::ContractRegistry;
use crate::chain::coverage::{next, previous};
use crate::chain::decode::{
    ChainEvent, DecodedLog, Fill, SettlementKind, Transfer, market_link_without_lookup,
    v2_condition,
};
use crate::chain::finality::PENDING_CAP_BLOCKS;
use crate::chain::pipeline::{
    DecodedReceipt, LedgerAnswer, LedgerFailure, LedgerLogs, LedgerOutput, LedgerRequest,
    LedgerRequestId, PositionDraft, PositionFact, RecordedPosition, WalletLedger,
};
use crate::chain::rpc::{BlockTag, TxOutcome};
use crate::chain::sequencer::{HeldPair, LogKey, Release};
use crate::chain::{ChainHealth, ProviderName, ProviderState};
use crate::data_api::client::{ApiError, DataApiClient};
use crate::positions::audit::{
    self, AUDIT_EVERY, AuditRead, Held, MISMATCHES, SETTLED_BEFORE_CURSOR, is_combo,
};
use crate::positions::classify::{Class, change_kind, classify, settled};
use crate::positions::seed::{self, OpenRows, balance_micros, protocol_of, tokens_of};

/// How old the newest head must be, with every provider stale or down, before the chain counts
/// as down (A §3.8: both providers stale for 10 s).
pub const CHAIN_DOWN_AFTER: Duration = Duration::from_secs(10);

/// Times a read is tried before it is given up: a balance at a provider's head, a receipt, a
/// wallet's OPEN positions. A balance at a past block is tried once, then read at the head.
pub const MAX_TRIES: u8 = 3;

/// How long a trade's change waits for the wallet's own fill of it before it is drafted without
/// one: two of the sequencer's fallback closes.
pub const FILL_WAIT: Duration = Duration::from_secs(2);

/// The ledgers a token can be on.
const LEDGERS: [ProtocolVersion; 2] = [ProtocolVersion::CtfV1, ProtocolVersion::PmV2];

/// How long a failed read waits before it is tried again.
pub const RETRY_AFTER: Duration = Duration::from_secs(5);

/// How many tokens, at most, one audit of a wallet reads the ledgers of again: tokens of given-up
/// lapses whose ledger reads ran out, those asked longest ago first. Each gets [`MAX_TRIES`].
pub const AUDIT_PROBES: usize = 8;

/// Whether the chain is down for positions at `now` (A §3.8): every configured provider is
/// stale or down and the newest head arrived more than [`CHAIN_DOWN_AFTER`] ago, or never. Read
/// from the chain task's `ChainTask::health` watch; staleness is on receipt time, the reader's
/// clock (A §3.9). With no provider listed, no feed runs and nothing is down. A provider still
/// connecting is not given up yet, so it keeps the chain up.
#[must_use]
pub fn chain_down(health: &ChainHealth, now: UtcMillis) -> bool {
    let all_failing = !health.providers.is_empty()
        && health
            .providers
            .iter()
            .all(|provider| matches!(provider.state, ProviderState::Stale | ProviderState::Down));
    let cutoff = now.saturating_sub(CHAIN_DOWN_AFTER);
    all_failing && health.head_received_at.is_none_or(|at| at < cutoff)
}

/// The chain task's health, attached once the task runs (`ChainTask::health`): the audit
/// compares with the cursor's block time from it. Until it is attached no audit runs.
#[derive(Clone, Debug, Default)]
pub struct HealthLink(Arc<OnceLock<watch::Receiver<ChainHealth>>>);

impl HealthLink {
    /// Attaches `health`; `false` when one already is.
    pub fn attach(&self, health: watch::Receiver<ChainHealth>) -> bool {
        self.0.set(health).is_ok()
    }

    fn cursor(&self) -> Option<ChainBlock> {
        self.0.get().and_then(|health| health.borrow().cursor)
    }

    /// Whether the chain is down for positions at `now`; never before the health is attached.
    fn chain_down(&self, now: UtcMillis) -> bool {
        self.0
            .get()
            .is_some_and(|health| chain_down(&health.borrow(), now))
    }
}

/// The followed wallets as the wallet page shows them (A §5, §9), published at the end of each
/// [`WalletLedger::poll`]: see the module doc. Each wallet is its own `Arc`, so a reader clones
/// one pointer under the borrow and holds no publication up while it copies the positions.
pub type WalletBoard = watch::Receiver<Arc<BTreeMap<Wallet, Arc<WalletStatus>>>>;

/// What the board last showed of one coverage of a wallet: a seeding stage keeps the time it was
/// first seen.
#[derive(Clone, Copy, Debug)]
struct Shown {
    generation: u64,
    seeding: Seeding,
}

/// The followed wallets' positions (A §5), kept inside the chain task: see the module doc.
pub struct PositionTracker<S> {
    registry: ContractRegistry,
    store: Arc<S>,
    api: DataApiClient,
    health: HealthLink,
    /// Its own reads (stored rows, OPEN positions, audits), taken in [`WalletLedger::poll`].
    reads: JoinSet<Read>,
    reading: HashMap<Id, ReadOut>,
    wallets: BTreeMap<Wallet, Book>,
    /// Covered wallets whose rows are read together at the next tick from `load_at` on.
    to_load: Vec<Wallet>,
    load_at: UtcMillis,
    asked: BTreeMap<LedgerRequestId, Asked>,
    /// Receipts to ask again once due.
    retries: Vec<(UtcMillis, Asked)>,
    next_request: u64,
    next_generation: u64,
    /// Positions whose balance is to be asked.
    unasked: BTreeSet<(Wallet, TokenId)>,
    /// Positions with pending changes, a read out or a row owed.
    active: BTreeSet<(Wallet, TokenId)>,
    /// The next revision of each change drafted in this run, with its block.
    revisions: HashMap<FactKey, (u16, BlockNumber)>,
    /// The changes whose logs reached the tracker in this run, with their blocks.
    seen: HashMap<FactKey, BlockNumber>,
    /// Recorded changes judged or being judged, with their blocks: each is judged once.
    judged: HashMap<FactKey, BlockNumber>,
    /// Recorded changes waiting for their transaction's receipt.
    evidence: BTreeMap<TxHash, Vec<RecordedPosition>>,
    /// Settlement receipts by transaction: one read serves every followed wallet in it.
    receipts: BTreeMap<TxHash, Receipt>,
    lapsed: BTreeSet<HeldPair>,
    /// Positions owed a balance read at or past a block, the highest of their given-up lapses:
    /// whatever becomes of the pair meanwhile, no read below it makes them known, and only one
    /// at or past it, or the wallet's drop, clears it.
    owed: BTreeMap<(Wallet, TokenId), BlockNumber>,
    /// Lapsed tokens not seen before, whose ledger is being read.
    probes: BTreeMap<(Wallet, TokenId), Probe>,
    /// The highest block through which every log has reached the tracker.
    complete: Option<BlockNumber>,
    /// The highest block every log of which the sequencer has released: one below its newest
    /// release's.
    released: Option<BlockNumber>,
    /// Positions whose next change waits for its fill.
    waiting: BTreeSet<(Wallet, TokenId)>,
    omitted: u64,
    now: UtcMillis,
    out: LedgerOutput,
    board: watch::Sender<Arc<BTreeMap<Wallet, Arc<WalletStatus>>>>,
    shown: BTreeMap<Wallet, Shown>,
}

/// One followed wallet.
#[derive(Debug)]
struct Book {
    /// Its `covered_from`.
    from: BlockNumber,
    /// Tells this coverage's reads from an earlier one's.
    generation: u64,
    phase: Phase,
    pairs: BTreeMap<TokenId, Pair>,
    /// Its own fills, by transaction and token.
    fills: BTreeMap<(TxHash, TokenId), Vec<OwnFill>>,
    /// The markets of its CTF tokens, from OPEN rows, for the audit's lookups.
    conditions: BTreeMap<TokenId, ConditionId>,
    audit: Audit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// Its stored rows are being read. Once finality stalled meanwhile, it no longer holds
    /// finality at its coverage, and its rows are re-baselined when they come.
    Loading {
        stalled: bool,
    },
    /// Its OPEN positions are being read.
    Opening {
        tries: u8,
        reading: bool,
        due: UtcMillis,
    },
    /// Its seed balances are being read.
    Seeding,
    Live,
}

#[derive(Clone, Copy, Debug)]
struct OwnFill {
    key: LogKey,
    block: BlockNumber,
    side: Side,
    notional: i64,
    shares: i64,
}

#[derive(Clone, Copy, Debug)]
enum Receipt {
    Asked {
        block: BlockNumber,
    },
    Read {
        block: BlockNumber,
        kind: Option<SettlementKind>,
    },
}

#[derive(Debug, Default)]
struct Audit {
    next_at: Option<UtcMillis>,
    running: Option<Snapshot>,
    misses: BTreeMap<TokenId, u8>,
    /// When and how the last one ended, for the board.
    last: Option<(UtcMillis, AuditOutcome)>,
}

/// What an audit compares with: the positions held when it started.
#[derive(Debug)]
struct Snapshot {
    held: BTreeMap<TokenId, (ProtocolVersion, Held)>,
    settled_by: UtcMillis,
}

/// A token a lapsed log moved that the tracker has not seen: which ledger holds some of it.
#[derive(Debug)]
struct Probe {
    /// The lowest block of its lapses not given up, where finality waits while a read is out:
    /// none once every one is.
    hold: Option<BlockNumber>,
    /// The highest lapsed log's block: a read finding none of the token is evidence only at or
    /// past it.
    covers: BlockNumber,
    /// Reads out.
    out: u8,
    holds: Option<ProtocolVersion>,
    /// The lowest block a read of this round found none at.
    none_at: Option<BlockNumber>,
    failed: bool,
    tries: u8,
    /// When its ledgers were last asked, as the count of requests the tracker had made: audits
    /// read again those asked longest ago first.
    turn: u64,
    /// The block of a lapse given up while its reads were out or after they ran out: once they
    /// settle, the position goes `Unknown` on the ledger found, as a finality step past that
    /// block would make it. Reads that ran out prove nothing absent: the wallet's audits read the
    /// token again until one names its ledger or reads none of it past every lapse.
    given_up: Option<BlockNumber>,
}

/// One wallet's position in one token.
#[derive(Debug)]
struct Pair {
    protocol: ProtocolVersion,
    /// The finalized size in micro-shares: every transfer through `applied_through`.
    size: i64,
    /// What it cost in micro-USDC; `None` while some shares came at no known cost.
    cost: Option<i64>,
    baseline_block: BlockNumber,
    applied_through: BlockNumber,
    state: PositionState,
    base: Base,
    /// Changes after `applied_through`, by block and log index.
    changes: Vec<Change>,
    /// A row is owed.
    dirty: bool,
    /// The store has a row of it, which a restart resumes from or re-reads.
    stored: bool,
    /// The reason its row is `Unknown` while its balance is read, or was read past the step: why
    /// it was last unknown, or a first balance not yet read.
    reason: UnknownReason,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Base {
    /// The finalized fields hold.
    Ready,
    /// Waiting for the balance at `at`, which every change follows; holds finality at
    /// `at + 1`.
    Point {
        at: BlockNumber,
        request: Option<LedgerRequestId>,
    },
    /// Waiting for the balance at a provider's head, at or after `since`.
    Latest {
        request: Option<LedgerRequestId>,
        tries: u8,
        due: UtcMillis,
        since: BlockNumber,
        mode: Mode,
    },
    /// The balance at `at`, settled once every log through `at` has arrived.
    Resolving {
        at: BlockNumber,
        balance: i64,
        mode: Mode,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// A token's first balance: the read one less its changes through the read block, which are
    /// all drafted.
    FirstSeen,
    /// A re-baseline: the read balance replaces the size, and only later changes count.
    Rebaseline,
}

/// One transaction's change to one position.
#[derive(Debug)]
struct Change {
    tx: TxHash,
    block: BlockNumber,
    block_hash: BlockHash,
    parts: Vec<Part>,
    provider: ProviderName,
    delayed: bool,
    /// When a trade's change stops waiting for its fill.
    fill_due: UtcMillis,
    /// The change as last drafted, while a draft of it is out and not retracted.
    drafted: Option<PositionChange>,
}

/// One transfer item's share of a change.
#[derive(Clone, Copy, Debug)]
struct Part {
    key: LogKey,
    item: usize,
    delta: i64,
    class: Class,
}

/// What a request is for.
#[derive(Clone, Debug)]
enum Asked {
    Balances {
        holdings: Vec<(Wallet, TokenId)>,
    },
    Settlement {
        tx: TxHash,
        block: BlockNumber,
        tries: u8,
    },
    Evidence {
        tx: TxHash,
        block: BlockNumber,
        tries: u8,
    },
    Probe {
        wallet: Wallet,
        token: TokenId,
        ledger: ProtocolVersion,
    },
}

/// Positions, as a balance request lists them.
type Holdings = Vec<(Wallet, TokenId)>;

/// A read of the tracker's own, by its task.
#[derive(Clone, Debug)]
enum Reading {
    Rows(Vec<(Wallet, u64)>),
    Open(Wallet, u64),
    Audit(Wallet, u64),
}

impl Reading {
    /// The one wallet it reads for; a read of rows serves several, each checked by generation.
    const fn wallet(&self) -> Option<Wallet> {
        match self {
            Self::Rows(_) => None,
            Self::Open(wallet, _) | Self::Audit(wallet, _) => Some(*wallet),
        }
    }
}

/// A read out, with the handle that stops its task.
#[derive(Debug)]
struct ReadOut {
    reading: Reading,
    abort: AbortHandle,
}

enum Read {
    Rows(StoreResult<Vec<FinalizedPosition>>),
    Open(Box<Result<OpenRows, ApiError>>),
    Audit(Box<Result<AuditRead, ApiError>>),
}

/// A fact a position's walk makes, before its revision is counted.
enum Drafted {
    Changed {
        change: Box<PositionChange>,
        block_hash: BlockHash,
        provider: ProviderName,
        delayed: bool,
    },
    Retracted {
        key: FactKey,
        block: BlockNumber,
        provider: ProviderName,
    },
}

impl Change {
    fn delta(&self) -> i64 {
        self.parts
            .iter()
            .fold(0_i64, |sum, part| sum.saturating_add(part.delta))
    }

    /// The class of its first part that moved the way the whole change did.
    fn class(&self) -> Class {
        let sign = self.delta().signum();
        self.parts
            .iter()
            .find(|part| part.delta.signum() == sign)
            .or_else(|| self.parts.first())
            .map_or(Class::Transfer, |part| part.class)
    }

    fn first_index(&self) -> u32 {
        self.parts
            .iter()
            .map(|part| part.key.log_index)
            .min()
            .unwrap_or(u32::MAX)
    }
}

impl Pair {
    /// A position whose balance at `at` is to be read.
    const fn pointed(protocol: ProtocolVersion, at: BlockNumber) -> Self {
        Self {
            protocol,
            size: 0,
            cost: None,
            baseline_block: at,
            applied_through: at,
            state: PositionState::Known,
            base: Base::Point { at, request: None },
            changes: Vec::new(),
            dirty: false,
            stored: false,
            reason: UnknownReason::BaselineFailed,
        }
    }

    fn from_row(row: &FinalizedPosition) -> Self {
        let size = row.size.as_micros();
        let cost = row.cost_basis.as_micros();
        Self {
            protocol: row.protocol,
            size,
            // Every fill pays something: shares at no cost came at no known cost.
            cost: (size == 0 || cost > 0).then_some(cost),
            baseline_block: row.baseline_block,
            applied_through: row.applied_through,
            state: row.state,
            base: Base::Ready,
            changes: Vec::new(),
            dirty: false,
            stored: true,
            reason: match row.state {
                PositionState::Unknown(reason) => reason,
                PositionState::Known => UnknownReason::BaselineFailed,
            },
        }
    }

    fn ready(&self) -> bool {
        self.base == Base::Ready
    }

    fn known(&self) -> bool {
        self.ready() && self.state == PositionState::Known
    }

    /// Makes it `Unknown(reason)` until a re-baseline, which it asks unless one is out.
    fn unknown(&mut self, reason: UnknownReason, now: UtcMillis) {
        self.state = PositionState::Unknown(reason);
        self.reason = reason;
        self.dirty = true;
        if !matches!(
            self.base,
            Base::Latest {
                mode: Mode::Rebaseline,
                ..
            } | Base::Resolving {
                mode: Mode::Rebaseline,
                ..
            }
        ) {
            self.base = Base::Latest {
                request: None,
                tries: 0,
                due: now,
                since: self.applied_through,
                mode: Mode::Rebaseline,
            };
        }
    }

    /// Makes its re-baseline read at or after `block`, a log's that never arrives: a read before
    /// it, out or waiting to resolve, would make it known without that log's change.
    fn read_past(&mut self, block: BlockNumber, now: UtcMillis) {
        match &mut self.base {
            Base::Latest { since, .. } => *since = (*since).max(block),
            Base::Resolving { at, .. } if *at < block => {
                self.base = Base::Latest {
                    request: None,
                    tries: 0,
                    due: now,
                    since: block,
                    mode: Mode::Rebaseline,
                };
            }
            Base::Ready | Base::Point { .. } | Base::Resolving { .. } => {}
        }
    }

    /// Sets the finalized fields to `balance` through `through`, read at `read`, and makes it
    /// known.
    fn settle(&mut self, balance: i64, through: BlockNumber, read: BlockNumber) {
        self.size = balance;
        self.cost = (balance == 0).then_some(0);
        self.applied_through = through;
        self.baseline_block = read;
        self.state = PositionState::Known;
        self.base = Base::Ready;
        self.dirty = true;
    }

    /// Whether a step through `through` stores it as `Unknown` at the step: it is not settled
    /// at or below the step, its balance still being read or read past it, and a restart would
    /// otherwise resume it from an older row, lose a change the step passed, or, with neither a
    /// row nor a change to replay, never read it. A point read holds the step below its block,
    /// so no change of it passes.
    fn behind(&self, through: BlockNumber) -> bool {
        if self.ready() && self.applied_through <= through {
            return false;
        }
        let passed = self
            .changes
            .first()
            .is_some_and(|change| change.block <= through);
        !matches!(self.base, Base::Point { .. })
            && (self.stored
                || passed
                || matches!(self.state, PositionState::Unknown(_))
                || self.changes.is_empty())
    }

    /// Places `part` of `log` in the change of its transaction, which a reorg may have moved; a
    /// new change waits for its fill until `fill_due`.
    fn place(
        &mut self,
        log: &DecodedLog,
        part: Part,
        source: (&ProviderName, bool),
        fill_due: UtcMillis,
    ) {
        let (provider, delayed) = source;
        match self
            .changes
            .iter_mut()
            .find(|change| change.tx == log.key.tx)
        {
            Some(change) => {
                if change.block_hash != log.key.block_hash {
                    change.parts.clear();
                    change.block = log.block;
                    change.block_hash = log.key.block_hash;
                }
                if !change
                    .parts
                    .iter()
                    .any(|known| known.key == part.key && known.item == part.item)
                {
                    change.parts.push(part);
                }
            }
            None => self.changes.push(Change {
                tx: log.key.tx,
                block: log.block,
                block_hash: log.key.block_hash,
                parts: vec![part],
                provider: provider.clone(),
                delayed,
                fill_due,
                drafted: None,
            }),
        }
        self.changes
            .sort_by_key(|change| (change.block, change.first_index()));
    }

    /// The position as the wallet page shows it, with its changes not final yet, and
    /// `Unknown(chain_down)` while `down`; `None` while its first balance is read. While it is
    /// known, each change counts as drafted when its draft followed what came before it and still
    /// moves the size by the change's own delta, and is stepped on otherwise: a settlement waiting
    /// for its receipt, a trade waiting for its fill, a change a late part joined, and the changes
    /// behind them. While it is not, the changes are summed.
    fn position(&self, token: TokenId, down: bool) -> Option<WalletPosition> {
        let known = self.state == PositionState::Known;
        if known && !self.ready() {
            return None;
        }
        let (size, cost) = if known {
            self.changes
                .iter()
                .fold(
                    (self.size, self.cost),
                    |(size, cost), change| match &change.drafted {
                        Some(drafted)
                            if drafted.size_before.as_micros() == size
                                && drafted.cost_before.map(Usdc::as_micros) == cost
                                && drafted
                                    .size_after
                                    .as_micros()
                                    .saturating_sub(drafted.size_before.as_micros())
                                    == change.delta() =>
                        {
                            (
                                drafted.size_after.as_micros(),
                                drafted.cost_after.map(Usdc::as_micros),
                            )
                        }
                        _ => {
                            let delta = change.delta();
                            step(size, cost, delta, None)
                                .unwrap_or((size.saturating_add(delta).max(0), None))
                        }
                    },
                )
        } else {
            let size = self.changes.iter().fold(self.size, |size, change| {
                size.saturating_add(change.delta()).max(0)
            });
            (size, self.cost)
        };
        Some(WalletPosition {
            token,
            market: market_link_without_lookup(self.protocol, &token)
                .unwrap_or(MarketLink::Unknown),
            size: Shares::from_micros(size)?,
            cost_basis: Usdc::from_micros(cost.unwrap_or(0))?,
            state: if down {
                PositionState::Unknown(UnknownReason::ChainDown)
            } else {
                self.state
            },
        })
    }

    /// Its row in a step through `through`, in `state`.
    fn row(
        &self,
        wallet: Wallet,
        token: TokenId,
        through: BlockNumber,
        state: PositionState,
    ) -> Option<FinalizedPosition> {
        Some(FinalizedPosition {
            wallet,
            token,
            protocol: self.protocol,
            size: Shares::from_micros(self.size)?,
            cost_basis: Usdc::from_micros(self.cost.unwrap_or(0))?,
            baseline_block: self.baseline_block,
            applied_through: through,
            state,
        })
    }
}

impl Book {
    fn new(from: BlockNumber, generation: u64) -> Self {
        Self {
            from,
            generation,
            phase: Phase::Loading { stalled: false },
            pairs: BTreeMap::new(),
            fills: BTreeMap::new(),
            conditions: BTreeMap::new(),
            audit: Audit::default(),
        }
    }

    /// The block its seed is read at: the one before its coverage.
    fn seed_at(&self) -> BlockNumber {
        before(self.from)
    }

    /// Goes live once every seed balance has settled or fallen back to a head read.
    fn seeded(&mut self, now: UtcMillis) {
        let pointed = self
            .pairs
            .values()
            .any(|pair| matches!(pair.base, Base::Point { .. }));
        if self.phase == Phase::Seeding && !pointed {
            self.live(now);
        }
    }

    fn live(&mut self, now: UtcMillis) {
        self.phase = Phase::Live;
        self.audit.next_at = Some(now.saturating_add(AUDIT_EVERY));
    }

    /// Its seeding stage at `now`, after `before`, what the board showed of it last.
    fn shown(&self, before: Option<Shown>, now: UtcMillis) -> Shown {
        let seeding = match self.phase {
            Phase::Loading { .. }
            | Phase::Opening {
                tries: 0,
                reading: false,
                ..
            } => Seeding::Queued,
            Phase::Opening { reading: false, .. } => Seeding::Failed { at: now },
            Phase::Opening { reading: true, .. } | Phase::Seeding => {
                Seeding::Running { since: now }
            }
            Phase::Live => Seeding::Done {
                at: now,
                block: self.seed_at(),
            },
        };
        let before = before.filter(|before| before.generation == self.generation);
        Shown {
            generation: self.generation,
            seeding: before
                .map(|before| before.seeding)
                .filter(|seen| discriminant(seen) == discriminant(&seeding))
                .unwrap_or(seeding),
        }
    }

    /// The wallet as the board shows it.
    fn status(&self, wallet: Wallet, shown: &Shown, down: bool) -> WalletStatus {
        WalletStatus {
            wallet,
            seeding: shown.seeding,
            covered_from: Some(self.from),
            positions: self
                .pairs
                .iter()
                .filter_map(|(token, pair)| pair.position(*token, down))
                .collect(),
            last_audit: self.audit.last.map(|(at, _)| at),
            last_audit_outcome: self.audit.last.map(|(_, outcome)| outcome),
        }
    }
}

/// The block before `block`.
fn before(block: BlockNumber) -> BlockNumber {
    previous(block).unwrap_or(block)
}

/// The size and cost after a change of `delta` micro-shares from `size` and `cost`, with
/// `bought` the notional of the wallet's own buys in it; `None` when the size would go negative.
fn step(
    size: i64,
    cost: Option<i64>,
    delta: i64,
    bought: Option<i64>,
) -> Option<(i64, Option<i64>)> {
    let after = size.checked_add(delta).filter(|after| *after >= 0)?;
    let cost = if after == 0 {
        Some(0)
    } else if delta > 0 {
        cost.zip(bought)
            .and_then(|(cost, paid)| cost.checked_add(paid))
    } else if delta < 0 {
        // What is left keeps its share of the cost, rounded down.
        cost.and_then(|cost| {
            let kept = i128::from(cost)
                .checked_mul(i128::from(after))?
                .checked_div(i128::from(size))?;
            i64::try_from(kept).ok()
        })
    } else {
        cost
    };
    Some((after, cost))
}

/// The wallet's own fills of `token` in `tx` on the side a change of `delta` takes, summed.
fn own_fill(
    fills: &BTreeMap<(TxHash, TokenId), Vec<OwnFill>>,
    tx: TxHash,
    token: TokenId,
    delta: i64,
) -> Option<PositionFill> {
    let side = if delta > 0 { Side::Buy } else { Side::Sell };
    let (notional, shares) = fills
        .get(&(tx, token))?
        .iter()
        .filter(|fill| fill.side == side)
        .try_fold((0_i64, 0_i64), |(notional, shares), fill| {
            Some((
                notional.checked_add(fill.notional)?,
                shares.checked_add(fill.shares)?,
            ))
        })?;
    // A buy's amounts are collateral, then shares: the price is rounded half-even once.
    let amounts = notional_and_price(Side::Buy, word(notional), word(shares)).ok()?;
    Some(PositionFill { side, amounts })
}

/// A non-negative amount as a big-endian uint256 word.
fn word(amount: i64) -> [u8; 32] {
    let mut word = [0_u8; 32];
    for (slot, byte) in word
        .iter_mut()
        .skip(24)
        .zip(amount.unsigned_abs().to_be_bytes())
    {
        *slot = byte;
    }
    word
}

/// The sides of `transfer` with the sign of their change; none for a transfer to oneself.
fn sides(transfer: &Transfer) -> impl Iterator<Item = (Wallet, i64)> + use<> {
    let moved = transfer.from != transfer.to;
    [(transfer.from, -1_i64), (transfer.to, 1_i64)]
        .into_iter()
        .filter(move |_| moved)
}

/// Whether `receipt` shows some of `token` moved to or from `wallet`.
fn moves(receipt: &DecodedReceipt, wallet: Wallet, token: TokenId) -> bool {
    receipt.outcome == TxOutcome::Succeeded
        && receipt.logs.iter().any(|log| match &log.event {
            ChainEvent::Transfer(transfer) => {
                (transfer.from == wallet || transfer.to == wallet)
                    && transfer.items.iter().any(|item| item.token == token)
            }
            ChainEvent::Fill(_) | ChainEvent::Resolution(_) | ChainEvent::Settlement(_) => false,
        })
}

fn retry_at(now: UtcMillis) -> UtcMillis {
    now.saturating_add(RETRY_AFTER)
}

impl<S: PositionStore + 'static> PositionTracker<S> {
    /// A tracker of no wallet yet, reading stored rows from `store` and OPEN positions from
    /// `api`; contract roles from `registry` classify transfers.
    #[must_use]
    pub fn new(registry: ContractRegistry, store: Arc<S>, api: DataApiClient) -> Self {
        Self {
            registry,
            store,
            api,
            health: HealthLink::default(),
            reads: JoinSet::new(),
            reading: HashMap::new(),
            wallets: BTreeMap::new(),
            to_load: Vec::new(),
            load_at: UtcMillis::from_millis(0),
            asked: BTreeMap::new(),
            retries: Vec::new(),
            next_request: 0,
            next_generation: 0,
            unasked: BTreeSet::new(),
            active: BTreeSet::new(),
            revisions: HashMap::new(),
            seen: HashMap::new(),
            judged: HashMap::new(),
            evidence: BTreeMap::new(),
            lapsed: BTreeSet::new(),
            owed: BTreeMap::new(),
            probes: BTreeMap::new(),
            receipts: BTreeMap::new(),
            complete: None,
            released: None,
            waiting: BTreeSet::new(),
            omitted: 0,
            now: UtcMillis::from_millis(0),
            out: LedgerOutput::default(),
            board: watch::Sender::new(Arc::default()),
            shown: BTreeMap::new(),
        }
    }

    /// Where the chain task's health is attached once it runs.
    #[must_use]
    pub fn health_link(&self) -> HealthLink {
        self.health.clone()
    }

    /// The followed wallets as the wallet page shows them, updated at every poll.
    #[must_use]
    pub fn wallet_board(&self) -> WalletBoard {
        self.board.subscribe()
    }

    /// Publishes every followed wallet on the board. It only reads the tracker's state.
    fn publish(&mut self) {
        let now = self.now;
        let down = self.health.chain_down(now);
        let mut board = BTreeMap::new();
        let mut shown = BTreeMap::new();
        for (wallet, book) in &self.wallets {
            let seen = book.shown(self.shown.get(wallet).copied(), now);
            board.insert(*wallet, Arc::new(book.status(*wallet, &seen, down)));
            shown.insert(*wallet, seen);
        }
        self.shown = shown;
        self.board.send_replace(Arc::new(board));
    }

    /// Recorded changes whose receipt showed the transfer that no log brought: a provider left
    /// the log out.
    #[must_use]
    pub const fn omitted_transfers(&self) -> u64 {
        self.omitted
    }

    fn request(&mut self, request: LedgerRequest, asked: Asked) -> LedgerRequestId {
        let id = LedgerRequestId(self.next_request);
        self.next_request = self.next_request.wrapping_add(1);
        self.asked.insert(id, asked);
        self.out.requests.push((id, request));
        id
    }

    /// Asks the balances due, one request per ledger and block, and hands back what is out.
    fn flush(&mut self) -> LedgerOutput {
        let mut groups: Vec<(ProtocolVersion, BlockTag, Holdings)> = Vec::new();
        let mut keep = BTreeSet::new();
        for (wallet, token) in std::mem::take(&mut self.unasked) {
            let Some(book) = self.wallets.get(&wallet) else {
                continue;
            };
            if matches!(book.phase, Phase::Loading { .. }) {
                keep.insert((wallet, token));
                continue;
            }
            let Some(pair) = book.pairs.get(&token) else {
                continue;
            };
            let at = match pair.base {
                Base::Point { at, request: None } => BlockTag::Number(at),
                Base::Latest {
                    request: None, due, ..
                } if due <= self.now => BlockTag::Latest,
                Base::Latest { request: None, .. } => {
                    keep.insert((wallet, token));
                    continue;
                }
                Base::Ready | Base::Point { .. } | Base::Latest { .. } | Base::Resolving { .. } => {
                    continue;
                }
            };
            match groups
                .iter_mut()
                .find(|(ledger, tag, _)| *ledger == pair.protocol && *tag == at)
            {
                Some((_, _, holdings)) => holdings.push((wallet, token)),
                None => groups.push((pair.protocol, at, vec![(wallet, token)])),
            }
        }
        self.unasked = keep;
        for (ledger, at, holdings) in groups {
            let id = self.request(
                LedgerRequest::Balances {
                    ledger,
                    holdings: holdings.clone(),
                    at,
                },
                Asked::Balances {
                    holdings: holdings.clone(),
                },
            );
            for (wallet, token) in holdings {
                if let Some(pair) = self.pair_mut(wallet, token) {
                    match &mut pair.base {
                        Base::Point { request, .. } | Base::Latest { request, .. } => {
                            *request = Some(id);
                        }
                        Base::Ready | Base::Resolving { .. } => {}
                    }
                }
            }
        }
        std::mem::take(&mut self.out)
    }

    fn pair_mut(&mut self, wallet: Wallet, token: TokenId) -> Option<&mut Pair> {
        self.wallets.get_mut(&wallet)?.pairs.get_mut(&token)
    }

    /// Whether a followed wallet has no pair of `token`.
    fn unseen(&self, wallet: Wallet, token: TokenId) -> bool {
        self.wallets
            .get(&wallet)
            .is_some_and(|book| !book.pairs.contains_key(&token))
    }

    /// Makes a position `Unknown(reason)` and asks its re-baseline; one the tracker has not
    /// seen is added on the ledger and block `new` names, if any.
    fn unknown(
        &mut self,
        wallet: Wallet,
        token: TokenId,
        reason: UnknownReason,
        new: Option<(ProtocolVersion, BlockNumber)>,
    ) {
        let now = self.now;
        let Some(book) = self.wallets.get_mut(&wallet) else {
            return;
        };
        let pair = match (book.pairs.entry(token), new) {
            (Entry::Occupied(pair), _) => pair.into_mut(),
            (Entry::Vacant(slot), Some((protocol, at))) => slot.insert(Pair {
                base: Base::Ready,
                ..Pair::pointed(protocol, at)
            }),
            (Entry::Vacant(_), None) => return,
        };
        pair.unknown(reason, now);
        if let Some(&floor) = self.owed.get(&(wallet, token)) {
            pair.read_past(floor, now);
        }
        self.unasked.insert((wallet, token));
        self.active.insert((wallet, token));
    }

    /// A held log's pair the sweep brought again: nothing of it is missing.
    fn found(&mut self, pair: HeldPair) {
        self.lapsed.remove(&pair);
        let probe = self.probes.remove(&(pair.wallet, pair.token));
        if probe.is_some_and(|probe| probe.given_up.is_some()) {
            self.hold_owed(pair.wallet, pair.token);
        }
    }

    /// Reads which ledger holds a lapsed token the tracker has not seen.
    fn probe(&mut self, pair: HeldPair) {
        let key = (pair.wallet, pair.token);
        if !self.unseen(pair.wallet, pair.token) {
            return;
        }
        if let Some(probe) = self.probes.get_mut(&key) {
            probe.hold = Some(probe.hold.map_or(pair.block, |hold| hold.min(pair.block)));
            if pair.block <= probe.covers {
                return;
            }
            // A later lapse: reads that found none before it say nothing of it, so it is read
            // again, with tries of its own; reads still out are judged against it as they settle.
            probe.covers = pair.block;
            probe.tries = 0;
            let none_since = if probe.failed { None } else { probe.none_at };
            if probe.out == 0
                && probe.holds.is_none()
                && none_since.is_none_or(|at| at < pair.block)
            {
                self.ask_probe(pair.wallet, pair.token);
            }
            return;
        }
        self.probes.insert(
            key,
            Probe {
                hold: Some(pair.block),
                covers: pair.block,
                out: 0,
                holds: None,
                none_at: None,
                failed: false,
                tries: 0,
                turn: 0,
                given_up: None,
            },
        );
        self.ask_probe(pair.wallet, pair.token);
    }

    fn ask_probe(&mut self, wallet: Wallet, token: TokenId) {
        for ledger in LEDGERS {
            self.request(
                LedgerRequest::Balances {
                    ledger,
                    holdings: vec![(wallet, token)],
                    at: BlockTag::Latest,
                },
                Asked::Probe {
                    wallet,
                    token,
                    ledger,
                },
            );
        }
        let turn = self.next_request;
        if let Some(probe) = self.probes.get_mut(&(wallet, token)) {
            probe.out = 2;
            probe.none_at = None;
            probe.failed = false;
            probe.turn = turn;
        }
    }

    fn probed(
        &mut self,
        wallet: Wallet,
        token: TokenId,
        ledger: ProtocolVersion,
        answer: Result<LedgerAnswer, LedgerFailure>,
    ) {
        let owed = self.owed.get(&(wallet, token)).copied();
        let unseen = self.unseen(wallet, token);
        let Some(probe) = self.probes.get_mut(&(wallet, token)) else {
            return;
        };
        probe.out = probe.out.saturating_sub(1);
        let balance = match answer {
            Ok(LedgerAnswer::Balances { at, balances, .. }) => balances
                .first()
                .and_then(balance_micros)
                .map(|balance| (at, balance)),
            Ok(LedgerAnswer::Receipt { .. }) => None,
            Err(error) => {
                warn!(%error, %wallet, %token, "a lapsed token's balance read failed");
                None
            }
        };
        match balance {
            Some((_, balance)) if balance > 0 => probe.holds = Some(ledger),
            Some((at, _)) => probe.none_at = Some(probe.none_at.map_or(at, |none| none.min(at))),
            None => probe.failed = true,
        }
        if probe.out > 0 {
            return;
        }
        // A read at or past every given-up lapse paid what was owed meanwhile, or the wallet has
        // a position of the token since, whose own reads honour what is owed (a read already out
        // for it included): nothing is left for these reads to find.
        if probe.given_up.is_some() && (owed.is_none() || !unseen) {
            self.probes.remove(&(wallet, token));
            return;
        }
        // Some of it at any block names its ledger; none of it is evidence only at or past every
        // lapse the probe is for, those that came while its reads were out included.
        let needed = owed.map_or(probe.covers, |owed| owed.max(probe.covers));
        if probe.none_at.is_some_and(|at| at < needed) {
            probe.failed = true;
        }
        let ran_out = probe.failed && probe.holds.is_none();
        if ran_out {
            probe.tries = probe.tries.saturating_add(1);
            if probe.tries < MAX_TRIES {
                self.ask_probe(wallet, token);
                return;
            }
            warn!(%wallet, %token, "a lapsed token's ledger is not known; it is read again later");
        }
        if let Some(block) = probe.given_up {
            if ran_out {
                return;
            }
            let holds = probe.holds;
            self.probes.remove(&(wallet, token));
            let new = holds.map(|protocol| (protocol, before(block)));
            self.stall_lapse(wallet, token, block, new);
        }
    }

    /// Makes a position whose log at `block` was given up `Unknown(finality_stalled)`, read
    /// again at or after that block.
    fn stall_lapse(
        &mut self,
        wallet: Wallet,
        token: TokenId,
        block: BlockNumber,
        new: Option<(ProtocolVersion, BlockNumber)>,
    ) {
        self.owe(wallet, token, block);
        self.unknown(wallet, token, UnknownReason::FinalityStalled, new);
        self.hold_owed(wallet, token);
    }

    /// Owes the position a read at or past `block`.
    fn owe(&mut self, wallet: Wallet, token: TokenId, block: BlockNumber) {
        let floor = self.owed.entry((wallet, token)).or_insert(block);
        *floor = (*floor).max(block);
    }

    /// Makes a position owed a read `Unknown(finality_stalled)`, its re-baseline reading at or
    /// past the block owed.
    fn hold_owed(&mut self, wallet: Wallet, token: TokenId) {
        let Some(&floor) = self.owed.get(&(wallet, token)) else {
            return;
        };
        let now = self.now;
        let Some(pair) = self.pair_mut(wallet, token) else {
            return;
        };
        pair.unknown(UnknownReason::FinalityStalled, now);
        pair.read_past(floor, now);
        self.unasked.insert((wallet, token));
        self.active.insert((wallet, token));
    }

    /// The lapsed `pair` is given up: its position is `Unknown(finality_stalled)`, a token the
    /// tracker has not seen on the ledger its probe found, once the probe's reads settle.
    fn lapse_unknown(&mut self, pair: HeldPair) {
        self.owe(pair.wallet, pair.token, pair.block);
        let key = (pair.wallet, pair.token);
        let unseen = self.unseen(pair.wallet, pair.token);
        // The set is ordered by block first, and this lapse has left it.
        let next = self
            .lapsed
            .iter()
            .find(|lapsed| (lapsed.wallet, lapsed.token) == key)
            .map(|lapsed| lapsed.block);
        if let Some(probe) = self.probes.get_mut(&key)
            && (probe.out > 0 || (unseen && probe.failed && probe.holds.is_none()))
        {
            probe.given_up.get_or_insert(pair.block);
            probe.hold = next;
            // A pair the tracker has since made, from a row or a late log, is held now.
            self.hold_owed(pair.wallet, pair.token);
            return;
        }
        let new = self
            .probes
            .remove(&key)
            .and_then(|probe| probe.holds)
            .map(|protocol| (protocol, before(pair.block)));
        self.stall_lapse(pair.wallet, pair.token, pair.block, new);
    }

    /// Gives up the lapsed pairs of the lowest blocks while more than [`PENDING_CAP_BLOCKS`]
    /// blocks hold some, as the pipeline gives up the lapsed logs it owes past that many: a
    /// cursor that stays put keeps no more, and each one given up goes `Unknown` as a finality
    /// step past its block would make it, never dropped silently.
    fn give_up_lapsed(&mut self) {
        let mut blocks = self.lapsed_blocks();
        while blocks > PENDING_CAP_BLOCKS {
            let Some(lowest) = self.lapsed.first().map(|pair| pair.block) else {
                return;
            };
            let given_up: Vec<HeldPair> = self
                .lapsed
                .iter()
                .take_while(|pair| pair.block == lowest)
                .copied()
                .collect();
            for pair in given_up {
                self.lapsed.remove(&pair);
                self.lapse_unknown(pair);
            }
            blocks = blocks.saturating_sub(1);
        }
    }

    /// The blocks the lapsed pairs are at, each counted once: the set is ordered by block first.
    fn lapsed_blocks(&self) -> u64 {
        let mut blocks = 0_u64;
        let mut last = None;
        for pair in &self.lapsed {
            if last != Some(pair.block) {
                blocks = blocks.saturating_add(1);
                last = Some(pair.block);
            }
        }
        blocks
    }

    // --- logs ---

    fn take_log(
        &mut self,
        log: &DecodedLog,
        provider: &ProviderName,
        delayed: bool,
        redraft: &mut BTreeSet<(Wallet, TokenId)>,
    ) {
        match &log.event {
            ChainEvent::Fill(fill) => self.take_fill(log, fill, redraft),
            ChainEvent::Transfer(transfer) => {
                self.take_transfer(log, transfer, provider, delayed, redraft);
            }
            ChainEvent::Resolution(_) | ChainEvent::Settlement(_) => {}
        }
    }

    fn take_fill(
        &mut self,
        log: &DecodedLog,
        fill: &Fill,
        redraft: &mut BTreeSet<(Wallet, TokenId)>,
    ) {
        let Some(book) = self.wallets.get_mut(&fill.maker) else {
            return;
        };
        let fills = book.fills.entry((log.key.tx, fill.token)).or_default();
        if fills.iter().any(|known| known.key == log.key) {
            return;
        }
        fills.push(OwnFill {
            key: log.key,
            block: log.block,
            side: fill.side,
            notional: fill.amounts.notional.as_micros(),
            shares: fill.amounts.shares.as_micros(),
        });
        redraft.insert((fill.maker, fill.token));
    }

    fn take_transfer(
        &mut self,
        log: &DecodedLog,
        transfer: &Transfer,
        provider: &ProviderName,
        delayed: bool,
        redraft: &mut BTreeSet<(Wallet, TokenId)>,
    ) {
        for (wallet, sign) in sides(transfer) {
            if !self.wallets.contains_key(&wallet) {
                continue;
            }
            let class = classify(&self.registry, wallet, transfer);
            let mut taken = false;
            for (item, moved) in transfer.items.iter().enumerate() {
                self.seen.insert(
                    FactKey::position_change(wallet, moved.token, log.key.tx),
                    log.block,
                );
                let part = Part {
                    key: log.key,
                    item,
                    delta: moved.amount.as_micros().saturating_mul(sign),
                    class,
                };
                if self.take_part(
                    wallet,
                    moved.token,
                    transfer.protocol,
                    log,
                    part,
                    provider,
                    delayed,
                ) {
                    redraft.insert((wallet, moved.token));
                    taken = true;
                }
            }
            if taken && class == Class::Settlement {
                self.ask_settlement(log.key.tx, log.block);
            }
        }
    }

    /// Places one transfer item's change; `false` when its block is already applied.
    #[expect(
        clippy::too_many_arguments,
        reason = "one log's item and where it came from"
    )]
    fn take_part(
        &mut self,
        wallet: Wallet,
        token: TokenId,
        protocol: ProtocolVersion,
        log: &DecodedLog,
        part: Part,
        provider: &ProviderName,
        delayed: bool,
    ) -> bool {
        let Some(book) = self.wallets.get_mut(&wallet) else {
            return false;
        };
        // A token first seen in a live wallet is read just before its change, one of a wallet
        // still seeding with the seed. One of a stalled wallet whose rows are still read is read
        // at the head once they come: a point read would hold finality until then.
        let now = self.now;
        let phase = book.phase;
        let at = if phase == Phase::Live {
            before(log.block)
        } else {
            book.seed_at()
        };
        let pair = book.pairs.entry(token).or_insert_with(|| {
            self.unasked.insert((wallet, token));
            let pointed = Pair::pointed(protocol, at);
            if phase == (Phase::Loading { stalled: true }) {
                Pair {
                    base: Base::Latest {
                        request: None,
                        tries: 0,
                        due: now,
                        since: before(log.block),
                        mode: Mode::FirstSeen,
                    },
                    ..pointed
                }
            } else {
                pointed
            }
        });
        match pair.base {
            // A first balance counts every logged change, whatever its block: a reorg can move
            // a change before the one the read was placed by.
            Base::Point { at, .. } if log.block <= at => {
                let at = before(log.block);
                pair.base = Base::Point { at, request: None };
                pair.applied_through = at;
                pair.baseline_block = at;
                self.unasked.insert((wallet, token));
            }
            Base::Point { .. }
            | Base::Latest {
                mode: Mode::FirstSeen,
                ..
            }
            | Base::Resolving {
                mode: Mode::FirstSeen,
                ..
            } => {}
            Base::Ready | Base::Latest { .. } | Base::Resolving { .. } => {
                if log.block <= pair.applied_through {
                    return false;
                }
            }
        }
        pair.place(
            log,
            part,
            (provider, delayed),
            self.now.saturating_add(FILL_WAIT),
        );
        self.active.insert((wallet, token));
        true
    }

    fn ask_settlement(&mut self, tx: TxHash, block: BlockNumber) {
        if self.receipts.contains_key(&tx) {
            return;
        }
        self.receipts.insert(tx, Receipt::Asked { block });
        self.request(
            LedgerRequest::Receipt { tx, block },
            Asked::Settlement {
                tx,
                block,
                tries: 0,
            },
        );
    }

    /// A reorg removed `log`: its parts leave their changes, and a change left empty is
    /// retracted if it was sent.
    fn remove_log(&mut self, log: &DecodedLog, redraft: &mut BTreeSet<(Wallet, TokenId)>) {
        match &log.event {
            ChainEvent::Fill(fill) => {
                if let Some(book) = self.wallets.get_mut(&fill.maker)
                    && let Some(fills) = book.fills.get_mut(&(log.key.tx, fill.token))
                {
                    fills.retain(|known| known.key != log.key);
                    redraft.insert((fill.maker, fill.token));
                }
            }
            ChainEvent::Transfer(transfer) => {
                for (wallet, _) in sides(transfer) {
                    for moved in &transfer.items {
                        self.remove_parts(wallet, moved.token, log.key, redraft);
                    }
                }
            }
            ChainEvent::Resolution(_) | ChainEvent::Settlement(_) => {}
        }
    }

    fn remove_parts(
        &mut self,
        wallet: Wallet,
        token: TokenId,
        key: LogKey,
        redraft: &mut BTreeSet<(Wallet, TokenId)>,
    ) {
        let Some(pair) = self
            .wallets
            .get_mut(&wallet)
            .and_then(|book| book.pairs.get_mut(&token))
        else {
            return;
        };
        let Some(index) = pair
            .changes
            .iter()
            .position(|change| change.parts.iter().any(|part| part.key == key))
        else {
            return;
        };
        let emptied = pair.changes.get_mut(index).is_some_and(|change| {
            change.parts.retain(|part| part.key != key);
            change.parts.is_empty()
        });
        if emptied {
            let change = pair.changes.remove(index);
            if change.drafted.is_some() {
                self.out.facts.push(PositionFact::Retracted {
                    key: FactKey::position_change(wallet, token, change.tx),
                    block: change.block,
                    provider: change.provider,
                });
            }
        }
        redraft.insert((wallet, token));
    }

    /// Drafts the position's changes that differ from their last draft, in order, while it is
    /// known and each change's kind is decided; retracts a sent one that no longer changes it.
    fn draft(&mut self, wallet: Wallet, token: TokenId) {
        let now = self.now;
        let out = self.released.max(self.complete);
        let receipts = &self.receipts;
        let Some(Book { pairs, fills, .. }) = self.wallets.get_mut(&wallet) else {
            return;
        };
        let Some(pair) = pairs.get_mut(&token) else {
            return;
        };
        if !pair.known() {
            return;
        }
        let market =
            market_link_without_lookup(pair.protocol, &token).unwrap_or(MarketLink::Unknown);
        let (mut size, mut cost) = (pair.size, pair.cost);
        let mut drafts = Vec::new();
        let mut gap = false;
        let mut waits = false;
        for change in &mut pair.changes {
            let class = change.class();
            let settlement = match (class, receipts.get(&change.tx)) {
                (Class::Settlement, Some(Receipt::Asked { .. })) => break,
                (Class::Settlement, Some(Receipt::Read { kind, .. })) => *kind,
                _ => None,
            };
            let delta = change.delta();
            let fill = if class == Class::Trade {
                own_fill(fills, change.tx, token, delta)
            } else {
                None
            };
            if class == Class::Trade
                && fill.is_none()
                && change.drafted.is_none()
                && out.is_none_or(|out| change.block > out)
                && now < change.fill_due
            {
                waits = true;
                break;
            }
            let bought = fill
                .filter(|fill| fill.side == Side::Buy)
                .map(|fill| fill.amounts.notional.as_micros());
            let Some((after, cost_after)) = step(size, cost, delta, bought) else {
                gap = true;
                break;
            };
            let next = change_kind(class, settlement, size, after).and_then(|kind| {
                Some(PositionChange {
                    wallet,
                    token,
                    tx: change.tx,
                    block: change.block,
                    change: kind,
                    size_before: Shares::from_micros(size)?,
                    size_after: Shares::from_micros(after)?,
                    fill,
                    cost_before: cost.and_then(Usdc::from_micros),
                    cost_after: cost_after.and_then(Usdc::from_micros),
                    market: market.clone(),
                })
            });
            if next != change.drafted {
                match &next {
                    Some(drafted) => drafts.push(Drafted::Changed {
                        change: Box::new(drafted.clone()),
                        block_hash: change.block_hash,
                        provider: change.provider.clone(),
                        delayed: change.delayed,
                    }),
                    None => drafts.push(Drafted::Retracted {
                        key: FactKey::position_change(wallet, token, change.tx),
                        block: change.block,
                        provider: change.provider.clone(),
                    }),
                }
                change.drafted = next;
            }
            (size, cost) = (after, cost_after);
        }
        if gap {
            // A change took more than the position held: a transfer was missed.
            pair.unknown(UnknownReason::Gap, now);
            self.unasked.insert((wallet, token));
            self.active.insert((wallet, token));
        }
        if waits {
            self.waiting.insert((wallet, token));
        } else {
            self.waiting.remove(&(wallet, token));
        }
        for drafted in drafts {
            self.send(drafted);
        }
    }

    fn send(&mut self, drafted: Drafted) {
        let fact = match drafted {
            Drafted::Changed {
                change,
                block_hash,
                provider,
                delayed,
            } => {
                let revision = self
                    .revisions
                    .entry(change.fact_key())
                    .or_insert((0, change.block));
                let draft = PositionDraft {
                    revision: revision.0,
                    change: *change,
                    block_hash,
                    provider,
                    delayed,
                };
                revision.0 = revision.0.saturating_add(1);
                PositionFact::Changed(draft)
            }
            Drafted::Retracted {
                key,
                block,
                provider,
            } => PositionFact::Retracted {
                key,
                block,
                provider,
            },
        };
        self.out.facts.push(fact);
    }

    /// Drafts the positions whose changes waited for a fill, as far as they wait no more.
    fn draft_waiting(&mut self) {
        for (wallet, token) in std::mem::take(&mut self.waiting) {
            self.draft(wallet, token);
        }
    }

    // --- answers ---

    fn balances(
        &mut self,
        id: LedgerRequestId,
        holdings: &[(Wallet, TokenId)],
        answer: Result<LedgerAnswer, LedgerFailure>,
    ) {
        let read = match answer {
            Ok(LedgerAnswer::Balances { at, balances, .. }) if balances.len() == holdings.len() => {
                Some((at, balances))
            }
            Ok(_) => {
                warn!("a balance read answered with something else; it is tried again");
                None
            }
            Err(error) => {
                warn!(%error, "a balance read failed");
                None
            }
        };
        let mut wallets = BTreeSet::new();
        for (index, (wallet, token)) in holdings.iter().enumerate() {
            let balance = read.as_ref().and_then(|(at, balances)| {
                balances
                    .get(index)
                    .and_then(balance_micros)
                    .map(|balance| (*at, balance))
            });
            self.balance(id, *wallet, *token, balance);
            wallets.insert(*wallet);
        }
        let now = self.now;
        for wallet in wallets {
            if let Some(book) = self.wallets.get_mut(&wallet) {
                book.seeded(now);
            }
        }
    }

    /// The balance `id` read for one position, at its block; `None` when it failed.
    fn balance(
        &mut self,
        id: LedgerRequestId,
        wallet: Wallet,
        token: TokenId,
        read: Option<(BlockNumber, i64)>,
    ) {
        let (now, complete) = (self.now, self.complete);
        let floor = self.owed.get(&(wallet, token)).copied();
        let Some(pair) = self
            .wallets
            .get_mut(&wallet)
            .and_then(|book| book.pairs.get_mut(&token))
        else {
            return;
        };
        match pair.base {
            Base::Point { at, request } if request == Some(id) => match read {
                Some((read_at, balance))
                    if read_at == at && floor.is_none_or(|floor| at >= floor) =>
                {
                    pair.settle(balance, at, at);
                    self.owed.remove(&(wallet, token));
                    self.active.insert((wallet, token));
                    self.draft(wallet, token);
                }
                _ => {
                    // Past the provider's state window, or failing: read at its head instead,
                    // without holding finality. Below a read owed, re-baseline past it.
                    pair.base = Base::Latest {
                        request: None,
                        tries: 0,
                        due: now,
                        since: at,
                        mode: Mode::FirstSeen,
                    };
                    if let Some(floor) = floor.filter(|floor| at < *floor) {
                        pair.unknown(UnknownReason::FinalityStalled, now);
                        pair.read_past(floor, now);
                    }
                    self.unasked.insert((wallet, token));
                }
            },
            Base::Latest {
                request,
                tries,
                since,
                mode,
                ..
            } if request == Some(id) => match read {
                Some((at, balance)) if at >= since && floor.is_none_or(|floor| at >= floor) => {
                    pair.base = Base::Resolving { at, balance, mode };
                    if complete.is_some_and(|complete| complete >= at) {
                        self.resolve(wallet, token);
                    }
                }
                _ => {
                    let tries = tries.saturating_add(1);
                    if tries >= MAX_TRIES {
                        warn!(%wallet, %token, "a position's balance read is given up");
                        pair.state = PositionState::Unknown(UnknownReason::BaselineFailed);
                        pair.reason = UnknownReason::BaselineFailed;
                        pair.base = Base::Ready;
                        pair.dirty = true;
                    } else {
                        pair.base = Base::Latest {
                            request: None,
                            tries,
                            due: retry_at(now),
                            since,
                            mode,
                        };
                        self.unasked.insert((wallet, token));
                    }
                }
            },
            Base::Ready | Base::Point { .. } | Base::Latest { .. } | Base::Resolving { .. } => {}
        }
    }

    /// Settles a head read once every log through its block has arrived.
    fn resolve(&mut self, wallet: Wallet, token: TokenId) {
        let now = self.now;
        let Some(pair) = self
            .wallets
            .get_mut(&wallet)
            .and_then(|book| book.pairs.get_mut(&token))
        else {
            return;
        };
        let Base::Resolving { at, balance, mode } = pair.base else {
            return;
        };
        if let Some(&floor) = self.owed.get(&(wallet, token))
            && at < floor
        {
            pair.read_past(floor, now);
            self.unasked.insert((wallet, token));
            return;
        }
        match mode {
            Mode::FirstSeen => {
                let logged = pair
                    .changes
                    .iter()
                    .filter(|change| change.block <= at)
                    .fold(0_i64, |sum, change| sum.saturating_add(change.delta()));
                let through = pair
                    .changes
                    .first()
                    .filter(|change| change.block <= at)
                    .map_or(at, |change| before(change.block));
                match balance.checked_sub(logged).filter(|prior| *prior >= 0) {
                    Some(prior) => pair.settle(prior, through, at),
                    None => {
                        // The read and the logs disagree: read again and keep what follows.
                        pair.unknown(UnknownReason::BaselineFailed, now);
                        self.unasked.insert((wallet, token));
                    }
                }
            }
            Mode::Rebaseline => {
                pair.changes.retain(|change| change.block > at);
                pair.settle(balance, at, at);
            }
        }
        if pair.known() {
            self.owed.remove(&(wallet, token));
        }
        self.active.insert((wallet, token));
        self.draft(wallet, token);
    }

    fn resolve_complete(&mut self) {
        let Some(complete) = self.complete else {
            return;
        };
        let ready: Vec<(Wallet, TokenId)> = self
            .active
            .iter()
            .filter(|(wallet, token)| {
                self.wallets
                    .get(wallet)
                    .and_then(|book| book.pairs.get(token))
                    .is_some_and(
                        |pair| matches!(pair.base, Base::Resolving { at, .. } if at <= complete),
                    )
            })
            .copied()
            .collect();
        for (wallet, token) in ready {
            self.resolve(wallet, token);
        }
    }

    fn settlement(&mut self, tx: TxHash, tries: u8, answer: Result<LedgerAnswer, LedgerFailure>) {
        let Some(Receipt::Asked { block }) = self.receipts.get(&tx).copied() else {
            return;
        };
        let kind = match answer {
            Ok(LedgerAnswer::Receipt {
                receipt: Some(receipt),
                ..
            }) if receipt.tx == tx => Some(settled(&receipt)),
            Ok(_) => None,
            // No provider is final through the block yet, which is usual for a live log. The
            // read holds finality there, so waiting for one costs nothing: it is no try.
            Err(LedgerFailure::Fetch(FetchError::NotFinal { .. })) => {
                self.retries
                    .push((retry_at(self.now), Asked::Settlement { tx, block, tries }));
                return;
            }
            Err(error) => {
                warn!(%error, %tx, "a settlement's receipt read failed");
                None
            }
        };
        let kind = match kind {
            Some(kind) => kind,
            None if tries.saturating_add(1) < MAX_TRIES => {
                self.retries.push((
                    retry_at(self.now),
                    Asked::Settlement {
                        tx,
                        block,
                        tries: tries.saturating_add(1),
                    },
                ));
                return;
            }
            None => {
                warn!(%tx, "a settlement's receipt is given up; its changes are transfers");
                None
            }
        };
        self.receipts.insert(tx, Receipt::Read { block, kind });
        let pairs: Vec<(Wallet, TokenId)> = self
            .wallets
            .iter()
            .flat_map(|(wallet, book)| {
                book.pairs
                    .iter()
                    .filter(|(_, pair)| pair.changes.iter().any(|change| change.tx == tx))
                    .map(|(token, _)| (*wallet, *token))
            })
            .collect();
        for (wallet, token) in pairs {
            self.draft(wallet, token);
        }
    }

    /// The receipt of a transaction whose recorded changes no log brought in this run (I8),
    /// from a provider final through their block: see the module doc.
    fn evidence(
        &mut self,
        tx: TxHash,
        block: BlockNumber,
        tries: u8,
        answer: Result<LedgerAnswer, LedgerFailure>,
    ) {
        let (provider, receipt) = match answer {
            Ok(LedgerAnswer::Receipt { provider, receipt })
                if receipt
                    .as_ref()
                    .is_none_or(|receipt| receipt.tx == tx && receipt.malformed == 0) =>
            {
                (provider, receipt)
            }
            Ok(_) => {
                warn!(%tx, "a recorded change's receipt has a log that did not decode");
                self.keep_recorded(tx);
                return;
            }
            Err(error) => {
                warn!(%error, %tx, "a recorded change's receipt read failed");
                if tries.saturating_add(1) < MAX_TRIES {
                    self.retries.push((
                        retry_at(self.now),
                        Asked::Evidence {
                            tx,
                            block,
                            tries: tries.saturating_add(1),
                        },
                    ));
                } else {
                    self.keep_recorded(tx);
                }
                return;
            }
        };
        for position in self.evidence.remove(&tx).unwrap_or_default() {
            if !self.wallets.contains_key(&position.wallet) {
                continue;
            }
            match &receipt {
                Some(receipt) if moves(receipt, position.wallet, position.token) => {
                    if receipt.block == position.block {
                        self.omitted = self.omitted.saturating_add(1);
                        metrics::counter!("positions_omitted_transfers_total").increment(1);
                        warn!(key = %position.key, "a receipt shows a transfer no log brought");
                    } else {
                        metrics::counter!("positions_recorded_unjudged_total").increment(1);
                    }
                }
                Some(_) | None => self.out.facts.push(PositionFact::Retracted {
                    key: position.key,
                    block: position.block,
                    provider: provider.clone(),
                }),
            }
        }
    }

    /// Keeps the recorded changes of `tx` without evidence either way, and counts them.
    fn keep_recorded(&mut self, tx: TxHash) {
        let kept = self
            .evidence
            .remove(&tx)
            .map_or(0, |positions| positions.len());
        warn!(%tx, kept, "no evidence judged recorded changes; they are kept");
        metrics::counter!("positions_recorded_unjudged_total")
            .increment(u64::try_from(kept).unwrap_or(u64::MAX));
    }

    // --- own reads ---

    fn collect_reads(&mut self) {
        while let Some(joined) = self.reads.try_join_next_with_id() {
            let (id, read) = match joined {
                Ok((id, read)) => (id, Some(read)),
                Err(error) => {
                    // A dropped wallet's read is cancelled on purpose.
                    if !error.is_cancelled() {
                        warn!(%error, "a position read ended without a result");
                    }
                    (error.id(), None)
                }
            };
            let Some(ReadOut { reading, .. }) = self.reading.remove(&id) else {
                continue;
            };
            match (reading, read) {
                (Reading::Rows(wallets), Some(Read::Rows(Ok(rows)))) => self.loaded(&wallets, rows),
                (Reading::Rows(wallets), failed) => {
                    if let Some(Read::Rows(Err(error))) = failed {
                        warn!(%error, "followed wallets' rows could not be read");
                    }
                    self.to_load
                        .extend(wallets.into_iter().map(|(wallet, _)| wallet));
                    self.load_at = retry_at(self.now);
                }
                (Reading::Open(wallet, generation), read) => {
                    let open = match read.map(|read| match read {
                        Read::Open(open) => Some(*open),
                        Read::Rows(_) | Read::Audit(_) => None,
                    }) {
                        Some(Some(Ok(open))) => Some(open),
                        Some(Some(Err(error))) => {
                            warn!(%error, %wallet, "a wallet's OPEN positions could not be read");
                            None
                        }
                        Some(None) | None => None,
                    };
                    self.opened(wallet, generation, open);
                }
                (Reading::Audit(wallet, generation), read) => {
                    let audit = match read.map(|read| match read {
                        Read::Audit(audit) => Some(*audit),
                        Read::Rows(_) | Read::Open(_) => None,
                    }) {
                        Some(Some(Ok(audit))) => Some(audit),
                        Some(Some(Err(error))) => {
                            warn!(%error, %wallet, "a wallet's audit could not read its positions");
                            None
                        }
                        Some(None) | None => None,
                    };
                    self.audited(wallet, generation, audit);
                }
            }
        }
    }

    fn track_read(&mut self, handle: AbortHandle, reading: Reading) {
        self.reading.insert(
            handle.id(),
            ReadOut {
                reading,
                abort: handle,
            },
        );
    }

    fn spawn_loads(&mut self) {
        if self.to_load.is_empty() || self.now < self.load_at {
            return;
        }
        let wallets: Vec<(Wallet, u64)> = std::mem::take(&mut self.to_load)
            .into_iter()
            .filter_map(|wallet| {
                let book = self.wallets.get(&wallet)?;
                matches!(book.phase, Phase::Loading { .. }).then_some((wallet, book.generation))
            })
            .collect();
        if wallets.is_empty() {
            return;
        }
        let store = Arc::clone(&self.store);
        let list: Vec<Wallet> = wallets.iter().map(|(wallet, _)| *wallet).collect();
        let handle = self
            .reads
            .spawn(async move { Read::Rows(store.finalized_positions(&list).await) });
        self.track_read(handle, Reading::Rows(wallets));
    }

    /// The stored rows of `wallets`: a wallet with one at or after `from - 1` resumes, reading
    /// its older rows again, the others are seeded.
    fn loaded(&mut self, wallets: &[(Wallet, u64)], rows: Vec<FinalizedPosition>) {
        let now = self.now;
        let mut buffered = Vec::new();
        let mut by_wallet: BTreeMap<Wallet, Vec<FinalizedPosition>> = BTreeMap::new();
        for row in rows {
            by_wallet.entry(row.wallet).or_default().push(row);
        }
        for &(wallet, generation) in wallets {
            let Some(book) = self.wallets.get_mut(&wallet).filter(|book| {
                book.generation == generation && matches!(book.phase, Phase::Loading { .. })
            }) else {
                continue;
            };
            if book.phase == (Phase::Loading { stalled: true }) {
                // The stall dropped its changes up to it: every stored position is read again.
                for row in by_wallet.remove(&wallet).unwrap_or_default() {
                    let mut pair = Pair::from_row(&row);
                    if let Some(buffered) = book.pairs.remove(&row.token) {
                        pair.changes = buffered
                            .changes
                            .into_iter()
                            .filter(|change| change.block > row.applied_through)
                            .collect();
                    }
                    pair.unknown(UnknownReason::FinalityStalled, now);
                    book.pairs.insert(row.token, pair);
                    self.unasked.insert((wallet, row.token));
                    self.active.insert((wallet, row.token));
                }
                book.live(now);
                continue;
            }
            let seed_at = book.seed_at();
            let (valid, stale): (Vec<_>, Vec<_>) = by_wallet
                .remove(&wallet)
                .unwrap_or_default()
                .into_iter()
                .partition(|row| row.applied_through >= seed_at);
            let resumed = !valid.is_empty();
            for row in valid {
                let mut pair = Pair::from_row(&row);
                if let Some(buffered) = book.pairs.remove(&row.token) {
                    pair.changes = buffered
                        .changes
                        .into_iter()
                        .filter(|change| change.block > row.applied_through)
                        .collect();
                    if let PositionState::Unknown(reason) = buffered.state {
                        pair.unknown(reason, now);
                    }
                }
                if let PositionState::Unknown(reason) = pair.state {
                    pair.unknown(reason, now);
                    self.unasked.insert((wallet, row.token));
                }
                if !pair.ready() || !pair.changes.is_empty() {
                    self.active.insert((wallet, row.token));
                }
                if !pair.changes.is_empty() {
                    buffered.push((wallet, row.token));
                }
                book.pairs.insert(row.token, pair);
            }
            if resumed {
                // A row from before this coverage, of a token that has not moved since: every
                // transfer from `from` on is logged, so its balance at the head less the changes
                // logged by then is the one at `from - 1`. One that moved is read just before its
                // first change below.
                for row in stale {
                    if book.pairs.contains_key(&row.token) {
                        continue;
                    }
                    let mut pair = Pair::from_row(&row);
                    pair.base = Base::Latest {
                        request: None,
                        tries: 0,
                        due: now,
                        since: seed_at,
                        mode: Mode::FirstSeen,
                    };
                    book.pairs.insert(row.token, pair);
                    self.unasked.insert((wallet, row.token));
                    self.active.insert((wallet, row.token));
                }
                // Every transfer since `from` is logged: a token without a row is read just
                // before its first change.
                book.pairs.retain(|token, pair| {
                    if !matches!(pair.base, Base::Point { .. }) {
                        return true;
                    }
                    let Some(first) = pair.changes.first().map(|change| change.block) else {
                        return false;
                    };
                    let changes = std::mem::take(&mut pair.changes);
                    *pair = Pair {
                        changes,
                        ..Pair::pointed(pair.protocol, before(first))
                    };
                    self.unasked.insert((wallet, *token));
                    true
                });
                book.live(now);
            } else {
                for row in stale {
                    book.pairs
                        .entry(row.token)
                        .or_insert_with(|| Pair::pointed(row.protocol, seed_at));
                    self.unasked.insert((wallet, row.token));
                    self.active.insert((wallet, row.token));
                }
                book.phase = Phase::Opening {
                    tries: 0,
                    reading: false,
                    due: now,
                };
            }
        }
        // A row or seed put in place of a pair owed a read is owed it still.
        let owed: Vec<(Wallet, TokenId)> = self
            .owed
            .keys()
            .filter(|(held, _)| wallets.iter().any(|(loaded, _)| loaded == held))
            .copied()
            .collect();
        for (wallet, token) in owed {
            self.hold_owed(wallet, token);
        }
        // A transfer that arrived while the rows were read is drafted on its row.
        for (wallet, token) in buffered {
            self.draft(wallet, token);
        }
    }

    fn spawn_opens(&mut self) {
        let now = self.now;
        let mut starts = Vec::new();
        for (wallet, book) in &mut self.wallets {
            if let Phase::Opening {
                tries,
                reading: false,
                due,
            } = book.phase
                && due <= now
            {
                book.phase = Phase::Opening {
                    tries,
                    reading: true,
                    due,
                };
                starts.push((*wallet, book.generation));
            }
        }
        for (wallet, generation) in starts {
            let api = self.api.clone();
            // Every page, unlike an audit: a token the seed leaves out has no baseline until it
            // moves. Each page waits its turn in the Data API budget, so a long walk delays the
            // seed's reads: past the ~95 blocks of state a provider keeps, a balance at the seed
            // block falls back to one at the head less the logs since, which is as exact.
            // Finality waits at the wallet's coverage meanwhile, up to the 400-block cap, whose
            // stall drops the walk's result.
            let handle = self.reads.spawn(async move {
                Read::Open(Box::new(
                    seed::read_open(&api, wallet, NonZeroU32::MAX).await,
                ))
            });
            self.track_read(handle, Reading::Open(wallet, generation));
        }
    }

    /// A wallet's OPEN positions: each token's balance is read at `from - 1`.
    fn opened(&mut self, wallet: Wallet, generation: u64, read: Option<OpenRows>) {
        let now = self.now;
        let Some(book) = self
            .wallets
            .get_mut(&wallet)
            .filter(|book| book.generation == generation)
        else {
            return;
        };
        let Phase::Opening { tries, .. } = book.phase else {
            return;
        };
        match read {
            Some(open) => {
                if !open.complete {
                    warn!(%wallet, "a wallet's OPEN walk rejected rows; their tokens wait to move");
                }
                let seed_at = book.seed_at();
                for (token, protocol, condition) in tokens_of(&open.rows) {
                    if protocol == ProtocolVersion::CtfV1 {
                        book.conditions.insert(token, condition);
                    }
                    book.pairs
                        .entry(token)
                        .or_insert_with(|| Pair::pointed(protocol, seed_at));
                    self.unasked.insert((wallet, token));
                    self.active.insert((wallet, token));
                }
            }
            None => {
                let tries = tries.saturating_add(1);
                if tries < MAX_TRIES {
                    book.phase = Phase::Opening {
                        tries,
                        reading: false,
                        due: retry_at(now),
                    };
                    return;
                }
                warn!(%wallet, "a wallet's OPEN read is given up; only moved tokens are seeded");
            }
        }
        book.phase = Phase::Seeding;
        book.seeded(now);
    }

    /// Reads again the ledgers of at most [`AUDIT_PROBES`] of `wallet`'s tokens whose given-up
    /// lapses' reads ran out, those asked longest ago first, as a read given up is at an audit. One
    /// the wallet has a position of since is left to that position's own reads.
    fn probe_again(&mut self, wallet: Wallet) {
        let Some(book) = self.wallets.get(&wallet) else {
            return;
        };
        let mut ran_out: Vec<(u64, TokenId)> = Vec::new();
        let mut seen = Vec::new();
        // The map is ordered by wallet first: only this wallet's probes are visited.
        let first = (wallet, TokenId::from_be_bytes([0; 32]));
        let mine = self
            .probes
            .range(first..)
            .take_while(|((held, _), _)| *held == wallet);
        for ((_, token), probe) in mine {
            if probe.out > 0 || probe.given_up.is_none() {
                continue;
            }
            if book.pairs.contains_key(token) {
                seen.push(*token);
            } else {
                ran_out.push((probe.turn, *token));
            }
        }
        for token in seen {
            self.probes.remove(&(wallet, token));
        }
        ran_out.sort_unstable();
        for (_, token) in ran_out.into_iter().take(AUDIT_PROBES) {
            if let Some(probe) = self.probes.get_mut(&(wallet, token)) {
                probe.tries = 0;
            }
            self.ask_probe(wallet, token);
        }
    }

    fn start_audits(&mut self) {
        let Some(cursor) = self.health.cursor() else {
            return;
        };
        let now = self.now;
        let settled_by = cursor.time.saturating_sub(SETTLED_BEFORE_CURSOR);
        let mut starts = Vec::new();
        for (wallet, book) in &mut self.wallets {
            if book.phase != Phase::Live
                || book.audit.running.is_some()
                || book.audit.next_at.is_none_or(|at| at > now)
            {
                continue;
            }
            for (token, pair) in &mut book.pairs {
                if pair.ready()
                    && pair.state == PositionState::Unknown(UnknownReason::BaselineFailed)
                {
                    pair.unknown(UnknownReason::BaselineFailed, now);
                    self.unasked.insert((*wallet, *token));
                    self.active.insert((*wallet, *token));
                }
            }
            let held: BTreeMap<TokenId, (ProtocolVersion, Held)> = book
                .pairs
                .iter()
                .filter(|(token, pair)| {
                    pair.known() && pair.changes.is_empty() && !is_combo(pair.protocol, token)
                })
                .map(|(token, pair)| {
                    let held = Held {
                        size: pair.size,
                        applied_through: pair.applied_through,
                        baseline_block: pair.baseline_block,
                    };
                    (*token, (pair.protocol, held))
                })
                .collect();
            let nonzero: Vec<(TokenId, Option<ConditionId>)> = held
                .iter()
                .filter(|(_, (_, held))| held.size > 0)
                .map(|(token, (protocol, _))| {
                    let condition = match protocol {
                        ProtocolVersion::PmV2 => Some(v2_condition(token)),
                        ProtocolVersion::CtfV1 => book.conditions.get(token).copied(),
                    };
                    (*token, condition)
                })
                .collect();
            book.audit.running = Some(Snapshot { held, settled_by });
            starts.push((*wallet, book.generation, nonzero));
        }
        for (wallet, _, _) in &starts {
            self.probe_again(*wallet);
        }
        for (wallet, generation, nonzero) in starts {
            let api = self.api.clone();
            let handle = self.reads.spawn(async move {
                Read::Audit(Box::new(audit::read(&api, wallet, &nonzero).await))
            });
            self.track_read(handle, Reading::Audit(wallet, generation));
        }
    }

    /// An audit's read: two mismatches in a row make a position `Unknown(audit_mismatch)`.
    fn audited(&mut self, wallet: Wallet, generation: u64, read: Option<AuditRead>) {
        let now = self.now;
        let Some(book) = self
            .wallets
            .get_mut(&wallet)
            .filter(|book| book.generation == generation)
        else {
            return;
        };
        let Some(snapshot) = book.audit.running.take() else {
            return;
        };
        let outcome = match &read {
            Some(read) if read.complete => AuditOutcome::Complete,
            Some(_) => AuditOutcome::Incomplete,
            None => AuditOutcome::Failed,
        };
        metrics::counter!("positions_audits_total", "outcome" => outcome.as_str()).increment(1);
        book.audit.last = Some((now, outcome));
        let Some(read) = read else {
            book.audit.next_at = Some(now.saturating_add(AUDIT_EVERY));
            return;
        };
        for row in &read.rows {
            if protocol_of(row) == ProtocolVersion::CtfV1 {
                book.conditions.insert(row.token, row.condition);
            }
        }
        let tracked: BTreeSet<TokenId> = book.pairs.keys().copied().collect();
        let mut flipped = Vec::new();
        for verdict in audit::judge(&snapshot.held, &tracked, &read, snapshot.settled_by) {
            // A position that changed since the audit started is compared next time.
            let unchanged = match (
                snapshot.held.get(&verdict.token),
                book.pairs.get(&verdict.token),
            ) {
                (Some((_, held)), Some(pair)) => {
                    pair.known()
                        && pair.changes.is_empty()
                        && pair.size == held.size
                        && pair.applied_through == held.applied_through
                        && pair.baseline_block == held.baseline_block
                }
                (None, None) => true,
                (Some(_), None) | (None, Some(_)) => false,
            };
            if !unchanged {
                continue;
            }
            if verdict.agrees {
                book.audit.misses.remove(&verdict.token);
                continue;
            }
            let misses = book.audit.misses.entry(verdict.token).or_insert(0);
            *misses = misses.saturating_add(1);
            if *misses >= MISMATCHES {
                book.audit.misses.remove(&verdict.token);
                flipped.push((verdict.token, verdict.protocol));
            }
        }
        let every = if read.complete {
            AUDIT_EVERY
        } else {
            AUDIT_EVERY.saturating_mul(2)
        };
        book.audit.next_at = Some(now.saturating_add(every));
        let seed_at = book.seed_at();
        for (token, protocol) in flipped {
            warn!(%wallet, %token, "two audits in a row disagree with a position");
            let new = Some((protocol, seed_at));
            self.unknown(wallet, token, UnknownReason::AuditMismatch, new);
        }
    }

    fn ask_retries(&mut self) {
        let now = self.now;
        let (due, waiting): (Vec<_>, Vec<_>) = std::mem::take(&mut self.retries)
            .into_iter()
            .partition(|(at, _)| *at <= now);
        self.retries = waiting;
        for (_, asked) in due {
            let (tx, block) = match &asked {
                Asked::Settlement { tx, block, .. } | Asked::Evidence { tx, block, .. } => {
                    (*tx, *block)
                }
                Asked::Balances { .. } | Asked::Probe { .. } => continue,
            };
            self.request(LedgerRequest::Receipt { tx, block }, asked);
        }
    }

    /// Rows of the positions changed through `through`, folding their changes in.
    fn fold(&mut self, through: BlockNumber) -> Vec<FinalizedPosition> {
        let now = self.now;
        let mut rows = Vec::new();
        for (wallet, token) in std::mem::take(&mut self.active) {
            let Some(book) = self.wallets.get_mut(&wallet) else {
                continue;
            };
            let Some(pair) = book.pairs.get_mut(&token) else {
                continue;
            };
            if pair.ready() {
                let count = pair
                    .changes
                    .partition_point(|change| change.block <= through);
                let folded: Vec<Change> = pair.changes.drain(..count).collect();
                let mut gap = false;
                for change in &folded {
                    let delta = change.delta();
                    if pair.state == PositionState::Known && !gap {
                        let bought = (change.class() == Class::Trade)
                            .then(|| own_fill(&book.fills, change.tx, token, delta))
                            .flatten()
                            .filter(|fill| fill.side == Side::Buy)
                            .map(|fill| fill.amounts.notional.as_micros());
                        if let Some((size, cost)) = step(pair.size, pair.cost, delta, bought) {
                            (pair.size, pair.cost) = (size, cost);
                            continue;
                        }
                        // More left than was held: a transfer was missed.
                        gap = true;
                    }
                    pair.size = pair.size.saturating_add(delta).max(0);
                    pair.cost = None;
                }
                if !folded.is_empty() {
                    pair.applied_through = pair.applied_through.max(through);
                    pair.dirty = true;
                }
                if gap {
                    // After the fold, so its re-baseline reads past every change folded here.
                    pair.unknown(UnknownReason::Gap, now);
                    self.unasked.insert((wallet, token));
                }
            }
            let live = book.phase == Phase::Live;
            let settled = pair.ready() && pair.applied_through <= through;
            // A position owed a read is stored `Unknown` through every step until one comes, so a
            // restart, which forgets what is owed, re-baselines it past each step it missed.
            let owed = self.owed.contains_key(&(wallet, token))
                && !matches!(pair.base, Base::Point { .. });
            // Every log through `through` has arrived, so a settled row written by this step
            // holds through it; one read at a later block waits for the step that reaches its
            // block, and is `Unknown` at each step until then.
            if live && settled && pair.dirty {
                pair.applied_through = through;
                rows.extend(pair.row(wallet, token, through, pair.state));
                pair.dirty = false;
                pair.stored = true;
            } else if live && (pair.behind(through) || owed) {
                let state = PositionState::Unknown(pair.reason);
                rows.extend(pair.row(wallet, token, through, state));
                pair.stored = true;
            }
            if !pair.ready() || pair.dirty || !pair.changes.is_empty() || owed {
                self.active.insert((wallet, token));
            }
        }
        rows
    }

    /// Forgets what finality passed and no change still waiting needs.
    fn prune(&mut self, through: BlockNumber) {
        let mut needed = BTreeSet::new();
        for book in self.wallets.values_mut() {
            let waiting: BTreeSet<(TxHash, TokenId)> = book
                .pairs
                .iter()
                .flat_map(|(token, pair)| pair.changes.iter().map(|change| (change.tx, *token)))
                .collect();
            book.fills.retain(|(tx, token), fills| {
                let needed = waiting.contains(&(*tx, *token));
                fills.retain(|fill| needed || fill.block > through);
                !fills.is_empty()
            });
            needed.extend(waiting.into_iter().map(|(tx, _)| tx));
        }
        self.receipts.retain(|tx, receipt| match receipt {
            Receipt::Asked { .. } => true,
            Receipt::Read { block, .. } => *block > through || needed.contains(tx),
        });
        self.seen.retain(|_, block| *block > through);
        self.judged.retain(|_, block| *block > through);
        self.revisions.retain(|_, (_, block)| *block > through);
    }

    /// Forgets the settlement receipts no change waits for any more, with their reads.
    fn forget_receipts(&mut self) {
        let needed: BTreeSet<TxHash> = self
            .wallets
            .values()
            .flat_map(|book| book.pairs.values())
            .flat_map(|pair| pair.changes.iter().map(|change| change.tx))
            .collect();
        let unneeded =
            |asked: &Asked| matches!(asked, Asked::Settlement { tx, .. } if !needed.contains(tx));
        self.receipts.retain(|tx, _| needed.contains(tx));
        self.asked.retain(|_, asked| !unneeded(asked));
        self.retries.retain(|(_, asked)| !unneeded(asked));
    }
}

impl<S: PositionStore + 'static> WalletLedger for PositionTracker<S> {
    fn covered(&mut self, wallet: Wallet, from: BlockNumber) {
        // A read owed outlives the coverage it was owed in: only the wallet's drop forgets it.
        let owed: Vec<((Wallet, TokenId), BlockNumber)> = self
            .owed
            .iter()
            .filter(|((held, _), _)| *held == wallet)
            .map(|(key, floor)| (*key, *floor))
            .collect();
        self.dropped(wallet);
        self.owed.extend(owed);
        let generation = self.next_generation;
        self.next_generation = self.next_generation.wrapping_add(1);
        self.wallets.insert(wallet, Book::new(from, generation));
        self.to_load.push(wallet);
    }

    fn dropped(&mut self, wallet: Wallet) {
        self.wallets.remove(&wallet);
        // Its audit or OPEN walk stops: one left running would go on asking the Data API for a
        // wallet no rule follows.
        self.reading.retain(|_, out| {
            let mine = out.reading.wallet() == Some(wallet);
            if mine {
                out.abort.abort();
            }
            !mine
        });
        self.to_load.retain(|loading| *loading != wallet);
        self.unasked.retain(|(held, _)| *held != wallet);
        self.active.retain(|(held, _)| *held != wallet);
        self.lapsed.retain(|pair| pair.wallet != wallet);
        self.owed.retain(|(held, _), _| *held != wallet);
        self.probes.retain(|(held, _), _| *held != wallet);
        self.waiting.retain(|(held, _)| *held != wallet);
        for positions in self.evidence.values_mut() {
            positions.retain(|position| position.wallet != wallet);
        }
        // Its requests may go unanswered now.
        self.asked.retain(|_, asked| match asked {
            Asked::Balances { holdings } => holdings.iter().any(|(held, _)| *held != wallet),
            Asked::Probe { wallet: held, .. } => *held != wallet,
            Asked::Settlement { .. } | Asked::Evidence { .. } => true,
        });
        self.retries.retain(|(_, asked)| match asked {
            Asked::Probe { wallet: held, .. } => *held != wallet,
            Asked::Balances { .. } | Asked::Settlement { .. } | Asked::Evidence { .. } => true,
        });
        self.forget_receipts();
    }

    fn arrived_late(&mut self, log: &DecodedLog) {
        if let ChainEvent::Transfer(transfer) = &log.event {
            for (wallet, _) in sides(transfer) {
                for moved in &transfer.items {
                    let new = Some((transfer.protocol, log.block));
                    self.unknown(wallet, moved.token, UnknownReason::LateLog, new);
                }
            }
        }
    }

    fn stalled(&mut self, wallet: Wallet) {
        let now = self.now;
        let generation = self.next_generation;
        let Some(book) = self.wallets.get_mut(&wallet) else {
            return;
        };
        // Its logs come again as late logs; what they change is read anew.
        book.fills.clear();
        match book.phase {
            Phase::Opening { .. } | Phase::Seeding => {
                book.generation = generation;
                self.next_generation = self.next_generation.wrapping_add(1);
                book.live(now);
            }
            // Its rows are still read, however long that takes.
            Phase::Loading { .. } => book.phase = Phase::Loading { stalled: true },
            Phase::Live => {}
        }
        for (token, pair) in &mut book.pairs {
            pair.changes.clear();
            pair.unknown(UnknownReason::FinalityStalled, now);
            self.unasked.insert((wallet, *token));
            self.active.insert((wallet, *token));
        }
        self.forget_receipts();
    }

    fn finalize(&mut self, through: BlockNumber) -> Vec<FinalizedPosition> {
        self.complete = self.complete.max(Some(through));
        let lapsed: Vec<HeldPair> = self
            .lapsed
            .iter()
            .filter(|pair| pair.block <= through)
            .copied()
            .collect();
        for pair in lapsed {
            self.lapsed.remove(&pair);
            self.lapse_unknown(pair);
        }
        self.resolve_complete();
        let rows = self.fold(through);
        self.prune(through);
        rows
    }

    fn apply(&mut self, logs: LedgerLogs<'_>) -> LedgerOutput {
        let mut redraft = BTreeSet::new();
        match logs {
            LedgerLogs::Released(released) => {
                let mut lapses = false;
                for release in released {
                    match release {
                        Release::Log(log) => {
                            self.released = self.released.max(previous(log.log.block));
                            self.take_log(&log.log, &log.provider, log.delayed, &mut redraft);
                        }
                        Release::Removed(log) => self.remove_log(&log.log, &mut redraft),
                        // Only a wallet whose coverage held the block, as the pipeline stalls
                        // only those: one followed after it was seeded past the block.
                        Release::Lapsed(pair) => {
                            if self
                                .wallets
                                .get(&pair.wallet)
                                .is_some_and(|book| book.from <= pair.block)
                            {
                                lapses |= self.lapsed.insert(*pair);
                                self.probe(*pair);
                            }
                        }
                        Release::GaveUp(_) => {}
                    }
                }
                if lapses {
                    self.give_up_lapsed();
                }
            }
            LedgerLogs::Late { provider, logs } => {
                let mut fills = Vec::new();
                for log in logs {
                    match &log.event {
                        ChainEvent::Transfer(transfer) => {
                            for (wallet, _) in sides(transfer) {
                                for moved in &transfer.items {
                                    self.found(HeldPair {
                                        block: log.block,
                                        wallet,
                                        token: moved.token,
                                    });
                                }
                            }
                        }
                        ChainEvent::Fill(fill) => fills.push(HeldPair {
                            block: log.block,
                            wallet: fill.maker,
                            token: fill.token,
                        }),
                        ChainEvent::Resolution(_) | ChainEvent::Settlement(_) => {}
                    }
                    self.take_log(log, provider, true, &mut redraft);
                }
                // A held fill shares its pair with the transfer of its trade: only a known
                // transfer at that block shows nothing is missing.
                for pair in fills {
                    let transferred = self
                        .wallets
                        .get(&pair.wallet)
                        .and_then(|book| book.pairs.get(&pair.token))
                        .is_some_and(|held| {
                            held.changes.iter().any(|change| change.block == pair.block)
                        });
                    if transferred {
                        self.found(pair);
                    }
                }
            }
        }
        redraft.extend(std::mem::take(&mut self.waiting));
        for (wallet, token) in redraft {
            self.draft(wallet, token);
        }
        self.flush()
    }

    fn answered(
        &mut self,
        id: LedgerRequestId,
        answer: Result<LedgerAnswer, LedgerFailure>,
    ) -> LedgerOutput {
        match self.asked.remove(&id) {
            Some(Asked::Balances { holdings }) => self.balances(id, &holdings, answer),
            Some(Asked::Settlement { tx, tries, .. }) => self.settlement(tx, tries, answer),
            Some(Asked::Evidence { tx, block, tries }) => self.evidence(tx, block, tries, answer),
            Some(Asked::Probe {
                wallet,
                token,
                ledger,
            }) => self.probed(wallet, token, ledger, answer),
            None => {}
        }
        self.flush()
    }

    fn recorded(&mut self, recorded: &[RecordedPosition], through: BlockNumber) -> LedgerOutput {
        self.complete = self.complete.max(Some(through));
        self.resolve_complete();
        self.draft_waiting();
        for position in recorded {
            if self.seen.contains_key(&position.key)
                || self.judged.contains_key(&position.key)
                || !self.wallets.contains_key(&position.wallet)
            {
                continue;
            }
            self.judged.insert(position.key.clone(), position.block);
            let positions = self.evidence.entry(position.tx).or_default();
            let first = positions.is_empty();
            positions.push(position.clone());
            if first {
                self.request(
                    LedgerRequest::Receipt {
                        tx: position.tx,
                        block: position.block,
                    },
                    Asked::Evidence {
                        tx: position.tx,
                        block: position.block,
                        tries: 0,
                    },
                );
            }
        }
        self.flush()
    }

    fn poll(&mut self, now: UtcMillis) -> LedgerOutput {
        self.now = now;
        self.collect_reads();
        self.spawn_loads();
        self.spawn_opens();
        self.start_audits();
        self.ask_retries();
        self.draft_waiting();
        let out = self.flush();
        self.publish();
        out
    }

    fn held_from(&self) -> Option<BlockNumber> {
        let seeding = self.wallets.values().filter_map(|book| {
            let holds = !matches!(book.phase, Phase::Live | Phase::Loading { stalled: true });
            holds.then_some(book.from)
        });
        let receipts = self.receipts.values().filter_map(|receipt| match receipt {
            Receipt::Asked { block } => Some(*block),
            Receipt::Read { .. } => None,
        });
        let points = self.active.iter().filter_map(|(wallet, token)| {
            match self.wallets.get(wallet)?.pairs.get(token)?.base {
                Base::Point { at, .. } => Some(next(at)),
                Base::Ready | Base::Latest { .. } | Base::Resolving { .. } => None,
            }
        });
        let evidence = self
            .evidence
            .values()
            .flatten()
            .map(|position| position.block);
        let probes = self
            .probes
            .values()
            .filter(|probe| probe.out > 0)
            .filter_map(|probe| probe.hold);
        seeding
            .chain(receipts)
            .chain(points)
            .chain(evidence)
            .chain(probes)
            .min()
    }
}
