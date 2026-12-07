//! The finality sweep every 10 s over `(cursor, finalized]`: late logs enter `delayed`, retraction
//! only on positive evidence, a log missing under a matching hash is a provider fault; the finality
//! step after each swept range (A §3.3, §3.9).
//!
//! A sweep runs in two phases off the chain task, which keeps reading the feed meanwhile. The
//! first reads `finalized`, the head while S1's cap waits to be judged or the sockets' head is
//! stale, the range's last header
//! and every running filter's logs over the range, and the facts `seen_facts` holds in it. The
//! chain task then hands the logs to the sequencer, so a log missed live goes out `delayed`, and
//! lists what it released or the engine recorded in the range, and the held logs the sequencer
//! let lapse that it still owes the ledger, that the sweep lacks. The second phase reads the
//! canonical header of each such block: another hash is positive evidence of a reorg, and the
//! fact is retracted; the same hash means a provider left a log out, so another provider is asked
//! for the block and a log still missing is counted, never retracted, and a lapsed one stalls its
//! wallets. Only then does the finality step go out, never past the sequencer's lowest held block
//! or a lapsed log still owed.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use polyzing_core::event::envelope::{Envelope, Finality};
use polyzing_core::event::fact::{ChainId, FactKey};
use polyzing_core::event::kinds::Role;
use polyzing_core::ids::{BlockHash, BlockNumber, TokenId, TxHash, Wallet};
use polyzing_core::money::Side;
use polyzing_core::seams::ChainBlock;
use polyzing_store::seen::{SeenFact, SeenFacts};
use tracing::warn;

use crate::chain::backfill::{FetchError, on_first};
use crate::chain::coverage::capped_start;
use crate::chain::decode::{ChainEvent, DecodedLog, Decoder};
use crate::chain::legs::LegId;
use crate::chain::provider::Provider;
use crate::chain::rpc::{BlockTag, LogFilter};
use crate::chain::sequencer::{LogKey, Release, SequencedLog, Stream, Subscription};
use crate::chain::subscriptions::Carried;
use crate::chain::{ProviderName, RawLog};

/// How often a sweep runs while finality keeps up.
pub const SWEEP_EVERY: Duration = Duration::from_secs(10);

/// The most blocks one sweep covers; a sweep that falls behind runs again at once.
pub const MAX_SWEEP_BLOCKS: u64 = 300;

/// Finality more than this many blocks behind the head is Degraded (A §3.9).
pub const DEGRADED_LAG_BLOCKS: u64 = 60;

/// Finality more than this many blocks behind the head sweeps on the other provider first.
pub const OTHER_PROVIDER_LAG_BLOCKS: u64 = 400;

/// Pending S2/S3 state is kept for at most this many blocks below the head; what falls below
/// leaves its wallet `Unknown(finality_stalled)` (A §3.3).
pub const PENDING_CAP_BLOCKS: u64 = 400;

/// How far finality is behind, as the health page shows it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum FinalityState {
    /// Within [`DEGRADED_LAG_BLOCKS`] of the head.
    #[default]
    Healthy,
    /// More than [`DEGRADED_LAG_BLOCKS`] behind.
    Degraded,
    /// More than [`OTHER_PROVIDER_LAG_BLOCKS`] behind: sweeps go to the other provider first.
    OtherProvider,
}

impl FinalityState {
    /// The state at a lag of `lag` blocks between the head and the chain cursor.
    #[must_use]
    pub const fn of(lag: u64) -> Self {
        if lag > OTHER_PROVIDER_LAG_BLOCKS {
            Self::OtherProvider
        } else if lag > DEGRADED_LAG_BLOCKS {
            Self::Degraded
        } else {
            Self::Healthy
        }
    }
}

/// The fact key of a decoded fill's leg.
#[must_use]
pub fn leg_key(log: &DecodedLog) -> Option<FactKey> {
    match &log.event {
        ChainEvent::Fill(fill) => Some(LegId::of(fill, log.key.tx).fact_key(ChainId::POLYGON)),
        ChainEvent::Transfer(_) | ChainEvent::Resolution(_) | ChainEvent::Settlement(_) => None,
    }
}

/// The followed wallets a decoded log concerns: a fill's order wallet, a transfer's two sides.
#[must_use]
pub fn wallets_of(log: &DecodedLog) -> Vec<Wallet> {
    match &log.event {
        ChainEvent::Fill(fill) => vec![fill.maker],
        ChainEvent::Transfer(transfer) => vec![transfer.from, transfer.to],
        ChainEvent::Resolution(_) | ChainEvent::Settlement(_) => Vec::new(),
    }
}

/// The wallet and role of a trade leg's fact key, `leg:<chain>:<tx>:<wallet>:<token>:<side>:<role>`.
#[must_use]
pub fn leg_parts(key: &FactKey) -> Option<(Wallet, Role)> {
    leg_identity(key).map(|(_, wallet, _, _, role)| (wallet, role))
}

/// The transaction, wallet, token, side and role of a trade leg's fact key.
#[must_use]
pub fn leg_identity(key: &FactKey) -> Option<(TxHash, Wallet, TokenId, Side, Role)> {
    let parts: Vec<&str> = key.as_str().split(':').collect();
    let ["leg", _, tx, wallet, token, side, role] = parts.as_slice() else {
        return None;
    };
    let side = match *side {
        "buy" => Side::Buy,
        "sell" => Side::Sell,
        _ => return None,
    };
    let role = match *role {
        "taker" => Role::Taker,
        "maker" => Role::Maker,
        _ => return None,
    };
    Some((
        TxHash::from_str(tx).ok()?,
        Wallet::from_str(wallet).ok()?,
        TokenId::from_str(token).ok()?,
        side,
        role,
    ))
}

/// What finality has not confirmed yet: every log released from a block not yet swept, the
/// newest pending envelope of every leg, and every held log the sequencer let lapse that is
/// still owed to the ledger.
#[derive(Debug, Default)]
pub struct Pending {
    logs: BTreeMap<BlockNumber, Vec<SequencedLog>>,
    legs: BTreeMap<BlockNumber, HashMap<FactKey, Envelope>>,
    leg_blocks: HashMap<FactKey, BlockNumber>,
    lapsed: BTreeMap<BlockNumber, Vec<SequencedLog>>,
}

impl Pending {
    /// Nothing pending.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Tracks what the sequencer released: a log joins its block, a removal leaves it.
    pub fn track(&mut self, released: &[Release]) {
        for release in released {
            match release {
                Release::Log(log) => self
                    .logs
                    .entry(log.log.block)
                    .or_default()
                    .push(log.clone()),
                Release::Removed(log) => {
                    if let Some(logs) = self.logs.get_mut(&log.log.block) {
                        logs.retain(|held| held.log.key != log.log.key);
                        if logs.is_empty() {
                            self.logs.remove(&log.log.block);
                        }
                    }
                }
                Release::Lapsed(_) | Release::GaveUp(_) => {}
            }
        }
    }

    /// Owes the ledger each held log the sequencer let lapse ([`Sequencer::take_lapsed`]): it
    /// was never released, so it must reach the ledger late before finality passes its block.
    /// The pending cap never drops one, since the late floor that lapsed it is that far back
    /// already; the chain task gives one up only once more blocks are owed than the cap allows
    /// ([`Pending::take_lapsed_over`]).
    ///
    /// [`Sequencer::take_lapsed`]: crate::chain::sequencer::Sequencer::take_lapsed
    pub fn owe(&mut self, lapsed: Vec<SequencedLog>) {
        for log in lapsed {
            let owed = self.lapsed.entry(log.log.block).or_default();
            if owed.iter().all(|held| held.log.key != log.log.key) {
                owed.push(log);
            }
        }
    }

    /// The lapsed logs still owed, of blocks up to `to`.
    pub fn lapsed_through(&self, to: BlockNumber) -> impl Iterator<Item = &SequencedLog> + '_ {
        self.lapsed.range(..=to).flat_map(|(_, logs)| logs)
    }

    /// Every lapsed log still owed.
    pub fn lapsed(&self) -> impl Iterator<Item = &SequencedLog> + '_ {
        self.lapsed.values().flatten()
    }

    /// How many lapsed logs are still owed.
    #[must_use]
    pub fn lapsed_count(&self) -> usize {
        self.lapsed.values().map(Vec::len).sum()
    }

    /// Takes the lapsed logs still owed of the lowest blocks while more than `blocks` blocks
    /// owe some: they are given up, which bounds what a long stall keeps. The bound counts owed
    /// blocks, not their distance from the head, so a head that jumps after an outage leaves what
    /// is owed to the sweeps that resume.
    pub fn take_lapsed_over(&mut self, blocks: u64) -> Vec<SequencedLog> {
        let mut given_up = Vec::new();
        while u64::try_from(self.lapsed.len()).is_ok_and(|owed| owed > blocks) {
            if let Some((_, logs)) = self.lapsed.pop_first() {
                given_up.extend(logs);
            }
        }
        given_up
    }

    /// Owes the lapsed log `key` of `block` no more: it reached the ledger late, or its block
    /// turned out to hold it under no canonical hash. Returns whether it was owed.
    pub fn settle_lapsed(&mut self, block: BlockNumber, key: &LogKey) -> bool {
        let Some(owed) = self.lapsed.get_mut(&block) else {
            return false;
        };
        let before = owed.len();
        owed.retain(|log| log.log.key != *key);
        let settled = owed.len() < before;
        if owed.is_empty() {
            self.lapsed.remove(&block);
        }
        settled
    }

    /// Records the leg envelope just sent for `block`: a pending one waits for its confirmation,
    /// a final one needs none.
    pub fn leg(&mut self, envelope: &Envelope, block: BlockNumber) {
        self.forget_leg(&envelope.fact_key);
        if envelope.finality == Finality::Pending {
            self.legs
                .entry(block)
                .or_default()
                .insert(envelope.fact_key.clone(), envelope.clone());
            self.leg_blocks.insert(envelope.fact_key.clone(), block);
        }
    }

    /// Forgets the leg `key`, retracted or final, and returns its newest pending envelope.
    pub fn forget_leg(&mut self, key: &FactKey) -> Option<Envelope> {
        let block = self.leg_blocks.remove(key)?;
        let legs = self.legs.get_mut(&block)?;
        let envelope = legs.remove(key);
        if legs.is_empty() {
            self.legs.remove(&block);
        }
        envelope
    }

    /// The released logs of blocks `from` to `to`.
    pub fn logs_between(
        &self,
        from: BlockNumber,
        to: BlockNumber,
    ) -> impl Iterator<Item = &SequencedLog> + '_ {
        self.logs.range(from..=to).flat_map(|(_, logs)| logs)
    }

    /// Whether the released log `key` of `block` is still pending.
    #[must_use]
    pub fn holds(&self, block: BlockNumber, key: &LogKey) -> bool {
        self.logs
            .get(&block)
            .is_some_and(|logs| logs.iter().any(|log| log.log.key == *key))
    }

    /// Takes the pending leg envelopes of blocks up to `through`.
    pub fn take_legs_through(&mut self, through: BlockNumber) -> Vec<(BlockNumber, Envelope)> {
        let kept = self.legs.split_off(&next(through));
        let taken = std::mem::replace(&mut self.legs, kept);
        let mut legs = Vec::new();
        for (block, envelopes) in taken {
            for (key, envelope) in envelopes {
                self.leg_blocks.remove(&key);
                legs.push((block, envelope));
            }
        }
        legs
    }

    /// Forgets every log up to `through`, which finality has swept.
    pub fn prune_through(&mut self, through: BlockNumber) {
        self.logs = self.logs.split_off(&next(through));
        self.lapsed = self.lapsed.split_off(&next(through));
    }

    /// Drops everything below `floor`, past the pending cap, but the lapsed logs still owed;
    /// returns the wallets whose S2/S3 state was dropped.
    pub fn drop_below(&mut self, floor: BlockNumber) -> BTreeSet<Wallet> {
        let kept = self.logs.split_off(&floor);
        let dropped = std::mem::replace(&mut self.logs, kept);
        let kept_legs = self.legs.split_off(&floor);
        for (_, legs) in std::mem::replace(&mut self.legs, kept_legs) {
            for key in legs.keys() {
                self.leg_blocks.remove(key);
            }
        }
        dropped
            .values()
            .flatten()
            .filter(|log| log.subscription.stream != Stream::Trades)
            .flat_map(|log| wallets_of(&log.log))
            .collect()
    }

    /// How many blocks hold pending logs or legs.
    #[must_use]
    pub fn blocks(&self) -> usize {
        self.logs
            .keys()
            .chain(self.legs.keys())
            .collect::<BTreeSet<_>>()
            .len()
    }

    /// How many logs and legs are pending.
    #[must_use]
    pub fn facts(&self) -> usize {
        self.logs.values().map(Vec::len).sum::<usize>() + self.leg_blocks.len()
    }

    /// Forgets everything.
    pub fn clear(&mut self) {
        *self = Self::default();
    }
}

const fn next(block: BlockNumber) -> BlockNumber {
    crate::chain::coverage::next(block)
}

/// What a swept range showed.
#[derive(Debug, Default)]
pub struct Evidence {
    /// The keys of its logs.
    pub keys: HashSet<LogKey>,
    /// The hash of every block it has a log in, which is canonical: the range is final.
    pub canonical: BTreeMap<BlockNumber, BlockHash>,
    /// Every leg it holds, at its block hash.
    pub legs: HashSet<(FactKey, BlockHash)>,
    /// Every leg it holds, at any hash.
    pub leg_keys: HashSet<FactKey>,
}

impl Evidence {
    /// The evidence of `logs`.
    #[must_use]
    pub fn of<'a>(logs: impl IntoIterator<Item = &'a DecodedLog>) -> Self {
        let mut evidence = Self::default();
        for log in logs {
            evidence.add(log);
        }
        evidence
    }

    /// Adds `log`.
    pub fn add(&mut self, log: &DecodedLog) {
        self.keys.insert(log.key);
        self.canonical.insert(log.block, log.key.block_hash);
        if let Some(key) = leg_key(log) {
            self.legs.insert((key.clone(), log.key.block_hash));
            self.leg_keys.insert(key);
        }
    }
}

/// Something released or recorded in a swept range that the sweep lacks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lacking {
    /// A log the sequencer released, still pending.
    Held(SequencedLog),
    /// A held log the sequencer let lapse, owed to the ledger (`Pending::owe`). The check asks
    /// for its block by hash; a canonical block that still lacks it stalls its wallets, and
    /// another hash there owes it no more.
    Lapsed(SequencedLog),
    /// A leg `seen_facts` holds at `hash` that is not pending here, such as after a restart.
    Seen {
        /// The leg.
        key: FactKey,
        /// Its block.
        block: BlockNumber,
        /// The hash it was seen at.
        hash: BlockHash,
    },
    /// A followed wallet's leg `seen_facts` holds retracted at `hash`: its stored row goes once
    /// a checked header shows another hash there, whatever revision a write the engine never
    /// committed left it at.
    Retracted {
        /// The leg.
        key: FactKey,
        /// Its block.
        block: BlockNumber,
        /// The hash it was retracted at.
        hash: BlockHash,
    },
}

impl Lacking {
    /// Its block.
    #[must_use]
    pub const fn block(&self) -> BlockNumber {
        match self {
            Self::Held(log) | Self::Lapsed(log) => log.log.block,
            Self::Seen { block, .. } | Self::Retracted { block, .. } => *block,
        }
    }

    /// The hash it was released or seen at.
    #[must_use]
    pub const fn hash(&self) -> BlockHash {
        match self {
            Self::Held(log) | Self::Lapsed(log) => log.log.key.block_hash,
            Self::Seen { hash, .. } | Self::Retracted { hash, .. } => *hash,
        }
    }
}

/// What to sweep: from where, every running filter with its first block, and whether to read the
/// head too.
#[derive(Clone, Debug)]
pub struct SweepPlan {
    /// The first block: after the cursor, or the earliest coverage before the first cursor.
    pub from: BlockNumber,
    /// The filters, each with the subscription it stands for and its first covered block.
    pub filters: Vec<(Carried, LogFilter, BlockNumber)>,
    /// Whether the sweep reads the provider's head too.
    pub head: HeadRead,
    /// The fills (S2) of unfollowed wallets whose released taker legs the pending cap dropped
    /// while their filter covered them, from the first block of those legs: fetched whatever S1's
    /// cap leaves out, so the legs are handed on again even once S1's cap passed them.
    pub covered: Option<(LogFilter, BlockNumber)>,
    /// The first block whose seen facts are read, at or below `from`: after the cursor, also
    /// when every filter starts later, so a leg sent live there that S1's cap passed since is
    /// still confirmed or retracted before the finality step passes it.
    pub seen_from: BlockNumber,
}

/// Whether a sweep reads the provider's head too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeadRead {
    /// It does not.
    Skip,
    /// It does, after `finalized`, with no S1 cap to judge at it: S1 does not run.
    Read,
    /// It does if it can, after `finalized`, only for the newest height, as the sockets' head is
    /// stale: a failed read leaves the head out and fails no sweep.
    Stale,
    /// It does, after `finalized`, and judges S1's cap at it when what S1 missed is final: S1 is
    /// then swept from where [`TradesCap::at`] puts it.
    Judge(TradesCap),
}

/// What S1's backfill cap is judged on: S1 missed logs live, and no sweep judged them yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TradesCap {
    /// Where S1 is swept from before any cap: after the cursor, at or past its coverage.
    pub start: BlockNumber,
    /// The first block S1 may have missed live that no sweep judged, at or past `start`.
    pub missed: BlockNumber,
}

impl TradesCap {
    /// Where S1 is swept from once judged at `head`, and the range its cap leaves out, if any:
    /// an hour below `head`, from `start` on, only when what S1 missed reaches further back.
    /// The sweep fetches S1 from there and the chain task records the same cap, so no sweep
    /// asks for S1 below the start its cap sets.
    #[must_use]
    pub fn at(self, head: BlockNumber) -> (BlockNumber, Option<(BlockNumber, BlockNumber)>) {
        if capped_start(self.missed.max(self.start), head).1.is_none() {
            return (self.start, None);
        }
        capped_start(self.start, head)
    }

    /// The blocks of what S1 missed that a sweep judging the cap at `head` delivers, up to
    /// `finalized`: from the first one the cap keeps, at most [`MAX_SWEEP_BLOCKS`]. `None` when
    /// none of it is final yet.
    #[must_use]
    pub fn window(
        self,
        head: BlockNumber,
        finalized: BlockNumber,
    ) -> Option<(BlockNumber, BlockNumber)> {
        let first = self.missed.max(self.at(head).0);
        (first <= finalized).then(|| (first, last_swept(first, finalized)))
    }
}

/// S1's cap as a sweep judged it, at the head it read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TradesJudged {
    /// What it was judged on.
    pub cap: TradesCap,
    /// The last block of what S1 missed that the sweep fetched, from the first one the cap keeps:
    /// what S1 missed is judged through it once its round delivered it. `None` when none of what
    /// the cap keeps is final yet: only the cap is judged.
    pub through: Option<BlockNumber>,
}

/// What the first phase found.
#[derive(Debug)]
pub enum Found {
    /// Nothing past the plan's first block is final yet: the provider's head, when the plan asked
    /// for it and the provider gave it.
    Unfinal(Option<ChainBlock>),
    /// A range.
    Swept(Swept),
}

/// One range as the first phase fetched it.
#[derive(Debug)]
pub struct Swept {
    /// The provider that served it.
    pub provider: ProviderName,
    /// The first block.
    pub from: BlockNumber,
    /// The last block's header.
    pub to: ChainBlock,
    /// The provider's `finalized` block.
    pub finalized: BlockNumber,
    /// The provider's head, when the plan asked for it.
    pub head: Option<ChainBlock>,
    /// S1's cap, judged at `head`, when the plan asked for it and either what S1 missed is
    /// final or the cap leaves out blocks the range could reach.
    pub judged: Option<TradesJudged>,
    /// Every filter's logs: S1's also past `to`, through what its cap judged.
    pub logs: Vec<(Carried, Vec<RawLog>)>,
    /// The facts `seen_facts` holds in the range, and below it from `seen_from`.
    pub seen: Vec<SeenFact>,
    /// The first block of `seen`.
    pub seen_from: BlockNumber,
}

/// The first phase: `finalized`, the head when the plan asks for it, the range up to `finalized`
/// (at most [`MAX_SWEEP_BLOCKS`]), its logs and seen facts, these from `plan.seen_from`.
/// [`Found::Unfinal`] when nothing past `plan.from` is final yet, with the head when the plan
/// asks for it and the provider gives it: the chain task still learns how far the chain went
/// while `finalized` stands still. The covered fills (`SweepPlan::covered`) are fetched over
/// the range too, which starts no later than they do.
///
/// When the plan judges S1's cap and either what S1 missed is final or the cap leaves out blocks
/// up to `finalized`, S1 is swept from the start the cap sets at the head read, and the range from the first block any filter is then swept from: a
/// provider that refuses S1's older history, which the cap leaves out anyway, fails no sweep.
/// S1 is also fetched past the range, through [`TradesCap::window`]: what it missed goes out
/// within an hour of the head, however far the other filters' range lags. A filter's failed
/// `eth_getLogs` fails the sweep on that provider, so every filter's finality waits for it; it
/// is logged with the filter.
///
/// # Errors
///
/// [`FetchError`] when every provider failed, or the store did.
pub async fn sweep<S: SeenFacts>(
    providers: &[Arc<Provider>],
    store: &S,
    plan: &SweepPlan,
) -> Result<Found, FetchError> {
    let trades = plan
        .filters
        .iter()
        .find(|(carried, ..)| *carried == Carried::Trades)
        .map(|(_, filter, _)| filter);
    let (provider, found) = on_first(providers, |provider| async move {
        let finalized = provider
            .block(BlockTag::Finalized)
            .await?
            .ok_or(FetchError::NoBlock(BlockTag::Finalized))?;
        if finalized.number < plan.from {
            let head = match plan.head {
                HeadRead::Skip => None,
                HeadRead::Read | HeadRead::Stale | HeadRead::Judge(_) => newest(&provider).await,
            };
            return Ok(Shown::Unfinal(head));
        }
        let head = match plan.head {
            HeadRead::Skip => None,
            HeadRead::Stale => newest(&provider).await,
            HeadRead::Read | HeadRead::Judge(_) => Some(
                provider
                    .block(BlockTag::Latest)
                    .await?
                    .ok_or(FetchError::NoBlock(BlockTag::Latest))?,
            ),
        };
        let judged = match (plan.head, head, trades) {
            (HeadRead::Judge(cap), Some(head), Some(trades)) => {
                let (start, left_out) = cap.at(head.number);
                let window = cap.window(head.number, finalized.number);
                // With `finalized` over an hour behind the head none of what the cap keeps is
                // final, yet S1 is still swept from the cap's start, never below it.
                (window.is_some() || left_out.is_some() && cap.start <= finalized.number)
                    .then_some((cap, start, window, trades))
            }
            _ => None,
        };
        let starts: Vec<(Carried, &LogFilter, BlockNumber)> = plan
            .filters
            .iter()
            .map(|(carried, filter, start)| match judged {
                Some((_, trades, ..)) if *carried == Carried::Trades => (*carried, filter, trades),
                _ => (*carried, filter, *start),
            })
            .collect();
        let covered_start = plan.covered.as_ref().map(|(_, start)| *start);
        let from = match judged {
            Some(_) => starts
                .iter()
                .map(|(_, _, start)| *start)
                .chain(covered_start)
                .min()
                .unwrap_or(plan.from)
                .max(plan.from),
            None => plan.from,
        };
        if finalized.number < from {
            return Ok(Shown::Unfinal(head));
        }
        let last = last_swept(from, finalized.number);
        let to = if last == finalized.number {
            finalized
        } else {
            let tag = BlockTag::Number(last);
            // A header numbered otherwise is no header of the range's last block: it would move
            // the range, its logs and the finality step. It fails the sweep on this provider as
            // one it does not have, as in [`check`].
            provider
                .block(tag)
                .await?
                .filter(|header| header.number == last)
                .ok_or(FetchError::NoBlock(tag))?
        };
        let mut logs = Vec::with_capacity(starts.len().saturating_add(2));
        for (carried, filter, start) in starts {
            let first = from.max(start);
            if first <= to.number {
                logs.push((
                    carried,
                    logs_of(&provider, carried, filter, first, to.number).await?,
                ));
            }
        }
        if let Some((_, _, Some((first, through)), filter)) = judged {
            let past = first.max(next(to.number));
            if past <= through {
                logs.push((
                    Carried::Trades,
                    logs_of(&provider, Carried::Trades, filter, past, through).await?,
                ));
            }
        }
        if let Some((filter, start)) = &plan.covered {
            let first = from.max(*start);
            if first <= to.number {
                logs.push((
                    Carried::Trades,
                    logs_of(&provider, Carried::Trades, filter, first, to.number).await?,
                ));
            }
        }
        let judged = judged.map(|(cap, _, window, _)| TradesJudged {
            cap,
            through: window.map(|(_, through)| through),
        });
        Ok(Shown::Range(Range {
            from,
            finalized: finalized.number,
            to,
            head,
            judged,
            logs,
        }))
    })
    .await?;
    let Range {
        from,
        finalized,
        to,
        head,
        judged,
        logs,
    } = match found {
        Shown::Unfinal(head) => return Ok(Found::Unfinal(head)),
        Shown::Range(range) => range,
    };
    let seen_from = plan.seen_from.min(from);
    let seen = store.in_blocks(seen_from, to.number).await?;
    Ok(Found::Swept(Swept {
        provider,
        from,
        to,
        finalized,
        head,
        judged,
        logs,
        seen,
        seen_from,
    }))
}

/// What one provider showed of a sweep's range.
enum Shown {
    /// Nothing past the range's first block is final there yet: the head, if read.
    Unfinal(Option<ChainBlock>),
    /// The range.
    Range(Range),
}

/// A range as one provider showed it, before the seen facts are read.
struct Range {
    from: BlockNumber,
    finalized: BlockNumber,
    to: ChainBlock,
    head: Option<ChainBlock>,
    judged: Option<TradesJudged>,
    logs: Vec<(Carried, Vec<RawLog>)>,
}

/// `provider`'s head, read only for the newest height: a failure is logged and leaves it out.
async fn newest(provider: &Provider) -> Option<ChainBlock> {
    match provider.block(BlockTag::Latest).await {
        Ok(head) => head,
        Err(error) => {
            warn!(
                %error,
                provider = %provider.config().name(),
                "a sweep could not read the head; it goes on without it"
            );
            None
        }
    }
}

/// `filter`'s logs from `from` to `to` on `provider`; a failure is logged with the filter.
async fn logs_of(
    provider: &Provider,
    carried: Carried,
    filter: &LogFilter,
    from: BlockNumber,
    to: BlockNumber,
) -> Result<Vec<RawLog>, FetchError> {
    let logs = provider
        .get_logs(filter, from, to)
        .await
        .inspect_err(|error| {
            warn!(
                %error,
                filter = ?carried,
                provider = %provider.config().name(),
                from = from.get(),
                to = to.get(),
                "a sweep's eth_getLogs failed: the sweep fails on this provider, and every \
                 filter's finality waits for it"
            );
        })?;
    Ok(logs)
}

/// The last block a sweep from `from` covers: `finalized`, at most [`MAX_SWEEP_BLOCKS`] on.
fn last_swept(from: BlockNumber, finalized: BlockNumber) -> BlockNumber {
    BlockNumber::new(
        finalized
            .get()
            .min(from.get().saturating_add(MAX_SWEEP_BLOCKS - 1)),
    )
}

/// What the second phase checks.
#[derive(Clone, Debug, Default)]
pub struct Checks {
    /// The blocks whose canonical header to read.
    pub headers: BTreeSet<BlockNumber>,
    /// Blocks to ask another provider for, with the subscription its logs go in under, the
    /// filter of what is missing and the keys of the lapsed logs it must bring, when their hash
    /// turns out canonical.
    pub retries: Vec<(
        BlockNumber,
        BlockHash,
        Subscription,
        LogFilter,
        BTreeSet<LogKey>,
    )>,
}

/// What the second phase found.
#[derive(Debug, Default)]
pub struct Checked {
    /// The canonical headers read.
    pub headers: BTreeMap<BlockNumber, ChainBlock>,
    /// What the other providers returned for the retried blocks that decodes: by whom, and the
    /// subscription it goes in under.
    pub refetched: Vec<(ProviderName, Subscription, DecodedLog)>,
}

/// The second phase: canonical headers from the first provider that is final through every one
/// of them and serves them all, then each retry whose hash is canonical on the providers other
/// than `swept_by`, then on `swept_by`, until one answers with logs. A header is the only evidence a retraction rests on, so it never comes from
/// a provider that does not count its block as final: one on another fork shows another hash. A
/// retry that fails counts its logs as missing, which only a counter shows, so it never holds
/// finality back, except for a leg S1's cap passed that is owed a confirmation (the chain task's
/// `Round::unconfirmed`). A lapsed held log it still lacks stalls its wallets instead, so an
/// answer that brings other logs of the block, or a lapsed key only marked removed or in a copy
/// `decoder` cannot decode, but not a usable copy of every lapsed key asked for is no proof: the
/// next provider is asked too, until every one came or none is left. A log that does not decode
/// is counted by `decoder` and left out.
///
/// # Errors
///
/// [`FetchError`] when no provider final through the blocks served the headers; a header
/// numbered other than the block asked for is not served.
pub async fn check(
    providers: &[Arc<Provider>],
    swept_by: &ProviderName,
    checks: &Checks,
    decoder: &Decoder,
) -> Result<Checked, FetchError> {
    let last = checks.headers.last().copied();
    let (_, headers) = on_first(providers, |provider| async move {
        let mut headers = BTreeMap::new();
        if let Some(last) = last {
            let finalized = provider
                .block(BlockTag::Finalized)
                .await?
                .ok_or(FetchError::NoBlock(BlockTag::Finalized))?;
            if finalized.number < last {
                return Err(FetchError::NotFinal {
                    block: last,
                    finalized: finalized.number,
                });
            }
        }
        for number in &checks.headers {
            let tag = BlockTag::Number(*number);
            // A header numbered otherwise is no header of the block asked for: it fails the
            // check on this provider as one it does not have.
            let header = provider
                .block(tag)
                .await?
                .filter(|header| header.number == *number)
                .ok_or(FetchError::NoBlock(tag))?;
            headers.insert(*number, header);
        }
        Ok(headers)
    })
    .await?;
    // The providers other than `swept_by` first, as its sweep left the logs out; it still comes
    // last, since an ask by hash is not the range it swept, and a leg S1's cap passed holds
    // finality until one answers.
    let mut retry_on = providers.to_vec();
    retry_on.sort_by_key(|provider| provider.config().name() == swept_by);
    let mut refetched = Vec::new();
    for (block, hash, subscription, filter, wanted) in &checks.retries {
        let canonical = headers.get(block).map(|header: &ChainBlock| header.hash);
        if canonical != Some(*hash) {
            continue;
        }
        let mut outstanding = wanted.clone();
        for provider in &retry_on {
            let name = provider.config().name();
            match provider.get_logs_at(filter, *hash).await {
                // No logs under a canonical hash is what the sweep that left them out answered
                // too: no evidence either way, so the next provider is asked.
                Ok(logs) if logs.is_empty() => {}
                Ok(logs) => {
                    let decoded: Vec<DecodedLog> = logs
                        .iter()
                        .filter_map(|raw| decoder.decode(raw).ok())
                        .collect();
                    // A log marked removed under a canonical hash, or one that does not decode,
                    // recovers nothing: only a live copy of the block asked for is handed on.
                    for log in decoded
                        .iter()
                        .filter(|log| !log.removed && log.key.block_hash == *hash)
                    {
                        outstanding.remove(&log.key);
                    }
                    refetched.extend(
                        decoded
                            .into_iter()
                            .map(|log| (name.clone(), *subscription, log)),
                    );
                    if outstanding.is_empty() {
                        break;
                    }
                }
                Err(error) => warn!(
                    provider = %name,
                    %error,
                    block = block.get(),
                    "a missing log's block could not be asked again on this provider"
                ),
            }
        }
    }
    Ok(Checked { headers, refetched })
}

#[cfg(test)]
mod tests {
    use polyzing_core::ids::{ProtocolVersion, TokenId, TxHash};
    use polyzing_core::money::{Shares, Side};

    use super::*;
    use crate::chain::decode::{Transfer, TransferItem};

    fn n(number: u64) -> BlockNumber {
        BlockNumber::new(number)
    }

    fn cap(start: u64, missed: u64) -> TradesCap {
        TradesCap {
            start: n(start),
            missed: n(missed),
        }
    }

    #[test]
    fn s1_is_capped_from_its_start_only_when_what_it_missed_is_over_an_hour_old() {
        let head = n(10_000);
        assert_eq!(cap(9_000, 9_000).at(head), (n(9_000), None));
        assert_eq!(cap(8_200, 8_200).at(head), (n(8_200), None));
        // Read live below what it missed: an older start is no reason to cap.
        assert_eq!(cap(4_600, 8_200).at(head), (n(4_600), None));
        assert_eq!(
            cap(4_600, 8_199).at(head),
            (n(8_200), Some((n(4_600), n(8_199))))
        );
        assert_eq!(
            cap(4_600, 4_600).at(head),
            (n(8_200), Some((n(4_600), n(8_199))))
        );
        // What it missed counts from its start at the earliest.
        assert_eq!(
            cap(4_600, 100).at(head),
            (n(8_200), Some((n(4_600), n(8_199))))
        );
        assert_eq!(cap(0, 0).at(n(100)), (n(0), None));
        assert_eq!(cap(0, 0).at(n(0)), (n(0), None));
        assert_eq!(cap(0, 0).at(n(1_801)), (n(1), Some((n(0), n(0)))));
    }

    #[test]
    fn what_s1_missed_is_delivered_from_where_its_cap_keeps_it_up_to_finalized() {
        let head = n(10_000);
        // Nothing of it final yet.
        assert_eq!(cap(4_600, 9_997).window(head, n(9_996)), None);
        // Within the hour: from what it missed, at most a sweep's blocks.
        assert_eq!(
            cap(4_600, 9_000).window(head, n(9_996)),
            Some((n(9_000), n(9_299)))
        );
        assert_eq!(
            cap(4_600, 9_900).window(head, n(9_996)),
            Some((n(9_900), n(9_996)))
        );
        // Over an hour old: from where the cap starts it, never below.
        assert_eq!(
            cap(1_000, 1_400).window(head, n(9_996)),
            Some((n(8_200), n(8_499)))
        );
        assert_eq!(cap(0, 0).window(n(0), n(0)), Some((n(0), n(0))));
    }

    #[test]
    fn a_sweep_covers_at_most_its_block_count_up_to_finalized() {
        assert_eq!(last_swept(n(100), n(50)), n(50));
        assert_eq!(last_swept(n(100), n(1_000)), n(399));
        assert_eq!(last_swept(n(100), n(399)), n(399));
        assert_eq!(last_swept(n(u64::MAX - 5), n(u64::MAX)), n(u64::MAX));
    }

    fn lapsed(block: u64, index: u32) -> SequencedLog {
        let wallet = Wallet::from_bytes([7; 20]);
        SequencedLog {
            provider: ProviderName::new("alpha").unwrap(),
            subscription: Subscription {
                stream: Stream::WalletTransfers,
                chunk: 0,
            },
            log: DecodedLog {
                key: LogKey {
                    block_hash: BlockHash::from_bytes([u8::try_from(block % 256).unwrap(); 32]),
                    tx: TxHash::from_bytes([3; 32]),
                    log_index: index,
                },
                block: n(block),
                removed: false,
                event: ChainEvent::Transfer(Transfer {
                    ledger: wallet,
                    protocol: ProtocolVersion::CtfV1,
                    operator: wallet,
                    from: wallet,
                    to: Wallet::from_bytes([8; 20]),
                    items: vec![TransferItem {
                        token: TokenId::from_be_bytes([2; 32]),
                        amount: Shares::from_micros(1).unwrap(),
                    }],
                }),
            },
            delayed: false,
            observed: 0,
        }
    }

    #[test]
    fn a_lapsed_log_is_owed_once_until_it_settles_or_finality_passes_it_never_past_the_cap() {
        let mut pending = Pending::new();
        let (first, second, later) = (lapsed(10, 1), lapsed(10, 2), lapsed(12, 0));
        pending.owe(vec![first.clone(), second.clone()]);
        pending.owe(vec![first.clone(), later.clone()]);
        assert_eq!(pending.lapsed().count(), 3);
        assert_eq!(
            pending.lapsed_through(n(11)).cloned().collect::<Vec<_>>(),
            [first.clone(), second.clone()]
        );
        // The pending cap drops what was released, never what is owed.
        assert!(pending.drop_below(n(20)).is_empty());
        assert_eq!(pending.lapsed().count(), 3);
        assert!(pending.settle_lapsed(n(10), &first.log.key));
        assert!(!pending.settle_lapsed(n(10), &first.log.key));
        assert!(!pending.settle_lapsed(n(12), &second.log.key));
        pending.prune_through(n(10));
        assert_eq!(pending.lapsed().collect::<Vec<_>>(), [&later]);
        assert!(pending.settle_lapsed(n(12), &later.log.key));
        assert_eq!(pending.lapsed().count(), 0);
    }

    #[test]
    fn owed_past_the_block_bound_the_lowest_blocks_are_given_up_whole() {
        let mut pending = Pending::new();
        assert!(pending.take_lapsed_over(0).is_empty());
        let (first, second, middle, last) = (
            lapsed(10, 1),
            lapsed(10, 2),
            lapsed(5_000, 0),
            lapsed(90_000, 3),
        );
        pending.owe(vec![
            last.clone(),
            first.clone(),
            middle.clone(),
            second.clone(),
        ]);
        assert!(pending.take_lapsed_over(3).is_empty());
        assert_eq!(pending.lapsed_count(), 4);
        assert_eq!(pending.take_lapsed_over(2), [first, second]);
        assert_eq!(pending.take_lapsed_over(1), [middle]);
        assert_eq!(pending.lapsed().collect::<Vec<_>>(), [&last]);
        assert_eq!(pending.take_lapsed_over(0), [last]);
        assert_eq!(pending.lapsed_count(), 0);
    }

    #[test]
    fn lag_states() {
        assert_eq!(FinalityState::of(0), FinalityState::Healthy);
        assert_eq!(FinalityState::of(60), FinalityState::Healthy);
        assert_eq!(FinalityState::of(61), FinalityState::Degraded);
        assert_eq!(FinalityState::of(400), FinalityState::Degraded);
        assert_eq!(FinalityState::of(401), FinalityState::OtherProvider);
    }

    #[test]
    fn a_leg_key_gives_its_wallet_and_role() {
        let wallet = Wallet::from_bytes([7; 20]);
        for role in [Role::Taker, Role::Maker] {
            let key = FactKey::trade_leg(
                ChainId::POLYGON,
                TxHash::from_bytes([1; 32]),
                wallet,
                TokenId::from_be_bytes([2; 32]),
                Side::Buy,
                role,
            );
            assert_eq!(leg_parts(&key), Some((wallet, role)));
        }
        let other: FactKey = "evt:0198d4a2-0000-7000-8000-000000000000".parse().unwrap();
        assert_eq!(leg_parts(&other), None);
    }
}
