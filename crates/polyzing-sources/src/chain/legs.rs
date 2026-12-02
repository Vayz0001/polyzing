//! Legs: closed fills become one `TradeLeg` per `(tx_hash, wallet, token_id, side, role)`, and a
//! later fill of the same leg is a new revision (A §3.3, §6.7).
//!
//! The aggregator takes what the sequencer releases, in batches: every fill of one batch joins its
//! leg before the leg is emitted, so one closed group's fills make one leg, not a revision. A
//! leg's amounts are summed over its live fills of one fork and its price rounded once from the
//! sums; a removed fill leaves the leg, and a leg left with no fill is retracted.
//!
//! A reorg can deliver the replacement fork's copy of a fill (another block hash, so another
//! log) before the old fork's removal. The leg is built from the fills of the fork the sequencer
//! observed last, by when it first saw each fork's fills, not by release order (which sorts by
//! log index); the other forks' fills wait aside until a removal or a re-inclusion decides them,
//! so the two copies are never summed.

use std::collections::{BTreeMap, HashMap};

use polyzing_core::event::fact::{ChainId, FactKey};
use polyzing_core::event::kinds::{MarketLink, Role, TradeLeg};
use polyzing_core::ids::{BlockHash, BlockNumber, ProtocolVersion, TokenId, TxHash, Wallet};
use polyzing_core::money::{FillAmounts, FillError, Price, Shares, Side, Usdc, notional_and_price};

use crate::chain::ProviderName;
use crate::chain::decode::{ChainEvent, Fill, market_link_without_lookup};
use crate::chain::sequencer::{LogKey, RETAINED_BLOCKS, Release, SequencedLog};

/// A leg's identity: its fact key without the chain (A §3.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LegId {
    /// The transaction.
    pub tx: TxHash,
    /// The order's wallet.
    pub wallet: Wallet,
    /// The token.
    pub token: TokenId,
    /// The order's side.
    pub side: Side,
    /// Taker or maker.
    pub role: Role,
}

impl LegId {
    /// The leg `fill` of transaction `tx` belongs to.
    #[must_use]
    pub fn of(fill: &Fill, tx: TxHash) -> Self {
        Self {
            tx,
            wallet: fill.maker,
            token: fill.token,
            side: fill.side,
            role: fill.role(),
        }
    }

    /// The leg's fact key on `chain`.
    #[must_use]
    pub fn fact_key(&self, chain: ChainId) -> FactKey {
        FactKey::trade_leg(
            chain,
            self.tx,
            self.wallet,
            self.token,
            self.side,
            self.role,
        )
    }
}

/// What a batch did to one leg.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LegUpdate {
    /// A new leg (revision 0) or a changed one: a late fill, a removed fill, a re-inclusion.
    Revised {
        /// The leg. Its market is `Combo` for a combo token and `Unknown` otherwise, for the
        /// token resolver to fill in.
        leg: Box<TradeLeg>,
        /// 0 for the first emission, then 1, 2, ...
        revision: u16,
        /// The provider of the batch's earliest fill of the leg.
        provider: ProviderName,
        /// A fill of this change was never seen live.
        delayed: bool,
    },
    /// Every fill of an emitted leg was removed by a reorg.
    Retracted {
        /// The leg.
        id: LegId,
        /// The provider of the earliest removal.
        provider: ProviderName,
    },
    /// The leg's sums cannot be represented; the leg is not emitted.
    Invalid {
        /// The leg.
        id: LegId,
        /// Why.
        error: LegError,
    },
}

/// Why a leg's fills make no leg.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LegError {
    /// The summed shares or collateral exceed the `i64` micro-unit range.
    #[error("a leg's summed amounts exceed the i64 micro-unit range")]
    AmountOverflow,
    /// More than 65,535 fills.
    #[error("a leg has more than 65,535 fills")]
    TooManyFills,
    /// The sums make no price.
    #[error("a leg's sums make no price: {0}")]
    Price(#[from] FillError),
}

/// Aggregates fills into legs and their revisions.
///
/// It keeps a leg until finality prunes it or it falls [`RETAINED_BLOCKS`] behind the newest
/// fill, so a late fill or a removal can still revise it.
#[derive(Debug, Default)]
pub struct LegAggregator {
    legs: HashMap<LegId, LegEntry>,
    fills: HashMap<LogKey, LegId>,
    newest: Option<BlockNumber>,
    windowed_at: Option<BlockNumber>,
}

#[derive(Debug)]
struct LegEntry {
    /// The newest block of any of its fills, for pruning.
    block: BlockNumber,
    fills: BTreeMap<LogKey, Part>,
    /// Each fork with fills, and when the sequencer first observed its block.
    forks: Vec<(BlockHash, u64)>,
    revision: Option<u16>,
    live: bool,
}

impl LegEntry {
    /// The fork the leg is built from: the one observed last; `None` once no fill is left.
    fn fork(&self) -> Option<BlockHash> {
        self.forks
            .iter()
            .max_by_key(|(_, observed)| *observed)
            .map(|(hash, _)| *hash)
    }
}

#[derive(Clone, Copy, Debug)]
struct Part {
    block: BlockNumber,
    exchange: Wallet,
    protocol: ProtocolVersion,
    amounts: FillAmounts,
}

/// The batch's earliest release of one leg, for output order and attribution.
#[derive(Debug)]
struct Touch {
    first: (BlockNumber, u32, LogKey),
    provider: ProviderName,
    delayed: bool,
}

impl LegAggregator {
    /// An empty aggregator.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Applies one batch of releases and returns the legs it changed, ordered by their earliest
    /// changed fill, so the same releases in any order give the same updates.
    pub fn apply(&mut self, released: &[Release]) -> Vec<LegUpdate> {
        let mut touched: HashMap<LegId, Touch> = HashMap::new();
        for release in released {
            let (entry, removed) = match release {
                Release::Log(entry) => (entry, false),
                Release::Removed(entry) => (entry, true),
                Release::Lapsed(_) | Release::GaveUp(_) => continue,
            };
            let ChainEvent::Fill(fill) = &entry.log.event else {
                continue;
            };
            let id = LegId::of(fill, entry.log.key.tx);
            let changed = if removed {
                self.remove_fill(&entry.log.key)
            } else {
                self.add_fill(id, entry, fill)
            };
            if changed {
                touch(&mut touched, id, entry);
            }
        }
        let mut order: Vec<(LegId, Touch)> = touched.into_iter().collect();
        order.sort_by_key(|(_, touch)| touch.first);
        let updates = order
            .into_iter()
            .filter_map(|(id, touch)| self.update(id, touch))
            .collect();
        self.window();
        updates
    }

    /// Forgets every leg at or below `block`, which finality has swept.
    pub fn prune_through(&mut self, block: BlockNumber) {
        self.keep_legs(|entry| entry.block > block);
    }

    /// The number of legs kept.
    #[must_use]
    pub fn retained_legs(&self) -> usize {
        self.legs.len()
    }

    /// Adds a fill; whether the leg as built changed, which a fill of a fork set aside does not.
    fn add_fill(&mut self, id: LegId, entry: &SequencedLog, fill: &Fill) -> bool {
        let key = entry.log.key;
        if self.fills.contains_key(&key) {
            return false;
        }
        let block = entry.log.block;
        self.fills.insert(key, id);
        let leg = self.legs.entry(id).or_insert_with(|| LegEntry {
            block,
            fills: BTreeMap::new(),
            forks: Vec::new(),
            revision: None,
            live: false,
        });
        leg.block = leg.block.max(block);
        leg.fills.insert(
            key,
            Part {
                block,
                exchange: fill.exchange,
                protocol: fill.protocol,
                amounts: fill.amounts,
            },
        );
        if !leg.forks.iter().any(|(hash, _)| *hash == key.block_hash) {
            leg.forks.push((key.block_hash, entry.observed));
        }
        self.newest = self.newest.max(Some(block));
        // A fill changes the leg only when its fork is the one the leg is built from.
        leg.fork() == Some(key.block_hash)
    }

    /// Removes a fill; whether the leg as built changed, which a fill of a fork set aside does not.
    fn remove_fill(&mut self, key: &LogKey) -> bool {
        let Some(id) = self.fills.remove(key) else {
            return false;
        };
        let Some(leg) = self.legs.get_mut(&id) else {
            return false;
        };
        let built_from = leg.fork();
        if leg.fills.remove(key).is_none() {
            return false;
        }
        if !leg
            .fills
            .keys()
            .any(|kept| kept.block_hash == key.block_hash)
        {
            leg.forks.retain(|(hash, _)| *hash != key.block_hash);
        }
        built_from == Some(key.block_hash)
    }

    fn update(&mut self, id: LegId, touch: Touch) -> Option<LegUpdate> {
        let entry = self.legs.get_mut(&id)?;
        let Some(fork) = entry.fork() else {
            if !entry.live {
                return None;
            }
            entry.live = false;
            return Some(LegUpdate::Retracted {
                id,
                provider: touch.provider,
            });
        };
        match leg_of(&id, fork, &entry.fills) {
            Ok(leg) => {
                let revision = entry.revision.map_or(0, |last| last.saturating_add(1));
                entry.revision = Some(revision);
                entry.live = true;
                Some(LegUpdate::Revised {
                    leg: Box::new(leg),
                    revision,
                    provider: touch.provider,
                    delayed: touch.delayed,
                })
            }
            Err(error) => Some(LegUpdate::Invalid { id, error }),
        }
    }

    /// Drops legs more than [`RETAINED_BLOCKS`] behind the newest fill, once per new block.
    fn window(&mut self) {
        let Some(newest) = self.newest else {
            return;
        };
        if self.windowed_at == Some(newest) {
            return;
        }
        self.windowed_at = Some(newest);
        let oldest = newest.get().saturating_sub(RETAINED_BLOCKS);
        self.keep_legs(|entry| entry.block.get() >= oldest);
    }

    fn keep_legs(&mut self, keep: impl Fn(&LegEntry) -> bool) {
        self.legs.retain(|_, entry| keep(entry));
        let legs = &self.legs;
        self.fills.retain(|_, id| legs.contains_key(id));
    }
}

fn touch(touched: &mut HashMap<LegId, Touch>, id: LegId, entry: &SequencedLog) {
    let at = (entry.log.block, entry.log.key.log_index, entry.log.key);
    let touch = touched.entry(id).or_insert_with(|| Touch {
        first: at,
        provider: entry.provider.clone(),
        delayed: false,
    });
    if at < touch.first {
        touch.first = at;
        touch.provider = entry.provider.clone();
    }
    touch.delayed |= entry.delayed;
}

/// The leg of the fills of `fork`, of which there is at least one.
fn leg_of(
    id: &LegId,
    fork: BlockHash,
    fills: &BTreeMap<LogKey, Part>,
) -> Result<TradeLeg, LegError> {
    let forked = || fills.iter().filter(|(key, _)| key.block_hash == fork);
    let mut shares = Shares::ZERO;
    let mut notional = Usdc::ZERO;
    for (_, part) in forked() {
        shares = shares
            .checked_add(part.amounts.shares)
            .ok_or(LegError::AmountOverflow)?;
        notional = notional
            .checked_add(part.amounts.notional)
            .ok_or(LegError::AmountOverflow)?;
    }
    let count = u16::try_from(forked().count()).map_err(|_| LegError::TooManyFills)?;
    // Every fill of one transaction on one fork is in one block; the first speaks for the leg.
    let Some((key, first)) = forked().next() else {
        return Err(LegError::Price(FillError::ZeroShares));
    };
    Ok(TradeLeg {
        protocol: first.protocol,
        exchange: first.exchange,
        tx: id.tx,
        block: first.block,
        block_hash: Some(key.block_hash),
        wallet: id.wallet,
        role: id.role,
        side: id.side,
        token: id.token,
        shares,
        notional,
        price: price_of(notional, shares)?,
        fills: count,
        market: market_link_without_lookup(first.protocol, &id.token)
            .unwrap_or(MarketLink::Unknown),
    })
}

/// `notional / shares` rounded half-even once: the rule `notional_and_price` applies to one
/// fill, whose buy-side words are collateral then shares, applied to the leg's sums.
fn price_of(notional: Usdc, shares: Shares) -> Result<Price, FillError> {
    notional_and_price(
        Side::Buy,
        word(notional.as_micros()),
        word(shares.as_micros()),
    )
    .map(|amounts| amounts.price)
}

/// A non-negative micro-unit amount as a big-endian uint256 word.
fn word(micros: i64) -> [u8; 32] {
    let mut word = [0u8; 32];
    for (slot, byte) in word
        .iter_mut()
        .skip(24)
        .zip(micros.unsigned_abs().to_be_bytes())
    {
        *slot = byte;
    }
    word
}
