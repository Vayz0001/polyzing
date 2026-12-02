//! The sequencer: logs keyed by `(block_hash, tx_hash, log_index)` with live, removed and
//! re-included states; S1 legs released on arrival; S2/S3 groups per (provider, subscription,
//! block) closed on that provider's head N+1, a 1 s fallback timer or a `blockHash` refetch;
//! per-(wallet, token) ordered release; the lowest held block for the finality cap; bounded S1
//! key retention (A §3.3).
//!
//! The sequencer is a state machine without I/O: the chain task feeds it logs, heads and
//! fetched blocks, drives its fallback timer through the [`Clock`], and drains what it releases.
//! An S2/S3 log waits in its group until the group closes, then until no group of an earlier
//! block is open anywhere (so a log of one wallet and token never overtakes an earlier block's on
//! another provider) and no earlier held log or paused backfill shares its wallet and token. A
//! released log keeps only its key, until finality prunes it or it falls [`RETAINED_BLOCKS`]
//! behind the newest head.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use polyzing_core::clock::{Clock, Sleep, UtcMillis};
use polyzing_core::ids::{BlockHash, BlockNumber, TokenId, TxHash, Wallet};

use crate::chain::decode::{ChainEvent, DecodedLog};
use crate::chain::{ProviderName, RawLog};

/// How long a group stays open after its first log when its provider sends no next head: one
/// block's logs arrived at most 496 ms apart [rel3 T6].
pub const FALLBACK_CLOSE: Duration = Duration::from_secs(1);

/// How far below the newest head a released log's key is kept when finality does not prune it
/// first (A §3.3: at most 400 blocks).
pub const RETAINED_BLOCKS: u64 = 400;

/// A log's identity on the chain (A §3.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LogKey {
    /// The block's hash: a reorg makes the same transaction's log a new key.
    pub block_hash: BlockHash,
    /// The transaction.
    pub tx: TxHash,
    /// The log's index in its block.
    pub log_index: u32,
}

impl LogKey {
    /// The key of `log`.
    #[must_use]
    pub fn of(log: &RawLog) -> Self {
        Self {
            block_hash: log.block_hash,
            tx: log.tx,
            log_index: log.log_index,
        }
    }
}

/// Which subscription family a log came from (A §3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Stream {
    /// S1: taker `OrderFilled` on the exchanges. Released on arrival.
    Trades,
    /// S2: `OrderFilled` with a followed wallet as `maker`.
    WalletFills,
    /// S3: ledger transfers from or to followed wallets.
    WalletTransfers,
}

/// One live filter: its family and, for the wallet families, its chunk of 100 wallets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Subscription {
    /// The family.
    pub stream: Stream,
    /// The chunk; 0 for S1.
    pub chunk: u32,
}

/// Where a log stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LogState {
    /// Seen, not removed.
    Live,
    /// A provider said a reorg removed it.
    Removed,
    /// Seen again after a removal.
    Reincluded,
}

/// What became of one log handed to the sequencer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Arrival {
    /// New, and released at once (S1).
    Released,
    /// New, and waiting for its group or an earlier block (S2/S3).
    Held,
    /// Already known in this state.
    Duplicate,
    /// A removal: retracted if it had been released, dropped if it was waiting.
    Removed,
    /// At or below the block finality pruned through: the caller handles it as a late log.
    Late,
}

/// A log on its way out, with where it came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SequencedLog {
    /// The provider that delivered it.
    pub provider: ProviderName,
    /// The subscription it matched.
    pub subscription: Subscription,
    /// The log.
    pub log: DecodedLog,
    /// It was never seen live: it came from `eth_getLogs` (a refetch, sweep or backfill).
    pub delayed: bool,
}

/// What the sequencer releases, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Release {
    /// A log to turn into facts.
    Log(SequencedLog),
    /// A released log that a reorg removed, as the removal notification carried it.
    Removed(SequencedLog),
}

/// A group the fallback timer closed: its provider may have died mid-block, so the chain task
/// refetches the block by hash and hands the logs to [`Sequencer::on_fetched`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refetch {
    /// The provider whose group it was.
    pub provider: ProviderName,
    /// The subscription to refetch.
    pub subscription: Subscription,
    /// The block's number.
    pub block: BlockNumber,
    /// The block's hash, for `eth_getLogs` by `blockHash`.
    pub block_hash: BlockHash,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct GroupId {
    provider: ProviderName,
    subscription: Subscription,
    block_hash: BlockHash,
}

#[derive(Debug)]
struct Group {
    block: BlockNumber,
    opened_at: UtcMillis,
    logs: Vec<SequencedLog>,
}

/// Release order of closed logs: block, then index, then the key for a reorged twin.
type ReadyKey = (BlockNumber, u32, LogKey);

#[derive(Clone, Debug, PartialEq, Eq)]
enum Place {
    Group(GroupId),
    Ready(ReadyKey),
    Settled,
}

#[derive(Clone, Debug)]
struct Tracked {
    state: LogState,
    place: Place,
}

/// Orders chain logs into releasable facts.
#[derive(Debug)]
pub struct Sequencer {
    clock: Arc<dyn Clock>,
    tracked: HashMap<LogKey, Tracked>,
    /// Keys of released and removed logs by block, for pruning.
    settled: BTreeMap<BlockNumber, Vec<LogKey>>,
    groups: HashMap<GroupId, Group>,
    ready: BTreeMap<ReadyKey, SequencedLog>,
    paused: HashMap<Wallet, u32>,
    outbox: Vec<Release>,
    pruned_through: Option<BlockNumber>,
}

impl Sequencer {
    /// An empty sequencer timing its groups on `clock`.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            tracked: HashMap::new(),
            settled: BTreeMap::new(),
            groups: HashMap::new(),
            ready: BTreeMap::new(),
            paused: HashMap::new(),
            outbox: Vec::new(),
            pruned_through: None,
        }
    }

    /// A log from a live subscription. An S1 log is released at once, also when a wallet
    /// subscription's copy of it is still waiting; an S2/S3 log joins its group.
    pub fn on_log(
        &mut self,
        provider: &ProviderName,
        subscription: Subscription,
        log: DecodedLog,
    ) -> Arrival {
        let entry = SequencedLog {
            provider: provider.clone(),
            subscription,
            log,
            delayed: false,
        };
        self.arrive(entry)
    }

    /// `provider`'s new head: its groups of earlier blocks are complete. Keys more than
    /// [`RETAINED_BLOCKS`] below it are forgotten.
    pub fn on_head(&mut self, provider: &ProviderName, head: BlockNumber) {
        let complete: Vec<GroupId> = self
            .groups
            .iter()
            .filter(|(id, group)| id.provider == *provider && group.block < head)
            .map(|(id, _)| id.clone())
            .collect();
        for id in &complete {
            self.close(id);
        }
        self.forget_below(BlockNumber::new(head.get().saturating_sub(RETAINED_BLOCKS)));
        self.release_ready();
    }

    /// The complete logs of `subscription` in the block `block_hash`, from `eth_getLogs`: every
    /// group of that subscription and block closes, and the logs not seen yet are released as
    /// delayed, so a late fill becomes a leg revision. Returns how many were new.
    pub fn on_fetched(
        &mut self,
        provider: &ProviderName,
        subscription: Subscription,
        block_hash: BlockHash,
        logs: Vec<DecodedLog>,
    ) -> usize {
        let complete: Vec<GroupId> = self
            .groups
            .keys()
            .filter(|id| id.subscription == subscription && id.block_hash == block_hash)
            .cloned()
            .collect();
        for id in &complete {
            self.close(id);
        }
        let mut new = 0usize;
        for log in logs {
            let entry = SequencedLog {
                provider: provider.clone(),
                subscription,
                log,
                delayed: true,
            };
            if matches!(self.arrive(entry), Arrival::Released | Arrival::Held) {
                new = new.saturating_add(1);
            }
        }
        self.release_ready();
        new
    }

    /// Closes the groups open for [`FALLBACK_CLOSE`] or longer and returns them, by block, for
    /// a refetch.
    pub fn close_expired(&mut self) -> Vec<Refetch> {
        let now = self.clock.now();
        let mut due: Vec<(BlockNumber, GroupId)> = self
            .groups
            .iter()
            .filter(|(_, group)| group.opened_at.saturating_add(FALLBACK_CLOSE) <= now)
            .map(|(id, group)| (group.block, id.clone()))
            .collect();
        due.sort_by(|(a_block, a), (b_block, b)| {
            (a_block, &a.provider, a.subscription, a.block_hash).cmp(&(
                b_block,
                &b.provider,
                b.subscription,
                b.block_hash,
            ))
        });
        for (_, id) in &due {
            self.close(id);
        }
        self.release_ready();
        due.into_iter()
            .map(|(block, id)| Refetch {
                provider: id.provider,
                subscription: id.subscription,
                block,
                block_hash: id.block_hash,
            })
            .collect()
    }

    /// When the next group's fallback timer is due.
    #[must_use]
    pub fn next_fallback(&self) -> Option<UtcMillis> {
        self.groups
            .values()
            .map(|group| group.opened_at)
            .min()
            .map(|opened| opened.saturating_add(FALLBACK_CLOSE))
    }

    /// A wait on the clock until [`Sequencer::next_fallback`], then call
    /// [`Sequencer::close_expired`]. `None` while no group is open.
    #[must_use]
    pub fn fallback_timer(&self) -> Option<Sleep> {
        self.next_fallback()
            .map(|deadline| self.clock.sleep_until(deadline))
    }

    /// Holds `wallet`'s S2/S3 logs while a backfill covering it runs. Pauses nest.
    pub fn pause_wallet(&mut self, wallet: Wallet) {
        let pauses = self.paused.entry(wallet).or_insert(0);
        *pauses = pauses.saturating_add(1);
    }

    /// Ends one pause of `wallet`; its held logs go out in order once none is left. Returns
    /// whether the wallet was paused.
    pub fn resume_wallet(&mut self, wallet: Wallet) -> bool {
        let Some(pauses) = self.paused.get_mut(&wallet) else {
            return false;
        };
        *pauses = pauses.saturating_sub(1);
        if *pauses == 0 {
            self.paused.remove(&wallet);
        }
        self.release_ready();
        true
    }

    /// Forgets every released log at or below `block`, which finality has swept; a log arriving
    /// there later is [`Arrival::Late`].
    pub fn prune_through(&mut self, block: BlockNumber) {
        if self.pruned_through.is_some_and(|pruned| pruned >= block) {
            return;
        }
        self.pruned_through = Some(block);
        self.forget_below(BlockNumber::new(block.get().saturating_add(1)));
    }

    /// Everything released since the last call, in release order.
    pub fn drain(&mut self) -> Vec<Release> {
        std::mem::take(&mut self.outbox)
    }

    /// The state of the log `key`, while it is retained.
    #[must_use]
    pub fn state(&self, key: &LogKey) -> Option<LogState> {
        self.tracked.get(key).map(|tracked| tracked.state)
    }

    /// The lowest block of a log still held: no finality step may pass it.
    #[must_use]
    pub fn lowest_held_block(&self) -> Option<BlockNumber> {
        let grouped = self.groups.values().map(|group| group.block).min();
        let ready = self.ready.keys().next().map(|(block, _, _)| *block);
        grouped.into_iter().chain(ready).min()
    }

    /// How long the oldest open group has been open.
    #[must_use]
    pub fn oldest_open_group(&self) -> Option<Duration> {
        let now = self.clock.now();
        self.groups
            .values()
            .map(|group| group.opened_at)
            .min()
            .map(|opened| now.saturating_duration_since(opened))
    }

    /// The number of logs whose key is retained, held or released.
    #[must_use]
    pub fn retained_keys(&self) -> usize {
        self.tracked.len()
    }

    fn arrive(&mut self, entry: SequencedLog) -> Arrival {
        if self
            .pruned_through
            .is_some_and(|pruned| entry.log.block <= pruned)
        {
            return Arrival::Late;
        }
        if entry.log.removed {
            return self.remove(entry);
        }
        let key = entry.log.key;
        let known = self
            .tracked
            .get(&key)
            .map(|tracked| (tracked.state, tracked.place.clone()));
        let trades = entry.subscription.stream == Stream::Trades;
        let state = match known {
            None => LogState::Live,
            Some((LogState::Removed, _)) => LogState::Reincluded,
            // S1 legs never wait: a wallet subscription's held copy goes out now as S1.
            Some((state, Place::Group(_) | Place::Ready(_))) if trades => {
                self.unhold(&key);
                state
            }
            Some(_) => return Arrival::Duplicate,
        };
        if trades {
            self.release(state, entry);
            self.release_ready();
            return Arrival::Released;
        }
        if entry.delayed {
            self.make_ready(state, entry);
        } else {
            self.join_group(state, entry);
        }
        Arrival::Held
    }

    fn remove(&mut self, entry: SequencedLog) -> Arrival {
        let key = entry.log.key;
        let block = entry.log.block;
        let known = self
            .tracked
            .get(&key)
            .map(|tracked| (tracked.state, tracked.place.clone()));
        match known {
            Some((LogState::Removed, _)) => return Arrival::Duplicate,
            Some((_, Place::Settled)) => {
                self.outbox.push(Release::Removed(entry));
            }
            Some((_, Place::Group(_) | Place::Ready(_))) => {
                // Never released, so nothing to retract.
                self.unhold(&key);
                self.index_settled(block, key);
            }
            None => self.index_settled(block, key),
        }
        self.tracked.insert(
            key,
            Tracked {
                state: LogState::Removed,
                place: Place::Settled,
            },
        );
        self.release_ready();
        Arrival::Removed
    }

    fn join_group(&mut self, state: LogState, entry: SequencedLog) {
        let id = GroupId {
            provider: entry.provider.clone(),
            subscription: entry.subscription,
            block_hash: entry.log.key.block_hash,
        };
        let now = self.clock.now();
        self.tracked.insert(
            entry.log.key,
            Tracked {
                state,
                place: Place::Group(id.clone()),
            },
        );
        self.groups
            .entry(id)
            .or_insert_with(|| Group {
                block: entry.log.block,
                opened_at: now,
                logs: Vec::new(),
            })
            .logs
            .push(entry);
    }

    fn make_ready(&mut self, state: LogState, entry: SequencedLog) {
        let ready_key = (entry.log.block, entry.log.key.log_index, entry.log.key);
        self.tracked.insert(
            entry.log.key,
            Tracked {
                state,
                place: Place::Ready(ready_key),
            },
        );
        self.ready.insert(ready_key, entry);
    }

    fn release(&mut self, state: LogState, entry: SequencedLog) {
        let key = entry.log.key;
        let block = entry.log.block;
        let was_settled = self
            .tracked
            .get(&key)
            .is_some_and(|tracked| tracked.place == Place::Settled);
        self.tracked.insert(
            key,
            Tracked {
                state,
                place: Place::Settled,
            },
        );
        if !was_settled {
            self.index_settled(block, key);
        }
        self.outbox.push(Release::Log(entry));
    }

    fn index_settled(&mut self, block: BlockNumber, key: LogKey) {
        self.settled.entry(block).or_default().push(key);
    }

    /// Takes a held log out of its group or the ready set.
    fn unhold(&mut self, key: &LogKey) {
        let Some(place) = self.tracked.get(key).map(|tracked| tracked.place.clone()) else {
            return;
        };
        match place {
            Place::Group(id) => {
                if let Some(group) = self.groups.get_mut(&id) {
                    group.logs.retain(|entry| entry.log.key != *key);
                    if group.logs.is_empty() {
                        self.groups.remove(&id);
                    }
                }
            }
            Place::Ready(ready_key) => {
                self.ready.remove(&ready_key);
            }
            Place::Settled => {}
        }
    }

    fn close(&mut self, id: &GroupId) {
        let Some(group) = self.groups.remove(id) else {
            return;
        };
        for entry in group.logs {
            let state = self
                .tracked
                .get(&entry.log.key)
                .map_or(LogState::Live, |tracked| tracked.state);
            self.make_ready(state, entry);
        }
    }

    /// Releases closed logs in block order while no earlier group is open, skipping (and then
    /// blocking) wallet-token pairs that an earlier held log or a paused wallet holds back.
    fn release_ready(&mut self) {
        let open_floor = self.groups.values().map(|group| group.block).min();
        let mut blocked: HashSet<(Wallet, TokenId)> = HashSet::new();
        let mut going: Vec<ReadyKey> = Vec::new();
        for (ready_key, entry) in &self.ready {
            if open_floor.is_some_and(|floor| ready_key.0 >= floor) {
                break;
            }
            let pairs = pairs(&entry.log.event);
            let held = pairs
                .iter()
                .any(|pair| blocked.contains(pair) || self.paused.contains_key(&pair.0));
            if held {
                blocked.extend(pairs);
            } else {
                going.push(*ready_key);
            }
        }
        for ready_key in going {
            if let Some(entry) = self.ready.remove(&ready_key) {
                let state = self
                    .tracked
                    .get(&entry.log.key)
                    .map_or(LogState::Live, |tracked| tracked.state);
                self.release(state, entry);
            }
        }
    }

    /// Forgets released and removed logs below `block`; held logs stay.
    fn forget_below(&mut self, block: BlockNumber) {
        let kept = self.settled.split_off(&block);
        let old = std::mem::replace(&mut self.settled, kept);
        for key in old.into_values().flatten() {
            if self
                .tracked
                .get(&key)
                .is_some_and(|tracked| tracked.place == Place::Settled)
            {
                self.tracked.remove(&key);
            }
        }
    }
}

/// The (wallet, token) pairs a log moves, which S2/S3 release keeps in block order.
fn pairs(event: &ChainEvent) -> Vec<(Wallet, TokenId)> {
    match event {
        ChainEvent::Fill(fill) => vec![(fill.maker, fill.token)],
        ChainEvent::Transfer(transfer) => transfer
            .items
            .iter()
            .flat_map(|item| [(transfer.from, item.token), (transfer.to, item.token)])
            .collect(),
        ChainEvent::Resolution(_) | ChainEvent::Settlement(_) => Vec::new(),
    }
}
