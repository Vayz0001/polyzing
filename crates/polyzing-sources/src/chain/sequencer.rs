//! The sequencer: logs keyed by `(block_hash, tx_hash, log_index)` with live, removed and
//! re-included states; S1 legs released on arrival; S2/S3 groups per (provider, subscription,
//! block) closed on that provider's head N+1, a 1 s fallback timer or a `blockHash` refetch;
//! per-(wallet, token) ordered release; the lowest held block for the finality cap; bounded S1
//! key retention (A §3.3).
//!
//! The sequencer is a state machine without I/O: the chain task feeds it logs, heads and
//! fetched blocks, drives its fallback timer through the [`Clock`], and drains what it releases.
//! An S2/S3 log waits in its group until the group closes, then until no group of an earlier
//! block is open anywhere and no refetch of an earlier block is outstanding (so a log of one
//! wallet and token never overtakes an earlier block's on another provider), and no earlier held
//! log or paused backfill shares its wallet and token. A released log keeps only its key, until
//! finality prunes it or it falls [`RETAINED_BLOCKS`] behind the newest head; a log arriving
//! below either bound is late, so a forgotten log is never released twice.
//!
//! When the fallback timer closes a group, its block is refetched by hash, one request per
//! subscription and block however many providers held part of it. An S2 group's fills go out at
//! once and the refetch adds the rest as leg revisions; an S3 group's transfers stay held until
//! the refetch answers or is given up, since a position delta must come out in order. A removal
//! orphans its whole block: the block's held logs are dropped, and a fetch of it is ignored until
//! a live log of the block arrives again. Held logs and refetches the late floor passes are
//! discarded and reported, never released out of order.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use polyzing_core::clock::{Clock, Sleep, UtcMillis};
use polyzing_core::ids::{BlockHash, BlockNumber, TokenId, TxHash, Wallet};

use crate::chain::contracts::ContractRegistry;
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
    /// A provider said a reorg removed it, or a removal orphaned its block while it waited.
    Removed,
    /// Seen again after a removal.
    Reincluded,
}

/// What became of one log handed to the sequencer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Arrival {
    /// New, and released at once (S1).
    Released,
    /// New, and waiting for its group, an earlier block or its block's refetch (S2/S3).
    Held,
    /// Already known in this state.
    Duplicate,
    /// A removal: retracted if it had been released, dropped if it was waiting.
    Removed,
    /// A log the sequencer cannot place, which the caller handles as a late log: it is below
    /// the retained keys (finality pruned them, or they fell [`RETAINED_BLOCKS`] behind the
    /// newest head), so it cannot be told from a replay; or it is a new S3 log of a block whose
    /// refetch was given up, which would come out after later blocks.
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
    /// When the sequencer first saw a log of this log's block (or saw the block again after a
    /// removal orphaned it), counting blocks across providers and subscriptions. A leg follows
    /// the fork observed last, whatever the release order, which sorts by block and log index.
    pub observed: u64,
}

/// What the sequencer releases, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Release {
    /// A log to turn into facts.
    Log(SequencedLog),
    /// A released log that a reorg removed, as the removal notification carried it.
    Removed(SequencedLog),
    /// A held log's wallet and token, discarded unreleased because the late floor passed its
    /// block: that position at that block is not known in order.
    Lapsed(HeldPair),
    /// An outstanding refetch the late floor passed, given up; what it would have found is
    /// missing.
    GaveUp(Refetch),
}

/// A wallet and token a discarded held log moved, at its block.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HeldPair {
    /// The log's block.
    pub block: BlockNumber,
    /// The wallet.
    pub wallet: Wallet,
    /// The token.
    pub token: TokenId,
}

/// A block the fallback timer closed a group of: a provider may have died mid-block, so the chain
/// task refetches it by hash and hands the logs to [`Sequencer::on_fetched`], or calls
/// [`Sequencer::give_up`] once it stops trying. Until one of them answers it, later blocks are
/// held back. There is one request per subscription and block at a time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refetch {
    /// The provider of the first group that expired.
    pub provider: ProviderName,
    /// The subscription to refetch.
    pub subscription: Subscription,
    /// The block's number.
    pub block: BlockNumber,
    /// The block's hash, for `eth_getLogs` by `blockHash`.
    pub block_hash: BlockHash,
    /// Tells this request from an earlier one of the same block, so a stale handle gives up
    /// nothing.
    pub request: u64,
}

/// What a fetch did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[must_use]
pub struct Fetched {
    /// Logs not seen before, released or held for their turn.
    pub new: usize,
    /// Logs the sequencer cannot place (see [`Arrival::Late`]), for the caller to handle as late
    /// logs: a backfill reaching below the retained keys, or a new S3 log of a block whose
    /// refetch was given up.
    pub late: Vec<DecodedLog>,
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

/// One subscription's view of one block.
type BlockRef = (Subscription, BlockHash);

/// An outstanding refetch, with the S3 transfers it holds until it is answered.
#[derive(Debug)]
struct Request {
    refetch: Refetch,
    held: Vec<SequencedLog>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Place {
    Group(GroupId),
    Ready(ReadyKey),
    Refetching(BlockRef),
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
    /// The zero address and the registry's contracts. They move every wallet's tokens (mints,
    /// burns, matches), so a log held for one wallet never holds back another through them.
    shared: HashSet<Wallet>,
    tracked: HashMap<LogKey, Tracked>,
    /// Keys of released and removed logs by block, for pruning.
    settled: BTreeMap<BlockNumber, Vec<LogKey>>,
    groups: HashMap<GroupId, Group>,
    ready: BTreeMap<ReadyKey, SequencedLog>,
    paused: HashMap<Wallet, u32>,
    refetching: HashMap<BlockRef, Request>,
    /// S3 blocks whose refetch was given up, with their block: a new log of one is late.
    given_up: HashMap<BlockRef, BlockNumber>,
    /// Block hashes a removal named, with their block, until a live log of the block arrives.
    orphaned: HashMap<BlockHash, BlockNumber>,
    /// Each block hash seen, with its block and its [`SequencedLog::observed`] stamp.
    seen: HashMap<BlockHash, (BlockNumber, u64)>,
    outbox: Vec<Release>,
    /// Keys below this block are forgotten, and a log arriving there is late.
    forgotten_below: BlockNumber,
    /// The last observation stamp handed out.
    observed: u64,
    /// The last refetch request number handed out.
    requests: u64,
}

impl Sequencer {
    /// An empty sequencer timing its groups on `clock`, for the contracts of `registry`.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>, registry: &ContractRegistry) -> Self {
        let shared = registry
            .contracts()
            .iter()
            .map(|contract| contract.address)
            .chain([Wallet::from_bytes([0; 20])])
            .collect();
        Self {
            clock,
            shared,
            tracked: HashMap::new(),
            settled: BTreeMap::new(),
            groups: HashMap::new(),
            ready: BTreeMap::new(),
            paused: HashMap::new(),
            refetching: HashMap::new(),
            given_up: HashMap::new(),
            orphaned: HashMap::new(),
            seen: HashMap::new(),
            outbox: Vec::new(),
            forgotten_below: BlockNumber::new(0),
            observed: 0,
            requests: 0,
        }
    }

    /// A log from a live subscription. An S1 log is released at once, also when a wallet
    /// subscription's copy of it is still waiting; an S2/S3 log joins its group, or its block's
    /// outstanding S3 refetch.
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
            observed: 0,
        };
        self.arrive(entry)
    }

    /// `provider`'s new head: its groups of earlier blocks are complete. Keys more than
    /// [`RETAINED_BLOCKS`] below it are forgotten, and a log there is [`Arrival::Late`].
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

    /// The complete logs of `subscription` in the block `block_hash`, from `eth_getLogs` (a
    /// refetch, sweep or backfill): every group of that subscription and block closes, its
    /// refetch is answered, and the logs not seen yet are released as delayed, so a late fill
    /// becomes a leg revision.
    ///
    /// A fetch never re-includes: logs of a block a removal orphaned are dropped, since a node
    /// can still serve that block by hash. Logs the sequencer cannot place come back in
    /// [`Fetched::late`]. That includes a backfill below the retained keys: their keys are
    /// forgotten, so such a log may be one already released, and only the caller, which keeps
    /// facts by their key, can tell.
    pub fn on_fetched(
        &mut self,
        provider: &ProviderName,
        subscription: Subscription,
        block_hash: BlockHash,
        logs: Vec<DecodedLog>,
    ) -> Fetched {
        let block_ref = (subscription, block_hash);
        let complete: Vec<GroupId> = self
            .groups
            .keys()
            .filter(|id| (id.subscription, id.block_hash) == block_ref)
            .cloned()
            .collect();
        for id in &complete {
            self.close(id);
        }
        if let Some(request) = self.refetching.remove(&block_ref) {
            self.unhold_request(request);
        }
        let mut fetched = Fetched::default();
        for log in logs {
            if self.is_orphaned(&log.key) {
                continue;
            }
            let entry = SequencedLog {
                provider: provider.clone(),
                subscription,
                log,
                delayed: true,
                observed: 0,
            };
            if self.is_late(&entry) {
                fetched.late.push(entry.log);
                continue;
            }
            if matches!(self.arrive(entry), Arrival::Released | Arrival::Held) {
                fetched.new = fetched.new.saturating_add(1);
            }
        }
        self.release_ready();
        fetched
    }

    /// Closes the groups open for [`FALLBACK_CLOSE`] or longer and returns the refetches they
    /// need, by block, one per subscription and block not already being refetched. An S2 group's
    /// fills go out; an S3 group's transfers wait for their refetch. Later blocks wait until each
    /// refetch is answered.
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
        let mut refetches = Vec::new();
        for (block, id) in due {
            let block_ref = (id.subscription, id.block_hash);
            if !self.refetching.contains_key(&block_ref) {
                self.requests = self.requests.saturating_add(1);
                let refetch = Refetch {
                    provider: id.provider.clone(),
                    subscription: id.subscription,
                    block,
                    block_hash: id.block_hash,
                    request: self.requests,
                };
                refetches.push(refetch.clone());
                self.refetching.insert(
                    block_ref,
                    Request {
                        refetch,
                        held: Vec::new(),
                    },
                );
            }
            if waits_for_refetch(id.subscription) {
                self.hold_groups(block_ref);
            } else {
                self.close(&id);
            }
        }
        self.release_ready();
        refetches
    }

    /// Gives up on `refetch`: what its block's groups missed stays missing, its held transfers
    /// and the later blocks it held back go out, and a new S3 log of the block found later is
    /// [`Arrival::Late`]. Returns whether it was outstanding; a stale handle gives up nothing.
    pub fn give_up(&mut self, refetch: &Refetch) -> bool {
        let block_ref = (refetch.subscription, refetch.block_hash);
        if self
            .refetching
            .get(&block_ref)
            .is_none_or(|request| request.refetch.request != refetch.request)
        {
            return false;
        }
        let Some(request) = self.refetching.remove(&block_ref) else {
            return false;
        };
        if waits_for_refetch(refetch.subscription) {
            self.given_up.insert(block_ref, request.refetch.block);
        }
        self.unhold_request(request);
        self.release_ready();
        true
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
        self.forget_below(BlockNumber::new(block.get().saturating_add(1)));
        self.release_ready();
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

    /// The lowest block of a log still held or of an outstanding refetch: no finality step may
    /// pass it.
    #[must_use]
    pub fn lowest_held_block(&self) -> Option<BlockNumber> {
        let grouped = self.groups.values().map(|group| group.block).min();
        let ready = self.ready.keys().next().map(|(block, _, _)| *block);
        let refetching = self.refetch_floor();
        grouped.into_iter().chain(ready).chain(refetching).min()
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

    /// The number of blocks remembered as seen, orphaned or given up; the late floor prunes them
    /// like keys.
    #[must_use]
    pub fn retained_markers(&self) -> usize {
        self.seen
            .len()
            .saturating_add(self.orphaned.len())
            .saturating_add(self.given_up.len())
    }

    fn arrive(&mut self, mut entry: SequencedLog) -> Arrival {
        if self.is_late(&entry) {
            return Arrival::Late;
        }
        if entry.log.removed {
            return self.remove(entry);
        }
        let key = entry.log.key;
        if !entry.delayed {
            self.orphaned.remove(&key.block_hash);
        }
        let known = self
            .tracked
            .get(&key)
            .map(|tracked| (tracked.state, tracked.place.clone()));
        let trades = entry.subscription.stream == Stream::Trades;
        let state = match known {
            None => LogState::Live,
            Some((LogState::Removed, _)) => LogState::Reincluded,
            // S1 legs never wait: a wallet subscription's held copy goes out now as S1.
            Some((state, Place::Group(_) | Place::Ready(_) | Place::Refetching(_))) if trades => {
                self.unhold(&key);
                state
            }
            Some(_) => return Arrival::Duplicate,
        };
        entry.observed = self.observe(key.block_hash, entry.log.block);
        if trades {
            self.release(state, entry);
            self.release_ready();
            return Arrival::Released;
        }
        let refetching = self
            .refetching
            .contains_key(&(entry.subscription, key.block_hash));
        if entry.delayed {
            self.make_ready(state, entry);
        } else if refetching && waits_for_refetch(entry.subscription) {
            self.hold_for_refetch(state, entry);
        } else {
            self.join_group(state, entry);
        }
        Arrival::Held
    }

    /// Whether `entry` is late (see [`Arrival::Late`]). A known key never is, so a removal
    /// always reaches the log it names.
    fn is_late(&self, entry: &SequencedLog) -> bool {
        let key = entry.log.key;
        if self.tracked.contains_key(&key) {
            return false;
        }
        let given_up = !entry.log.removed
            && waits_for_refetch(entry.subscription)
            && self
                .given_up
                .contains_key(&(entry.subscription, key.block_hash));
        entry.log.block < self.forgotten_below || given_up
    }

    /// The observation stamp of the block `hash`, handing out the next one at its first sight.
    fn observe(&mut self, hash: BlockHash, block: BlockNumber) -> u64 {
        if let Some((_, observed)) = self.seen.get(&hash) {
            return *observed;
        }
        self.observed = self.observed.saturating_add(1);
        self.seen.insert(hash, (block, self.observed));
        self.observed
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
            Some((_, Place::Group(_) | Place::Ready(_) | Place::Refetching(_))) => {
                // Never released, so nothing to retract.
                self.unhold(&key);
                self.index_settled(block, key);
            }
            None => self.index_settled(block, key),
        }
        self.mark_removed(key);
        if self.orphaned.insert(key.block_hash, block).is_none() {
            // Seen again, the block is newer than any fork observed meanwhile.
            self.seen.remove(&key.block_hash);
            self.drop_orphaned(key.block_hash);
        }
        self.release_ready();
        Arrival::Removed
    }

    fn mark_removed(&mut self, key: LogKey) {
        self.tracked.insert(
            key,
            Tracked {
                state: LogState::Removed,
                place: Place::Settled,
            },
        );
    }

    /// Drops every held log of the orphaned block `hash`, and its refetches: the block is out of
    /// the chain, so nothing of it is released or waited for. A live log of it re-includes it.
    fn drop_orphaned(&mut self, hash: BlockHash) {
        let mut dropped: Vec<SequencedLog> = Vec::new();
        let groups: Vec<GroupId> = self
            .groups
            .keys()
            .filter(|id| id.block_hash == hash)
            .cloned()
            .collect();
        for id in groups {
            if let Some(group) = self.groups.remove(&id) {
                dropped.extend(group.logs);
            }
        }
        let ready: Vec<ReadyKey> = self
            .ready
            .keys()
            .filter(|(_, _, key)| key.block_hash == hash)
            .copied()
            .collect();
        for ready_key in ready {
            dropped.extend(self.ready.remove(&ready_key));
        }
        let requests: Vec<BlockRef> = self
            .refetching
            .keys()
            .filter(|(_, block_hash)| *block_hash == hash)
            .copied()
            .collect();
        for block_ref in requests {
            if let Some(request) = self.refetching.remove(&block_ref) {
                dropped.extend(request.held);
            }
        }
        for entry in dropped {
            self.index_settled(entry.log.block, entry.log.key);
            self.mark_removed(entry.log.key);
        }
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

    /// Holds `entry` with its block's outstanding refetch.
    fn hold_for_refetch(&mut self, state: LogState, entry: SequencedLog) {
        let block_ref = (entry.subscription, entry.log.key.block_hash);
        match self.refetching.get_mut(&block_ref) {
            Some(request) => {
                self.tracked.insert(
                    entry.log.key,
                    Tracked {
                        state,
                        place: Place::Refetching(block_ref),
                    },
                );
                request.held.push(entry);
            }
            None => self.make_ready(state, entry),
        }
    }

    /// Moves every open group of `block_ref` to its outstanding refetch.
    fn hold_groups(&mut self, block_ref: BlockRef) {
        let ids: Vec<GroupId> = self
            .groups
            .keys()
            .filter(|id| (id.subscription, id.block_hash) == block_ref)
            .cloned()
            .collect();
        for id in ids {
            if let Some(group) = self.groups.remove(&id) {
                for entry in group.logs {
                    let state = self.state_of(&entry.log.key);
                    self.hold_for_refetch(state, entry);
                }
            }
        }
    }

    /// A finished request's held transfers join the ready logs.
    fn unhold_request(&mut self, request: Request) {
        for entry in request.held {
            let state = self.state_of(&entry.log.key);
            self.make_ready(state, entry);
        }
    }

    fn state_of(&self, key: &LogKey) -> LogState {
        self.tracked
            .get(key)
            .map_or(LogState::Live, |tracked| tracked.state)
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

    /// Whether a fetched copy of `key` must be dropped: the log was removed, or its block was.
    fn is_orphaned(&self, key: &LogKey) -> bool {
        self.orphaned.contains_key(&key.block_hash)
            || self
                .tracked
                .get(key)
                .is_some_and(|tracked| tracked.state == LogState::Removed)
    }

    fn index_settled(&mut self, block: BlockNumber, key: LogKey) {
        self.settled.entry(block).or_default().push(key);
    }

    /// Takes a held log out of its group, the ready set or its refetch, and returns it.
    fn unhold(&mut self, key: &LogKey) -> Option<SequencedLog> {
        let place = self.tracked.get(key).map(|tracked| tracked.place.clone())?;
        match place {
            Place::Group(id) => {
                let group = self.groups.get_mut(&id)?;
                let at = group.logs.iter().position(|entry| entry.log.key == *key)?;
                let entry = group.logs.remove(at);
                if group.logs.is_empty() {
                    self.groups.remove(&id);
                }
                Some(entry)
            }
            Place::Ready(ready_key) => self.ready.remove(&ready_key),
            Place::Refetching(block_ref) => {
                let request = self.refetching.get_mut(&block_ref)?;
                let at = request
                    .held
                    .iter()
                    .position(|entry| entry.log.key == *key)?;
                Some(request.held.remove(at))
            }
            Place::Settled => None,
        }
    }

    fn close(&mut self, id: &GroupId) {
        let Some(group) = self.groups.remove(id) else {
            return;
        };
        for entry in group.logs {
            let state = self.state_of(&entry.log.key);
            self.make_ready(state, entry);
        }
    }

    fn refetch_floor(&self) -> Option<BlockNumber> {
        self.refetching
            .values()
            .map(|request| request.refetch.block)
            .min()
    }

    /// Releases closed logs in block order while no group of their block or an earlier one is
    /// open and no refetch of an earlier block is outstanding, skipping (and then blocking)
    /// wallet-token pairs that an earlier held log, a refetch's held transfer or a paused wallet
    /// holds back.
    fn release_ready(&mut self) {
        let open_floor = self.groups.values().map(|group| group.block).min();
        // A refetch may still bring logs of its own block, which may follow that block's released
        // logs but no later block's; its held transfers hold back their pairs in its block.
        let refetch_floor = self.refetch_floor();
        let mut floor_pairs: Option<Vec<(Wallet, TokenId)>> = refetch_floor.map(|floor| {
            self.refetching
                .values()
                .filter(|request| request.refetch.block == floor)
                .flat_map(|request| &request.held)
                .flat_map(|entry| self.pairs(&entry.log.event))
                .collect()
        });
        let mut blocked: HashSet<(Wallet, TokenId)> = HashSet::new();
        let mut going: Vec<ReadyKey> = Vec::new();
        for (ready_key, entry) in &self.ready {
            let block = ready_key.0;
            if open_floor.is_some_and(|floor| block >= floor)
                || refetch_floor.is_some_and(|floor| block > floor)
            {
                break;
            }
            if refetch_floor == Some(block) {
                blocked.extend(floor_pairs.take().into_iter().flatten());
            }
            let pairs = self.pairs(&entry.log.event);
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
                let state = self.state_of(&entry.log.key);
                self.release(state, entry);
            }
        }
    }

    /// Raises the late floor to `block` (it never moves back): forgets released and removed logs
    /// below it, and discards the held logs and refetches it passes, reporting them, since they
    /// can no longer go out in order.
    fn forget_below(&mut self, block: BlockNumber) {
        if block <= self.forgotten_below {
            return;
        }
        self.forgotten_below = block;
        self.orphaned.retain(|_, orphan| *orphan >= block);
        self.given_up.retain(|_, given_up| *given_up >= block);
        self.seen.retain(|_, (seen, _)| *seen >= block);
        self.discard_below(block);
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

    fn discard_below(&mut self, block: BlockNumber) {
        let mut discarded: Vec<SequencedLog> = Vec::new();
        let groups: Vec<GroupId> = self
            .groups
            .iter()
            .filter(|(_, group)| group.block < block)
            .map(|(id, _)| id.clone())
            .collect();
        for id in groups {
            if let Some(group) = self.groups.remove(&id) {
                discarded.extend(group.logs);
            }
        }
        let ready: Vec<ReadyKey> = self
            .ready
            .keys()
            .take_while(|(ready_block, _, _)| *ready_block < block)
            .copied()
            .collect();
        for ready_key in ready {
            discarded.extend(self.ready.remove(&ready_key));
        }
        let requests: Vec<BlockRef> = self
            .refetching
            .iter()
            .filter(|(_, request)| request.refetch.block < block)
            .map(|(block_ref, _)| *block_ref)
            .collect();
        let mut gave_up: Vec<Refetch> = Vec::new();
        for block_ref in requests {
            if let Some(request) = self.refetching.remove(&block_ref) {
                discarded.extend(request.held);
                gave_up.push(request.refetch);
            }
        }
        let mut lapsed: BTreeSet<HeldPair> = BTreeSet::new();
        for entry in discarded {
            self.tracked.remove(&entry.log.key);
            lapsed.extend(
                self.pairs(&entry.log.event)
                    .into_iter()
                    .map(|(wallet, token)| HeldPair {
                        block: entry.log.block,
                        wallet,
                        token,
                    }),
            );
        }
        gave_up.sort_by(|a, b| {
            (a.block, a.subscription, a.block_hash).cmp(&(b.block, b.subscription, b.block_hash))
        });
        self.outbox.extend(lapsed.into_iter().map(Release::Lapsed));
        self.outbox.extend(gave_up.into_iter().map(Release::GaveUp));
    }

    /// The (wallet, token) pairs a log moves, which S2/S3 release keeps in block order; the
    /// shared addresses are left out.
    fn pairs(&self, event: &ChainEvent) -> Vec<(Wallet, TokenId)> {
        let own = |(wallet, _): &(Wallet, TokenId)| !self.shared.contains(wallet);
        match event {
            ChainEvent::Fill(fill) => [(fill.maker, fill.token)].into_iter().filter(own).collect(),
            ChainEvent::Transfer(transfer) => transfer
                .items
                .iter()
                .flat_map(|item| [(transfer.from, item.token), (transfer.to, item.token)])
                .filter(own)
                .collect(),
            ChainEvent::Resolution(_) | ChainEvent::Settlement(_) => Vec::new(),
        }
    }
}

/// Whether a timed-out group of `subscription` waits for its refetch: S3 transfers do, since a
/// position delta must come out in order; S2 fills go out and the refetch revises their legs.
fn waits_for_refetch(subscription: Subscription) -> bool {
    subscription.stream == Stream::WalletTransfers
}
