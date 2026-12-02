//! S1 to S5 started and stopped from the source interest; wallet chunks of 100; watchdogs for S1
//! silence and unseen logs (A §3.3, §3.9, §3.12).
//!
//! Every chain part runs only while a rule needs it: S1 for trade rules not narrowed to wallets,
//! S2 and S3 for followed wallets, S4 for resolution and position rules, and S5 (the feed's
//! heads) while any of them runs, so a connector-only install opens no chain connection. S3 is
//! two subscriptions per chunk, since a filter cannot say "from or to": one on `from`, one on
//! `to`. A wallet keeps its chunk while it is followed, so following one more wallet changes one
//! chunk's filters, never every chunk's.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::{ProtocolVersion, Wallet};
use polyzing_core::rules::interest::{SourceInterest, SourcePart};
use polyzing_core::seams::ChainFilter;

use crate::chain::abi::{self, Word};
use crate::chain::contracts::{ContractRegistry, ContractRole};
use crate::chain::provider::SubscriptionId;
use crate::chain::rpc::{LogFilter, TopicMatch};
use crate::chain::sequencer::{Stream, Subscription};

/// Followed wallets per S2 and S3 subscription (A §3.3).
pub const WALLET_CHUNK: usize = 100;

/// S1 silent this long while heads advance is resubscribed (A §3.9).
pub const S1_SILENCE: Duration = Duration::from_secs(5);

/// Heads that must arrive during an S1 silence before it counts: the chain moved on.
pub const SILENT_HEADS: u32 = 2;

/// A subscription a provider refused is asked for again at most this often.
pub const REFUSED_RETRY: Duration = Duration::from_secs(30);

/// The sequencer chunk that backfills and per-wallet sweeps deliver under: none of a live
/// subscription's groups is in it, so a fetch for a few wallets never closes a chunk's groups.
pub const FETCH_CHUNK: u32 = u32::MAX;

/// The chain parts the instance's interest needs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainParts {
    /// S1: taker trades.
    pub trades: bool,
    /// S4: resolutions.
    pub resolutions: bool,
    /// S2 and S3: the followed wallets.
    pub wallets: BTreeSet<Wallet>,
}

impl ChainParts {
    /// The parts `interest` needs. Wallet activity without a wallet needs nothing.
    #[must_use]
    pub fn of(interest: &SourceInterest) -> Self {
        let wallets = if interest.parts.contains(&SourcePart::WalletActivity) {
            interest.wallets.keys().copied().collect()
        } else {
            BTreeSet::new()
        };
        Self {
            trades: interest.parts.contains(&SourcePart::TakerTrades),
            resolutions: interest.parts.contains(&SourcePart::Resolutions),
            wallets,
        }
    }

    /// Whether no chain part is needed, so no connection opens.
    #[must_use]
    pub fn is_idle(&self) -> bool {
        !self.trades && !self.resolutions && self.wallets.is_empty()
    }

    /// The filters whose coverage the parts track.
    #[must_use]
    pub fn filters(&self) -> BTreeSet<ChainFilter> {
        let mut filters: BTreeSet<ChainFilter> = self
            .wallets
            .iter()
            .map(|wallet| ChainFilter::Wallet(*wallet))
            .collect();
        if self.trades {
            filters.insert(ChainFilter::Trades);
        }
        if self.resolutions {
            filters.insert(ChainFilter::Resolutions);
        }
        filters
    }
}

/// What one feed subscription carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Carried {
    /// S1.
    Trades,
    /// S4.
    Resolutions,
    /// S2 of one chunk.
    Fills(u32),
    /// S3 of one chunk, on the sender.
    TransfersFrom(u32),
    /// S3 of one chunk, on the receiver.
    TransfersTo(u32),
}

impl Carried {
    /// The feed's id of the subscription.
    #[must_use]
    pub fn id(self) -> SubscriptionId {
        let slot = |chunk: u32, offset: u32| {
            SubscriptionId::Logs(chunk.saturating_mul(3).saturating_add(offset))
        };
        match self {
            Self::Trades => SubscriptionId::Trades,
            Self::Resolutions => SubscriptionId::Logs(0),
            Self::Fills(chunk) => slot(chunk, 1),
            Self::TransfersFrom(chunk) => slot(chunk, 2),
            Self::TransfersTo(chunk) => slot(chunk, 3),
        }
    }

    /// The subscription a feed id names.
    #[must_use]
    pub const fn of(id: SubscriptionId) -> Self {
        match id {
            SubscriptionId::Trades => Self::Trades,
            SubscriptionId::Logs(0) => Self::Resolutions,
            SubscriptionId::Logs(slot) => {
                let chunk = (slot - 1) / 3;
                match (slot - 1) % 3 {
                    0 => Self::Fills(chunk),
                    1 => Self::TransfersFrom(chunk),
                    _ => Self::TransfersTo(chunk),
                }
            }
        }
    }

    /// The sequencer subscription its logs go in under; `None` for S4, whose resolutions go
    /// out from the finality sweep once final.
    #[must_use]
    pub const fn subscription(self) -> Option<Subscription> {
        match self {
            Self::Trades => Some(Subscription {
                stream: Stream::Trades,
                chunk: 0,
            }),
            Self::Resolutions => None,
            Self::Fills(chunk) => Some(Subscription {
                stream: Stream::WalletFills,
                chunk,
            }),
            Self::TransfersFrom(chunk) | Self::TransfersTo(chunk) => Some(Subscription {
                stream: Stream::WalletTransfers,
                chunk,
            }),
        }
    }

    /// The wallet chunk it serves, if any.
    #[must_use]
    pub const fn chunk(self) -> Option<u32> {
        match self {
            Self::Trades | Self::Resolutions => None,
            Self::Fills(chunk) | Self::TransfersFrom(chunk) | Self::TransfersTo(chunk) => {
                Some(chunk)
            }
        }
    }
}

/// The subscriptions of a fetch for a few wallets, delivered under [`FETCH_CHUNK`].
#[must_use]
pub const fn fetch_subscription(stream: Stream) -> Subscription {
    Subscription {
        stream,
        chunk: FETCH_CHUNK,
    }
}

/// The log filters of S1 to S4, built from the registry's contracts.
#[derive(Clone, Debug)]
pub struct Filters {
    exchanges: Vec<Wallet>,
    ledgers: Vec<Wallet>,
    resolvers: Vec<Wallet>,
}

/// `address` as an indexed topic word.
fn padded(address: &Wallet) -> Word {
    let mut word = [0_u8; 32];
    if let Some(tail) = word.get_mut(12..) {
        tail.copy_from_slice(address.as_bytes());
    }
    word
}

fn one_of(words: &[Word]) -> TopicMatch {
    TopicMatch::OneOf(words.to_vec())
}

fn addresses(wallets: &[Wallet]) -> Vec<Word> {
    wallets.iter().map(padded).collect()
}

impl Filters {
    /// The filters of `registry`'s exchanges, ledgers, Conditional Tokens and V2 modules.
    #[must_use]
    pub fn new(registry: &ContractRegistry) -> Self {
        let with = |wanted: fn(ContractRole) -> bool| -> Vec<Wallet> {
            registry
                .contracts()
                .iter()
                .filter(|contract| wanted(contract.role))
                .map(|contract| contract.address)
                .collect()
        };
        Self {
            exchanges: with(|role| matches!(role, ContractRole::Exchange(_))),
            ledgers: with(|role| matches!(role, ContractRole::Ledger(_))),
            resolvers: with(|role| {
                matches!(
                    role,
                    ContractRole::Ledger(ProtocolVersion::CtfV1) | ContractRole::Module
                )
            }),
        }
    }

    /// S1: `OrderFilled` on the exchanges whose `taker` (topic3) is an exchange.
    #[must_use]
    pub fn trades(&self) -> Option<LogFilter> {
        LogFilter::new(
            self.exchanges.clone(),
            vec![
                one_of(&[abi::ORDER_FILLED]),
                TopicMatch::Any,
                TopicMatch::Any,
                TopicMatch::OneOf(addresses(&self.exchanges)),
            ],
        )
        .ok()
    }

    /// S2: `OrderFilled` whose `maker` (topic2), the order's wallet, is one of `wallets`.
    #[must_use]
    pub fn fills(&self, wallets: &[Wallet]) -> Option<LogFilter> {
        LogFilter::new(
            self.exchanges.clone(),
            vec![
                one_of(&[abi::ORDER_FILLED]),
                TopicMatch::Any,
                TopicMatch::OneOf(addresses(wallets)),
            ],
        )
        .ok()
    }

    /// S3 on the sender: ledger transfers whose `from` (topic2) is one of `wallets`.
    #[must_use]
    pub fn transfers_from(&self, wallets: &[Wallet]) -> Option<LogFilter> {
        LogFilter::new(
            self.ledgers.clone(),
            vec![
                one_of(&[abi::TRANSFER_SINGLE, abi::TRANSFER_BATCH]),
                TopicMatch::Any,
                TopicMatch::OneOf(addresses(wallets)),
            ],
        )
        .ok()
    }

    /// S3 on the receiver: ledger transfers whose `to` (topic3) is one of `wallets`.
    #[must_use]
    pub fn transfers_to(&self, wallets: &[Wallet]) -> Option<LogFilter> {
        LogFilter::new(
            self.ledgers.clone(),
            vec![
                one_of(&[abi::TRANSFER_SINGLE, abi::TRANSFER_BATCH]),
                TopicMatch::Any,
                TopicMatch::Any,
                TopicMatch::OneOf(addresses(wallets)),
            ],
        )
        .ok()
    }

    /// S4: CTF `ConditionResolution` and V2 `ConditionResolved`.
    #[must_use]
    pub fn resolutions(&self) -> Option<LogFilter> {
        LogFilter::new(
            self.resolvers.clone(),
            vec![one_of(&[
                abi::CTF_CONDITION_RESOLUTION,
                abi::V2_CONDITION_RESOLVED,
            ])],
        )
        .ok()
    }

    /// The filter of one wallet's S2 and S3 logs, for its backfill, with their streams.
    #[must_use]
    pub fn wallet(&self, wallet: Wallet) -> Vec<(Stream, LogFilter)> {
        let one = [wallet];
        [
            (Stream::WalletFills, self.fills(&one)),
            (Stream::WalletTransfers, self.transfers_from(&one)),
            (Stream::WalletTransfers, self.transfers_to(&one)),
        ]
        .into_iter()
        .filter_map(|(stream, filter)| filter.map(|filter| (stream, filter)))
        .collect()
    }

    /// The filter of `carried` for the wallets of `chunks`.
    #[must_use]
    pub fn of(&self, carried: Carried, chunks: &WalletChunks) -> Option<LogFilter> {
        let wallets = |chunk| chunks.wallets(chunk);
        match carried {
            Carried::Trades => self.trades(),
            Carried::Resolutions => self.resolutions(),
            Carried::Fills(chunk) => self.fills(&wallets(chunk)),
            Carried::TransfersFrom(chunk) => self.transfers_from(&wallets(chunk)),
            Carried::TransfersTo(chunk) => self.transfers_to(&wallets(chunk)),
        }
    }
}

/// Followed wallets in chunks of [`WALLET_CHUNK`]; a wallet keeps its chunk while followed.
#[derive(Clone, Debug, Default)]
pub struct WalletChunks {
    chunks: Vec<BTreeSet<Wallet>>,
    of: HashMap<Wallet, u32>,
}

impl WalletChunks {
    /// No wallet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Follows exactly `wallets`; returns the chunks whose wallets changed.
    pub fn set(&mut self, wallets: &BTreeSet<Wallet>) -> BTreeSet<u32> {
        let mut changed = BTreeSet::new();
        for (index, chunk) in (0_u32..).zip(self.chunks.iter_mut()) {
            let before = chunk.len();
            chunk.retain(|wallet| wallets.contains(wallet));
            if chunk.len() != before {
                changed.insert(index);
            }
        }
        self.of.retain(|wallet, _| wallets.contains(wallet));
        for wallet in wallets {
            if self.of.contains_key(wallet) {
                continue;
            }
            let free = self
                .chunks
                .iter()
                .position(|chunk| chunk.len() < WALLET_CHUNK)
                .unwrap_or(self.chunks.len());
            if free == self.chunks.len() {
                self.chunks.push(BTreeSet::new());
            }
            let Ok(index) = u32::try_from(free) else {
                continue;
            };
            if let Some(chunk) = self.chunks.get_mut(free) {
                chunk.insert(*wallet);
                self.of.insert(*wallet, index);
                changed.insert(index);
            }
        }
        changed
    }

    /// The wallets of `chunk`, in order.
    #[must_use]
    pub fn wallets(&self, chunk: u32) -> Vec<Wallet> {
        usize::try_from(chunk)
            .ok()
            .and_then(|index| self.chunks.get(index))
            .map(|wallets| wallets.iter().copied().collect())
            .unwrap_or_default()
    }

    /// The chunk of `wallet`, while it is followed.
    #[must_use]
    pub fn chunk_of(&self, wallet: &Wallet) -> Option<u32> {
        self.of.get(wallet).copied()
    }

    /// Whether `wallet` is followed.
    #[must_use]
    pub fn follows(&self, wallet: &Wallet) -> bool {
        self.of.contains_key(wallet)
    }

    /// The chunks that hold a wallet.
    pub fn chunks(&self) -> impl Iterator<Item = u32> + '_ {
        (0_u32..)
            .zip(&self.chunks)
            .filter(|(_, wallets)| !wallets.is_empty())
            .map(|(index, _)| index)
    }

    /// Forgets every wallet.
    pub fn clear(&mut self) {
        self.chunks.clear();
        self.of.clear();
    }
}

/// The log subscriptions `parts` need, with their filters.
#[must_use]
pub fn wanted(
    parts: &ChainParts,
    chunks: &WalletChunks,
    filters: &Filters,
) -> BTreeMap<Carried, LogFilter> {
    let mut carried = Vec::new();
    if parts.trades {
        carried.push(Carried::Trades);
    }
    if parts.resolutions {
        carried.push(Carried::Resolutions);
    }
    for chunk in chunks.chunks() {
        carried.extend([
            Carried::Fills(chunk),
            Carried::TransfersFrom(chunk),
            Carried::TransfersTo(chunk),
        ]);
    }
    carried
        .into_iter()
        .filter_map(|carried| filters.of(carried, chunks).map(|filter| (carried, filter)))
        .collect()
}

/// S1 silent for [`S1_SILENCE`] while heads advance is resubscribed (A §3.9).
#[derive(Clone, Debug)]
pub struct SilenceWatch {
    since: UtcMillis,
    heads: u32,
}

impl SilenceWatch {
    /// Watching from `now`.
    #[must_use]
    pub const fn new(now: UtcMillis) -> Self {
        Self {
            since: now,
            heads: 0,
        }
    }

    /// S1 delivered a log at `now`, or was (re)subscribed then.
    pub const fn heard(&mut self, now: UtcMillis) {
        self.since = now;
        self.heads = 0;
    }

    /// A new head arrived.
    pub const fn head(&mut self) {
        self.heads = self.heads.saturating_add(1);
    }

    /// Whether S1 has been silent for [`S1_SILENCE`] at `now` while at least
    /// [`SILENT_HEADS`] heads arrived; it then starts watching again from `now`.
    pub fn due(&mut self, now: UtcMillis) -> bool {
        let due =
            self.heads >= SILENT_HEADS && now.saturating_duration_since(self.since) >= S1_SILENCE;
        if due {
            self.heard(now);
        }
        due
    }
}

/// Two sweeps in a row finding logs a subscription missed live resubscribe it (A §3.9).
#[derive(Clone, Debug, Default)]
pub struct UnseenWatch {
    last: BTreeSet<Carried>,
}

impl UnseenWatch {
    /// No sweep yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A sweep found logs `unseen` subscriptions missed live; returns those that missed logs
    /// in the sweep before too.
    pub fn sweep(&mut self, unseen: BTreeSet<Carried>) -> Vec<Carried> {
        let again = unseen.intersection(&self.last).copied().collect();
        self.last = unseen;
        again
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wallet(n: u8) -> Wallet {
        Wallet::from_bytes([n; 20])
    }

    #[test]
    fn feed_ids_round_trip() {
        for carried in [
            Carried::Trades,
            Carried::Resolutions,
            Carried::Fills(0),
            Carried::TransfersFrom(0),
            Carried::TransfersTo(0),
            Carried::Fills(7),
            Carried::TransfersFrom(7),
            Carried::TransfersTo(7),
        ] {
            assert_eq!(Carried::of(carried.id()), carried);
        }
    }

    #[test]
    fn a_wallet_keeps_its_chunk() {
        let mut chunks = WalletChunks::new();
        let mut followed: BTreeSet<Wallet> = (0..=200)
            .map(|n| wallet(u8::try_from(n % 256).unwrap()))
            .collect();
        assert_eq!(chunks.set(&followed), BTreeSet::from([0, 1, 2]));
        let moved = chunks.chunk_of(&wallet(150)).unwrap();
        followed.remove(&wallet(3));
        let changed = chunks.set(&followed);
        assert_eq!(changed, BTreeSet::from([chunks_of(&wallet(4), &chunks)]));
        assert_eq!(chunks.chunk_of(&wallet(150)), Some(moved));
        followed.insert(wallet(3));
        assert_eq!(chunks.set(&followed).len(), 1);
        assert!(chunks.wallets(0).len() <= WALLET_CHUNK);
        assert_eq!(chunks.set(&BTreeSet::new()).len(), 3);
        assert_eq!(chunks.chunks().count(), 0);
    }

    fn chunks_of(wallet: &Wallet, chunks: &WalletChunks) -> u32 {
        chunks.chunk_of(wallet).unwrap()
    }

    #[test]
    fn silence_counts_only_while_heads_advance() {
        let at = |seconds: i64| UtcMillis::from_millis(seconds * 1_000);
        let mut watch = SilenceWatch::new(at(0));
        assert!(!watch.due(at(10)));
        watch.head();
        watch.head();
        assert!(!watch.due(at(4)));
        assert!(watch.due(at(5)));
        assert!(!watch.due(at(11)));
        watch.head();
        watch.head();
        watch.heard(at(12));
        assert!(!watch.due(at(16)));
    }

    #[test]
    fn two_unseen_sweeps_in_a_row_resubscribe() {
        let mut watch = UnseenWatch::new();
        assert!(watch.sweep(BTreeSet::from([Carried::Trades])).is_empty());
        assert_eq!(
            watch.sweep(BTreeSet::from([Carried::Trades, Carried::Fills(0)])),
            vec![Carried::Trades]
        );
        assert!(watch.sweep(BTreeSet::new()).is_empty());
        assert!(watch.sweep(BTreeSet::from([Carried::Fills(0)])).is_empty());
    }
}
