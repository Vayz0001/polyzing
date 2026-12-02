//! The order book of one token: `book` and `price_change` frames, epochs, timestamp-gated
//! snapshot repair and best-level mismatch detection (A §3.6).
//!
//! A [`Book`] applies the CLOB market socket's `book` snapshots and `price_change` frames,
//! whose sizes are the new absolute size of a level (zero removes it), REST `/book` snapshots
//! and `tick_size_change`. The market-state task parses the wire frames into [`Snapshot`],
//! [`PriceChange`] and [`Tick`] at the boundary.
//!
//! Every frame carries the server's timestamp, and the book remembers the newest one it applied:
//! nothing older changes it, so a REST snapshot fetched before newer socket frames arrived never
//! rolls the book back. A `tick_size_change` frame counts too, and the tick keeps its own
//! timestamp, so neither an older snapshot nor an older tick frame rolls back a newer tick.
//!
//! Epochs tell detectors when their observations stopped describing this book. The book epoch
//! moves on a reconnect, which clears every window of the token. Each side's depth epoch also
//! moves when a `price_change` frame's `best_bid`/`best_ask` differ from the computed best
//! levels (a skipped frame), when the tick size changes, and when a REST snapshot finds that
//! side different. After a mismatch the book is desynced until the next snapshot: its depth is
//! unknown, and its best prices are the ones the frames report, or unknown once a frame without a
//! report adds a better level or removes the best one.

use std::collections::BTreeMap;

use crate::clock::UtcMillis;
use crate::money::{Price, Shares, Usdc};
use crate::rules::compile::BookSide;

/// A token's tick size: the smallest price step, above zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Tick(Price);

impl Tick {
    /// The tick of `price`, or `None` for zero.
    #[must_use]
    pub const fn new(price: Price) -> Option<Self> {
        if price.as_micros() == 0 {
            None
        } else {
            Some(Self(price))
        }
    }

    /// The step as a price.
    #[must_use]
    pub const fn get(self) -> Price {
        self.0
    }
}

/// One price level: its price and the absolute size resting there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Level {
    /// The price.
    pub price: Price,
    /// The size at that price; a zero size is no level.
    pub size: Shares,
}

/// A whole book: a socket `book` frame or a REST `/book` response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    /// The server's timestamp.
    pub timestamp: UtcMillis,
    /// The bids, in any order.
    pub bids: Vec<Level>,
    /// The asks, in any order.
    pub asks: Vec<Level>,
    /// The tick size, when the frame carries one.
    pub tick: Option<Tick>,
}

/// One level of a `price_change` frame: the level's new absolute size; zero removes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LevelChange {
    /// The side of the level.
    pub side: BookSide,
    /// The level's price.
    pub price: Price,
    /// The level's new size.
    pub size: Shares,
}

/// A `price_change` frame's changes to one token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PriceChange {
    /// The server's timestamp.
    pub timestamp: UtcMillis,
    /// The level changes, in frame order.
    pub changes: Vec<LevelChange>,
    /// The `best_bid` and `best_ask` the frame reports after its last change to the token, when
    /// it reports them; an empty or null value is an empty side.
    pub reported: Option<Best>,
}

/// The best bid and ask; `None` is an empty side.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Best {
    /// The highest bid.
    pub bid: Option<Price>,
    /// The lowest ask.
    pub ask: Option<Price>,
}

impl Best {
    /// The best price of `side`.
    #[must_use]
    pub const fn of(self, side: BookSide) -> Option<Price> {
        match side {
            BookSide::Bid => self.bid,
            BookSide::Ask => self.ask,
        }
    }
}

/// Where a snapshot came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Origin {
    /// A `book` frame on the market socket: sent on subscribe and periodically after.
    Socket,
    /// A REST `/book` response, fetched to repair a mismatch or refresh a quiet token.
    Rest,
}

/// What a snapshot did.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SnapshotOutcome {
    /// It replaced the book.
    Applied,
    /// It is older than the book's newest frame and changed nothing.
    Stale,
}

/// What a `price_change` frame did.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ChangeOutcome {
    /// It changed the book.
    Applied,
    /// It changed the book, and the computed best levels differ from the ones it reports: a
    /// frame was missed. The book is desynced until the next snapshot, and the market-state task
    /// fetches a REST one. Reported once per desync.
    Mismatch,
    /// It is older than the book's newest frame and changed nothing.
    Stale,
    /// No snapshot since the book was created or reconnected, so there is nothing to change.
    NoSnapshot,
}

/// A generation of a book's data. Observations made in an older one no longer describe the
/// book, so a detector clears its window when the epoch it built it in has passed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Epoch(u64);

impl Epoch {
    /// The epoch after this one; only equality matters, so it wraps.
    const fn next(self) -> Self {
        Self(self.0.wrapping_add(1))
    }
}

/// Whether the book can be trusted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Sync {
    /// No snapshot since creation or the last reconnect.
    Empty,
    /// Every frame since the last snapshot applied, and the best levels agree.
    Synced,
    /// A `price_change` frame reported other best levels than the book computed: they are the
    /// latest reported ones, until a snapshot repairs the book.
    Desynced(Best),
}

/// The order book of one token (A §3.6).
#[derive(Clone, Debug)]
pub struct Book {
    bids: BTreeMap<Price, Shares>,
    asks: BTreeMap<Price, Shares>,
    tick: Tick,
    /// The timestamp of the newest tick applied, from a `tick_size_change` frame or a snapshot.
    tick_as_of: Option<UtcMillis>,
    /// The timestamp of the newest frame applied, kept across reconnects.
    as_of: Option<UtcMillis>,
    sync: Sync,
    epoch: Epoch,
    bid_depth_epoch: Epoch,
    ask_depth_epoch: Epoch,
}

impl Book {
    /// An empty book with tick `tick`, waiting for its first snapshot.
    #[must_use]
    pub const fn new(tick: Tick) -> Self {
        Self {
            bids: BTreeMap::new(),
            asks: BTreeMap::new(),
            tick,
            tick_as_of: None,
            as_of: None,
            sync: Sync::Empty,
            epoch: Epoch(0),
            bid_depth_epoch: Epoch(0),
            ask_depth_epoch: Epoch(0),
        }
    }

    /// Replaces the book with `snapshot` unless it is older than the newest frame applied. A REST
    /// snapshot that finds a side different moves that side's depth epoch: the book was wrong
    /// there, and observations made from it would fake a change. Either kind repairs a desynced
    /// book.
    pub fn apply_snapshot(&mut self, snapshot: &Snapshot, origin: Origin) -> SnapshotOutcome {
        if self.is_older(snapshot.timestamp) {
            return SnapshotOutcome::Stale;
        }
        let bids = levels(&snapshot.bids);
        let asks = levels(&snapshot.asks);
        if origin == Origin::Rest {
            if bids != self.bids {
                self.bid_depth_epoch = self.bid_depth_epoch.next();
            }
            if asks != self.asks {
                self.ask_depth_epoch = self.ask_depth_epoch.next();
            }
        }
        self.bids = bids;
        self.asks = asks;
        if let Some(tick) = snapshot.tick {
            self.tick_size_change(tick, snapshot.timestamp);
        }
        self.as_of = Some(snapshot.timestamp);
        self.sync = Sync::Synced;
        SnapshotOutcome::Applied
    }

    /// Applies a `price_change` frame and compares the computed best levels with the ones it
    /// reports. A mismatch desyncs the book and moves both depth epochs.
    pub fn apply_price_change(&mut self, change: &PriceChange) -> ChangeOutcome {
        if self.sync == Sync::Empty {
            return ChangeOutcome::NoSnapshot;
        }
        if self.is_older(change.timestamp) {
            return ChangeOutcome::Stale;
        }
        for level in &change.changes {
            let side = match level.side {
                BookSide::Bid => &mut self.bids,
                BookSide::Ask => &mut self.asks,
            };
            if level.size == Shares::ZERO {
                side.remove(&level.price);
            } else {
                side.insert(level.price, level.size);
            }
        }
        self.as_of = Some(change.timestamp);
        let Some(reported) = change.reported else {
            if let Sync::Desynced(reported) = &mut self.sync {
                forget_moved_bests(reported, &change.changes);
            }
            return ChangeOutcome::Applied;
        };
        match self.sync {
            Sync::Synced if reported != self.computed_best() => {
                self.sync = Sync::Desynced(reported);
                self.bid_depth_epoch = self.bid_depth_epoch.next();
                self.ask_depth_epoch = self.ask_depth_epoch.next();
                ChangeOutcome::Mismatch
            }
            Sync::Desynced(_) => {
                self.sync = Sync::Desynced(reported);
                ChangeOutcome::Applied
            }
            Sync::Synced | Sync::Empty => ChangeOutcome::Applied,
        }
    }

    /// Sets the tick size as of `timestamp`, as a `tick_size_change` frame does, unless a newer
    /// tick was already applied; a new tick moves both depth epochs, since it changes what "more
    /// than a tick" means. An applied tick frame is a frame like any other: a snapshot older than
    /// it is stale.
    pub fn tick_size_change(&mut self, tick: Tick, timestamp: UtcMillis) {
        if self.tick_as_of.is_some_and(|as_of| timestamp < as_of) {
            return;
        }
        self.tick_as_of = Some(timestamp);
        self.as_of = Some(self.as_of.map_or(timestamp, |as_of| as_of.max(timestamp)));
        if tick != self.tick {
            self.tick = tick;
            self.bid_depth_epoch = self.bid_depth_epoch.next();
            self.ask_depth_epoch = self.ask_depth_epoch.next();
        }
    }

    /// Starts a new epoch after the socket reconnected: the book empties and waits for the
    /// snapshot the socket sends on subscribe, and every window of the token clears.
    pub fn reconnect(&mut self) {
        self.bids.clear();
        self.asks.clear();
        self.sync = Sync::Empty;
        self.epoch = self.epoch.next();
        self.bid_depth_epoch = self.bid_depth_epoch.next();
        self.ask_depth_epoch = self.ask_depth_epoch.next();
    }

    /// The best levels: computed while synced, the latest reported ones while desynced, and
    /// none before the first snapshot. `None` is an empty side, or a desynced side whose best a
    /// frame without a report may have moved.
    #[must_use]
    pub fn best(&self) -> Best {
        match self.sync {
            Sync::Empty => Best::default(),
            Sync::Synced => self.computed_best(),
            Sync::Desynced(reported) => reported,
        }
    }

    /// The dollar depth of `side` within `width` of its best price, both ends included: the
    /// sum of price times size. `None` while the side is empty or the book is not synced.
    #[must_use]
    pub fn depth(&self, side: BookSide, width: Price) -> Option<Usdc> {
        if self.sync != Sync::Synced {
            return None;
        }
        let best = self.computed_best().of(side)?.as_micros();
        let width = width.as_micros();
        let (levels, low, high) = match side {
            BookSide::Bid => (&self.bids, best.saturating_sub(width), best),
            BookSide::Ask => (&self.asks, best, best.saturating_add(width).min(1_000_000)),
        };
        let band = Price::from_micros(low)?..=Price::from_micros(high)?;
        levels
            .range(band)
            .try_fold(Usdc::ZERO, |sum, (price, size)| {
                sum.checked_add(size.notional_at(*price))
            })
    }

    /// The tick size.
    #[must_use]
    pub const fn tick(&self) -> Tick {
        self.tick
    }

    /// The book epoch, which moves on a reconnect.
    #[must_use]
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// The depth epoch of `side`, which also moves on a mismatch, a new tick and a REST repair.
    #[must_use]
    pub const fn depth_epoch(&self, side: BookSide) -> Epoch {
        match side {
            BookSide::Bid => self.bid_depth_epoch,
            BookSide::Ask => self.ask_depth_epoch,
        }
    }

    /// The timestamp of the newest frame applied.
    #[must_use]
    pub const fn as_of(&self) -> Option<UtcMillis> {
        self.as_of
    }

    /// Whether the book waits for a snapshot: none since creation or a reconnect, or a mismatch
    /// since the last one.
    #[must_use]
    pub const fn needs_snapshot(&self) -> bool {
        !matches!(self.sync, Sync::Synced)
    }

    fn is_older(&self, timestamp: UtcMillis) -> bool {
        self.as_of.is_some_and(|as_of| timestamp < as_of)
    }

    fn computed_best(&self) -> Best {
        Best {
            bid: self.bids.last_key_value().map(|(price, _)| *price),
            ask: self.asks.first_key_value().map(|(price, _)| *price),
        }
    }
}

/// The levels of a snapshot side by price, without empty ones; a repeated price keeps its last
/// size, so a zero after it removes the level.
fn levels(side: &[Level]) -> BTreeMap<Price, Shares> {
    let mut levels = BTreeMap::new();
    for level in side {
        if level.size == Shares::ZERO {
            levels.remove(&level.price);
        } else {
            levels.insert(level.price, level.size);
        }
    }
    levels
}

/// Forgets each reported best that a change without a report may have moved: a change at a better
/// price, or the removal of the best level. A new size at the best, or any change at a worse price,
/// leaves it where it is.
fn forget_moved_bests(reported: &mut Best, changes: &[LevelChange]) {
    for change in changes {
        let best = match change.side {
            BookSide::Bid => &mut reported.bid,
            BookSide::Ask => &mut reported.ask,
        };
        let moved = best.is_some_and(|best| {
            let better = match change.side {
                BookSide::Bid => change.price > best,
                BookSide::Ask => change.price < best,
            };
            better || (change.price == best && change.size == Shares::ZERO)
        });
        if moved {
            *best = None;
        }
    }
}
