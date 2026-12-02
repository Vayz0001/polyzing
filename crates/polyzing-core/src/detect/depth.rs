//! The `book.depth_change` detector, `Unknown` when the best price moved more than a tick (A §6.4).
//!
//! Each observation sums price times size over the band from that observation's own best price:
//! below the best bid, or above the best ask. A band that moves with the best price can fake a
//! change (a small order one tick better shifts it; a cancelled best level slides it deeper), so
//! the detector is `Unknown` while the side's best price moved more than one tick within the
//! window [nd §5.4], and while the side is empty or the book is not synced.

use serde_json::{Map, Value};

use crate::book::Tick;
use crate::detect::window::{Bucket, DetectorWindow, Window};
use crate::money::{Price, Usdc};
use crate::rules::compile::{BookSide, DepthDirection};

/// A depth-change rule's detector: which side, which band, which way and how much.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DepthChange {
    /// Bids or asks.
    pub side: BookSide,
    /// The band's width from the best price.
    pub band_width: Price,
    /// Grow or shrink.
    pub direction: DepthDirection,
    /// The change that crosses, above zero.
    pub delta_usd: Usdc,
}

/// The observations one depth key keeps: the band's dollar depth and the side's best price, each
/// over the key's window.
#[derive(Clone, Debug)]
pub struct DepthSeries {
    depth: Window<Usdc>,
    best: Window<Price>,
}

impl DepthSeries {
    /// An empty series over `window`.
    #[must_use]
    pub fn new(window: DetectorWindow) -> Self {
        Self {
            depth: Window::new(window),
            best: Window::new(window),
        }
    }

    /// Records the side's best price and the band's depth at `at`, or, when either is unknown,
    /// ends the current values there.
    pub fn observe(&mut self, at: Bucket, sample: Option<(Price, Usdc)>) {
        match sample {
            Some((best, depth)) => {
                self.best.observe(at, best);
                self.depth.observe(at, depth);
            }
            None => {
                self.best.interrupt(at);
                self.depth.interrupt(at);
            }
        }
    }

    /// Forgets every observation, as when the side's depth epoch changes.
    pub fn clear(&mut self) {
        self.best.clear();
        self.depth.clear();
    }

    /// The depth now and the window's least and greatest depth, or `None` (`Unknown`) without a
    /// current observation or when the best price moved more than `tick` within the window.
    fn stable(&self, tick: Tick) -> Option<(Usdc, Usdc, Usdc)> {
        let moved = self
            .best
            .high()?
            .as_micros()
            .checked_sub(self.best.low()?.as_micros())?;
        if moved > tick.get().as_micros() {
            return None;
        }
        Some((self.depth.current()?, self.depth.low()?, self.depth.high()?))
    }
}

/// One reading of a depth change: the depth now, the window extreme it is compared with and the
/// change between them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DepthMove {
    /// The side whose band it is.
    pub side: BookSide,
    /// The band's depth now.
    pub depth: Usdc,
    /// The window's least depth for growth, its greatest for shrinking.
    pub reference: Usdc,
    /// How far the depth moved from the reference.
    pub change: Usdc,
}

impl DepthChange {
    /// The change that crosses, in micro-units.
    pub(crate) fn threshold(&self) -> i128 {
        i128::from(self.delta_usd.as_micros())
    }

    /// The change in `series` in this detector's direction, with `tick` the token's current
    /// tick; `None` (`Unknown`) as [`DepthSeries`] says.
    #[must_use]
    pub fn reading(&self, series: &DepthSeries, tick: Tick) -> Option<DepthMove> {
        let (depth, low, high) = series.stable(tick)?;
        let (reference, change) = match self.direction {
            DepthDirection::Grow => (low, depth.checked_sub(low)?),
            DepthDirection::Shrink => (high, high.checked_sub(depth)?),
        };
        Some(DepthMove {
            side: self.side,
            depth,
            reference,
            change,
        })
    }
}

impl DepthMove {
    /// The change in micro-units, compared with the threshold.
    pub(crate) fn strength(&self) -> i128 {
        i128::from(self.change.as_micros())
    }

    /// The detector's own facts for an edge at this reading, keyed as the catalog's
    /// `book.depth_change` facts; the edge adds `token`, `edge` and `incident`.
    #[must_use]
    pub fn facts(&self, window: DetectorWindow) -> Map<String, Value> {
        let side = match self.side {
            BookSide::Bid => "bid",
            BookSide::Ask => "ask",
        };
        let mut facts = Map::new();
        facts.insert("side".to_owned(), side.into());
        facts.insert("depth_usd".to_owned(), self.depth.to_string().into());
        facts.insert(
            "reference_depth_usd".to_owned(),
            self.reference.to_string().into(),
        );
        facts.insert("change_usd".to_owned(), self.change.to_string().into());
        facts.insert("window".to_owned(), window.as_str().into());
        facts
    }
}
