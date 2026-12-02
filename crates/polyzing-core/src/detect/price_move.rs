//! The `book.price_move` detector (A §6.4).
//!
//! It watches one best price in a [`Window`]: a rise compares the price now with the window's
//! minimum, a fall with its maximum, and `either` takes the larger of the two. An empty side has
//! no price, so the move is `Unknown` and the detector pauses.

use serde_json::{Map, Value};

use crate::detect::window::{DetectorWindow, Window};
use crate::money::Price;
use crate::rules::ast::BookPrice;
use crate::rules::compile::{BookSide, MoveDirection};

/// A price-move rule's detector: which price, which way and how far.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PriceMove {
    /// The best bid or the best ask.
    pub price: BookPrice,
    /// Up, down or either.
    pub direction: MoveDirection,
    /// The move that crosses, above zero.
    pub delta: Price,
}

/// One reading of a price move: the price now, the window extreme it is compared with and the
/// distance between them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Move {
    /// The best price now.
    pub price: Price,
    /// The window's minimum for a rise, its maximum for a fall.
    pub reference: Price,
    /// How far the price moved from the reference.
    pub size: Price,
}

impl PriceMove {
    /// The book side whose best price the detector watches.
    #[must_use]
    pub const fn side(&self) -> BookSide {
        match self.price {
            BookPrice::BestBid => BookSide::Bid,
            BookPrice::BestAsk => BookSide::Ask,
        }
    }

    /// The move that crosses, in micro-units.
    pub(crate) fn threshold(&self) -> i128 {
        i128::from(self.delta.as_micros())
    }

    /// The move in `series`, the window of the watched price, in this detector's direction;
    /// `None` (`Unknown`) while the side has no price.
    #[must_use]
    pub fn reading(&self, series: &Window<Price>) -> Option<Move> {
        let price = series.current()?;
        // The window holds the current price, so its minimum is at most the price and its
        // maximum at least.
        let rise = series.low().and_then(|low| {
            Some(Move {
                price,
                reference: low,
                size: distance(price, low)?,
            })
        });
        let fall = series.high().and_then(|high| {
            Some(Move {
                price,
                reference: high,
                size: distance(high, price)?,
            })
        });
        match self.direction {
            MoveDirection::Up => rise,
            MoveDirection::Down => fall,
            MoveDirection::Either => match (rise, fall) {
                (Some(rise), Some(fall)) => Some(if rise.size > fall.size { rise } else { fall }),
                (rise, fall) => rise.or(fall),
            },
        }
    }
}

impl Move {
    /// The move in micro-units, compared with the threshold.
    pub(crate) fn strength(&self) -> i128 {
        i128::from(self.size.as_micros())
    }

    /// The detector's own facts for an edge at this reading, keyed as the catalog's
    /// `book.price_move` facts; the edge adds `token`, `edge` and `incident`.
    #[must_use]
    pub fn facts(&self, window: DetectorWindow) -> Map<String, Value> {
        let mut facts = Map::new();
        facts.insert("price".to_owned(), self.price.to_string().into());
        facts.insert(
            "reference_price".to_owned(),
            self.reference.to_string().into(),
        );
        facts.insert("move".to_owned(), self.size.to_string().into());
        facts.insert("window".to_owned(), window.as_str().into());
        facts
    }
}

/// The distance between two prices, itself a price.
fn distance(a: Price, b: Price) -> Option<Price> {
    Price::from_micros(a.as_micros().abs_diff(b.as_micros()))
}
