//! U39: book frames per second. #[ignore] benchmarks.
//!
//! One thread applies `price_change` frames to 600 books, as a shard does after parsing, and reads
//! each touched book's best levels and its depth within five cents, as a depth or price detector
//! does. Each frame changes two levels below the best ones and reports the unchanged best prices,
//! like the recorded frames (two changes per frame). Parsing the wire frames is timed separately,
//! in polyzing-sources' `u39_bench_sources`; a frame's CPU cost is the sum of the two.
//!
//! The budget (A §19) is 3,000 frames/s under one core. Times come from `SystemClock`, in whole
//! milliseconds over the whole run. Run with `cargo test --release -p polyzing-core --test it
//! u39_bench -- --ignored --nocapture`.

#![cfg(test)]

use std::time::Duration;

use polyzing_core::book::{Best, Book, Level, LevelChange, Origin, PriceChange, Snapshot, Tick};
use polyzing_core::clock::{Clock, SystemClock, UtcMillis};
use polyzing_core::money::{Price, Shares};
use polyzing_core::rules::compile::BookSide;

/// Books, as at the RSS budget's 600 book tokens.
const BOOKS: usize = 600;
/// Levels on each side of a snapshot.
const LEVELS: i64 = 20;
/// Frames timed.
const FRAMES: usize = 1_000_000;
/// The budget (A §19).
const BUDGET_PER_SECOND: u64 = 3_000;

const T0: i64 = 1_796_181_685_000;

/// `cents` hundredths of a dollar.
fn cents(cents: i64) -> Price {
    Price::from_micros(u32::try_from(cents * 10_000).unwrap()).unwrap()
}

fn shares(whole: i64) -> Shares {
    Shares::from_micros(whole * 1_000_000).unwrap()
}

/// Bids from 30 to 49 cents and asks from 51 to 70, every level 100 shares.
fn snapshot() -> Snapshot {
    let level = |price| Level {
        price: cents(price),
        size: shares(100),
    };
    Snapshot {
        timestamp: UtcMillis::from_millis(T0),
        bids: (49 - LEVELS + 1..=49).map(level).collect(),
        asks: (51..51 + LEVELS).map(level).collect(),
        tick: Tick::new(cents(1)),
    }
}

/// Frame `n`: new sizes for a bid and an ask level behind the best ones, which it reports.
fn frame(n: i64) -> PriceChange {
    let behind = 1 + n % (LEVELS - 1);
    PriceChange {
        timestamp: UtcMillis::from_millis(T0 + 1 + n),
        changes: vec![
            LevelChange {
                side: BookSide::Bid,
                price: cents(49 - behind),
                size: shares(1 + n % 500),
            },
            LevelChange {
                side: BookSide::Ask,
                price: cents(51 + behind),
                size: shares(1 + (n * 7) % 500),
            },
        ],
        reported: Some(Best {
            bid: Some(cents(49)),
            ask: Some(cents(51)),
        }),
    }
}

#[test]
#[ignore = "benchmark: run in release with --ignored --nocapture"]
fn price_change_frames_per_second_on_one_core() {
    let mut books: Vec<Book> = (0..BOOKS)
        .map(|_| {
            let mut book = Book::new(Tick::new(cents(1)).unwrap());
            book.apply_snapshot(&snapshot(), Origin::Socket);
            book
        })
        .collect();
    let frames: Vec<PriceChange> = (0..1_000).map(frame).collect();
    let band = cents(5);

    let begun = SystemClock.now();
    let mut depth_seen = 0_usize;
    for n in 0..FRAMES {
        let book = &mut books[n % BOOKS];
        // Frame timestamps must move forward per book, so each book walks the frames in order.
        let mut change = frames[(n / BOOKS) % frames.len()].clone();
        change.timestamp = UtcMillis::from_millis(T0 + 1 + i64::try_from(n).unwrap());
        book.apply_price_change(&change);
        assert_eq!(book.best().bid, Some(cents(49)));
        if book.depth(BookSide::Bid, band).is_some() && book.depth(BookSide::Ask, band).is_some() {
            depth_seen += 1;
        }
    }
    let took = SystemClock
        .now()
        .saturating_duration_since(begun)
        .max(Duration::from_millis(1));
    let per_second =
        u64::try_from(FRAMES).unwrap() * 1_000 / u64::try_from(took.as_millis()).unwrap();
    println!(
        "book_frames: {FRAMES} frames over {BOOKS} books in {took:?}: {per_second} frames/s on one core, {} ns per frame (budget {BUDGET_PER_SECOND}/s)",
        took.as_nanos() / u128::try_from(FRAMES).unwrap(),
    );
    assert_eq!(depth_seen, FRAMES, "a book lost its depth");
}
