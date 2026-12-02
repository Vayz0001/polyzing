//! U32 (milestone 2): the order book.

#![cfg(test)]

use polyzing_core::book::{
    Best, Book, ChangeOutcome, Level, LevelChange, Origin, PriceChange, Snapshot, SnapshotOutcome,
    Tick,
};
use polyzing_core::clock::UtcMillis;
use polyzing_core::money::{Price, Shares, Usdc};
use polyzing_core::rules::compile::BookSide;

/// 2025-11-30T12:00:00Z.
const T0: i64 = 1_764_504_000_000;

fn at(seconds: i64) -> UtcMillis {
    UtcMillis::from_millis(T0 + seconds * 1_000)
}

/// A price in thousandths: `p(495)` is 0.495.
fn p(thousandths: u32) -> Price {
    Price::from_micros(thousandths * 1_000).unwrap()
}

fn shares(whole: i64) -> Shares {
    Shares::from_micros(whole * 1_000_000).unwrap()
}

fn usd(whole: i64) -> Usdc {
    Usdc::from_micros(whole * 1_000_000).unwrap()
}

fn tick(thousandths: u32) -> Tick {
    Tick::new(p(thousandths)).unwrap()
}

fn levels(levels: &[(u32, i64)]) -> Vec<Level> {
    levels
        .iter()
        .map(|&(price, size)| Level {
            price: p(price),
            size: shares(size),
        })
        .collect()
}

fn snapshot(seconds: i64, bids: &[(u32, i64)], asks: &[(u32, i64)]) -> Snapshot {
    Snapshot {
        timestamp: at(seconds),
        bids: levels(bids),
        asks: levels(asks),
        tick: None,
    }
}

fn change(
    seconds: i64,
    side: BookSide,
    price: u32,
    size: i64,
    reported: Option<Best>,
) -> PriceChange {
    PriceChange {
        timestamp: at(seconds),
        changes: vec![LevelChange {
            side,
            price: p(price),
            size: shares(size),
        }],
        reported,
    }
}

fn best(bid: Option<u32>, ask: Option<u32>) -> Best {
    Best {
        bid: bid.map(p),
        ask: ask.map(p),
    }
}

/// Bids 0.50 x 100, 0.49 x 200, 0.47 x 300; asks 0.52 x 100, 0.53 x 200.
fn synced_book() -> Book {
    let mut book = Book::new(tick(10));
    let outcome = book.apply_snapshot(
        &snapshot(
            0,
            &[(470, 300), (500, 100), (490, 200)],
            &[(530, 200), (520, 100)],
        ),
        Origin::Socket,
    );
    assert_eq!(outcome, SnapshotOutcome::Applied);
    book
}

#[test]
fn a_tick_is_above_zero() {
    assert_eq!(Tick::new(Price::from_micros(0).unwrap()), None);
    assert_eq!(tick(1).get(), p(1));
}

#[test]
fn a_new_book_is_empty_and_waits_for_a_snapshot() {
    let mut book = Book::new(tick(10));
    assert!(book.needs_snapshot());
    assert_eq!(book.best(), Best::default());
    assert_eq!(book.depth(BookSide::Bid, p(20)), None);
    let frame = change(1, BookSide::Bid, 500, 10, None);
    assert_eq!(book.apply_price_change(&frame), ChangeOutcome::NoSnapshot);
    assert_eq!(book.as_of(), None);
}

#[test]
fn price_changes_set_absolute_level_sizes_and_zero_removes_a_level() {
    let mut book = synced_book();
    assert_eq!(book.best(), best(Some(500), Some(520)));
    assert!(!book.needs_snapshot());
    // 0.49 x 200 becomes 0.49 x 50: the size is the new size, not a delta.
    let frame = change(1, BookSide::Bid, 490, 50, Some(best(Some(500), Some(520))));
    assert_eq!(book.apply_price_change(&frame), ChangeOutcome::Applied);
    // 0.50 x 100 + 0.49 x 50 = 50 + 24.5.
    assert_eq!(
        book.depth(BookSide::Bid, p(10)),
        Some(Usdc::from_micros(74_500_000).unwrap())
    );
    let frame = change(2, BookSide::Bid, 500, 0, Some(best(Some(490), Some(520))));
    assert_eq!(book.apply_price_change(&frame), ChangeOutcome::Applied);
    assert_eq!(book.best(), best(Some(490), Some(520)));
    let frame = change(3, BookSide::Ask, 510, 40, Some(best(Some(490), Some(510))));
    assert_eq!(book.apply_price_change(&frame), ChangeOutcome::Applied);
    assert_eq!(book.best(), best(Some(490), Some(510)));
    assert_eq!(book.as_of(), Some(at(3)));
}

#[test]
fn depth_sums_the_band_from_the_best_price_both_ends_included() {
    let book = synced_book();
    // Bids: 0.50 x 100 = 50, 0.49 x 200 = 98, 0.47 x 300 = 141.
    assert_eq!(book.depth(BookSide::Bid, p(0)), Some(usd(50)));
    assert_eq!(book.depth(BookSide::Bid, p(10)), Some(usd(148)));
    assert_eq!(book.depth(BookSide::Bid, p(20)), Some(usd(148)));
    assert_eq!(book.depth(BookSide::Bid, p(30)), Some(usd(289)));
    // A band wider than the price range stops at zero.
    assert_eq!(book.depth(BookSide::Bid, p(1_000)), Some(usd(289)));
    // Asks: 0.52 x 100 = 52, 0.53 x 200 = 106; the band is above the best ask.
    assert_eq!(book.depth(BookSide::Ask, p(10)), Some(usd(158)));
    assert_eq!(book.depth(BookSide::Ask, p(1_000)), Some(usd(158)));
}

#[test]
fn an_empty_side_has_no_best_price_and_no_depth() {
    let mut book = Book::new(tick(10));
    book.apply_snapshot(&snapshot(0, &[], &[(520, 100)]), Origin::Socket);
    assert_eq!(book.best(), best(None, Some(520)));
    assert_eq!(book.depth(BookSide::Bid, p(20)), None);
    assert_eq!(book.depth(BookSide::Ask, p(20)), Some(usd(52)));
    // Empty levels in a snapshot are no levels; a repeated price keeps its last size.
    book.apply_snapshot(
        &snapshot(1, &[(500, 0), (480, 10), (480, 20)], &[]),
        Origin::Socket,
    );
    assert_eq!(book.best(), best(Some(480), None));
    assert_eq!(
        book.depth(BookSide::Bid, p(0)),
        Some(Usdc::from_micros(9_600_000).unwrap())
    );
}

#[test]
fn an_older_rest_snapshot_never_changes_a_newer_book() {
    let mut book = synced_book();
    let frame = change(
        20,
        BookSide::Bid,
        510,
        100,
        Some(best(Some(510), Some(520))),
    );
    assert_eq!(book.apply_price_change(&frame), ChangeOutcome::Applied);
    let epochs = (
        book.depth_epoch(BookSide::Bid),
        book.depth_epoch(BookSide::Ask),
    );

    let older = snapshot(15, &[(400, 1)], &[(600, 1)]);
    assert_eq!(
        book.apply_snapshot(&older, Origin::Rest),
        SnapshotOutcome::Stale
    );
    assert_eq!(book.best(), best(Some(510), Some(520)));
    assert_eq!(book.depth(BookSide::Bid, p(0)), Some(usd(51)));
    assert_eq!(book.as_of(), Some(at(20)));
    assert_eq!(
        (
            book.depth_epoch(BookSide::Bid),
            book.depth_epoch(BookSide::Ask)
        ),
        epochs
    );
    // An older socket snapshot is no different.
    assert_eq!(
        book.apply_snapshot(&older, Origin::Socket),
        SnapshotOutcome::Stale
    );
    assert_eq!(book.best(), best(Some(510), Some(520)));

    // A snapshot at the same time as the newest frame applies.
    let same = snapshot(20, &[(450, 1)], &[(550, 1)]);
    assert_eq!(
        book.apply_snapshot(&same, Origin::Rest),
        SnapshotOutcome::Applied
    );
    assert_eq!(book.best(), best(Some(450), Some(550)));
}

#[test]
fn socket_frames_older_than_a_rest_repair_are_skipped() {
    let mut book = synced_book();
    let rest = snapshot(30, &[(480, 10)], &[(520, 10)]);
    assert_eq!(
        book.apply_snapshot(&rest, Origin::Rest),
        SnapshotOutcome::Applied
    );
    let late = change(
        25,
        BookSide::Bid,
        500,
        100,
        Some(best(Some(500), Some(520))),
    );
    assert_eq!(book.apply_price_change(&late), ChangeOutcome::Stale);
    assert_eq!(book.best(), best(Some(480), Some(520)));
    assert!(!book.needs_snapshot());
}

#[test]
fn a_skipped_price_change_is_detected_at_the_next_frame() {
    let mut book = synced_book();
    let epoch = book.epoch();
    let bid_depth = book.depth_epoch(BookSide::Bid);
    let ask_depth = book.depth_epoch(BookSide::Ask);
    // Missed: the 0.50 bid was cancelled at t=1. The next frame reports 0.49 as the best bid.
    let next = change(2, BookSide::Ask, 530, 150, Some(best(Some(490), Some(520))));
    assert_eq!(book.apply_price_change(&next), ChangeOutcome::Mismatch);
    assert!(book.needs_snapshot());
    // Depth detectors move to a new epoch; price ones keep theirs.
    assert_ne!(book.depth_epoch(BookSide::Bid), bid_depth);
    assert_ne!(book.depth_epoch(BookSide::Ask), ask_depth);
    assert_eq!(book.epoch(), epoch);
    // Desynced: the depth is unknown, and the best prices are the reported ones.
    assert_eq!(book.depth(BookSide::Bid, p(20)), None);
    assert_eq!(book.depth(BookSide::Ask, p(20)), None);
    assert_eq!(book.best(), best(Some(490), Some(520)));

    // Later frames apply, report no second mismatch and keep the epochs.
    let epochs = (
        book.depth_epoch(BookSide::Bid),
        book.depth_epoch(BookSide::Ask),
    );
    let later = change(3, BookSide::Bid, 480, 10, Some(best(Some(490), Some(515))));
    assert_eq!(book.apply_price_change(&later), ChangeOutcome::Applied);
    assert_eq!(book.best(), best(Some(490), Some(515)));
    let unreported = change(4, BookSide::Bid, 470, 0, None);
    assert_eq!(book.apply_price_change(&unreported), ChangeOutcome::Applied);
    assert_eq!(book.best(), best(Some(490), Some(515)));
    assert_eq!(
        (
            book.depth_epoch(BookSide::Bid),
            book.depth_epoch(BookSide::Ask)
        ),
        epochs
    );

    // A snapshot repairs it.
    let repair = snapshot(5, &[(490, 200)], &[(515, 10)]);
    assert_eq!(
        book.apply_snapshot(&repair, Origin::Rest),
        SnapshotOutcome::Applied
    );
    assert!(!book.needs_snapshot());
    assert_eq!(book.best(), best(Some(490), Some(515)));
    assert_eq!(book.depth(BookSide::Bid, p(0)), Some(usd(98)));
}

#[test]
fn a_frame_that_reports_no_best_levels_never_mismatches() {
    let mut book = synced_book();
    let frame = change(1, BookSide::Bid, 500, 0, None);
    assert_eq!(book.apply_price_change(&frame), ChangeOutcome::Applied);
    assert!(!book.needs_snapshot());
    // An empty side is reported as none.
    let frame = change(2, BookSide::Ask, 520, 0, Some(best(Some(490), Some(530))));
    assert_eq!(book.apply_price_change(&frame), ChangeOutcome::Applied);
    let frame = change(3, BookSide::Ask, 530, 0, Some(best(Some(490), None)));
    assert_eq!(book.apply_price_change(&frame), ChangeOutcome::Applied);
    assert!(!book.needs_snapshot());
}

#[test]
fn a_rest_snapshot_re_epochs_only_the_side_it_finds_different() {
    let mut book = synced_book();
    let bid_depth = book.depth_epoch(BookSide::Bid);
    let ask_depth = book.depth_epoch(BookSide::Ask);
    // Same bids, other asks.
    let rest = snapshot(
        10,
        &[(470, 300), (500, 100), (490, 200)],
        &[(520, 100), (530, 250)],
    );
    assert_eq!(
        book.apply_snapshot(&rest, Origin::Rest),
        SnapshotOutcome::Applied
    );
    assert_eq!(book.depth_epoch(BookSide::Bid), bid_depth);
    assert_ne!(book.depth_epoch(BookSide::Ask), ask_depth);
    // Other bids move the bid side's epoch.
    let bid_depth = book.depth_epoch(BookSide::Bid);
    let other_bids = snapshot(10, &[(500, 100), (490, 250)], &[(520, 100), (530, 250)]);
    book.apply_snapshot(&other_bids, Origin::Rest);
    assert_ne!(book.depth_epoch(BookSide::Bid), bid_depth);
    let bid_depth = book.depth_epoch(BookSide::Bid);
    // An identical REST snapshot changes no epoch.
    let ask_depth = book.depth_epoch(BookSide::Ask);
    let same = Snapshot {
        timestamp: at(11),
        ..other_bids
    };
    book.apply_snapshot(&same, Origin::Rest);
    assert_eq!(book.depth_epoch(BookSide::Bid), bid_depth);
    assert_eq!(book.depth_epoch(BookSide::Ask), ask_depth);
}

#[test]
fn a_socket_snapshot_on_a_healthy_connection_keeps_the_epochs() {
    let mut book = synced_book();
    let epochs = (
        book.epoch(),
        book.depth_epoch(BookSide::Bid),
        book.depth_epoch(BookSide::Ask),
    );
    // The socket sends the book again after a trade took the best bid.
    let periodic = snapshot(10, &[(490, 200), (470, 300)], &[(520, 100)]);
    assert_eq!(
        book.apply_snapshot(&periodic, Origin::Socket),
        SnapshotOutcome::Applied
    );
    assert_eq!(
        (
            book.epoch(),
            book.depth_epoch(BookSide::Bid),
            book.depth_epoch(BookSide::Ask)
        ),
        epochs
    );
    assert_eq!(book.best(), best(Some(490), Some(520)));
}

#[test]
fn tick_size_change_sets_the_tick_and_re_epochs_depth_only_when_it_changes() {
    let mut book = synced_book();
    let epoch = book.epoch();
    let bid_depth = book.depth_epoch(BookSide::Bid);
    book.tick_size_change(tick(10), at(1));
    assert_eq!(book.depth_epoch(BookSide::Bid), bid_depth);
    book.tick_size_change(tick(1), at(2));
    assert_eq!(book.tick(), tick(1));
    assert_ne!(book.depth_epoch(BookSide::Bid), bid_depth);
    assert_eq!(book.epoch(), epoch);
    // A snapshot that carries a tick sets it the same way.
    let ask_depth = book.depth_epoch(BookSide::Ask);
    let with_tick = Snapshot {
        tick: Some(tick(10)),
        ..snapshot(
            5,
            &[(500, 100), (490, 200), (470, 300)],
            &[(520, 100), (530, 200)],
        )
    };
    book.apply_snapshot(&with_tick, Origin::Socket);
    assert_eq!(book.tick(), tick(10));
    assert_ne!(book.depth_epoch(BookSide::Ask), ask_depth);
}

#[test]
fn an_older_snapshot_never_rolls_back_a_newer_tick() {
    let mut book = Book::new(tick(10));
    book.tick_size_change(tick(1), at(1));
    // The tick frame is the newest frame, so the older REST snapshot is stale.
    let rest = Snapshot {
        tick: Some(tick(10)),
        ..snapshot(0, &[(500, 100)], &[(520, 100)])
    };
    assert_eq!(
        book.apply_snapshot(&rest, Origin::Rest),
        SnapshotOutcome::Stale
    );
    assert_eq!(book.tick(), tick(1));
    // Nor does an older tick frame; a snapshot at the tick's time or later sets it.
    book.tick_size_change(tick(10), at(0));
    assert_eq!(book.tick(), tick(1));
    let newer = Snapshot {
        tick: Some(tick(10)),
        ..snapshot(1, &[(500, 100)], &[(520, 100)])
    };
    assert_eq!(
        book.apply_snapshot(&newer, Origin::Socket),
        SnapshotOutcome::Applied
    );
    assert_eq!(book.tick(), tick(10));
}

#[test]
fn a_rest_snapshot_older_than_a_tick_frame_is_stale() {
    let mut book = synced_book();
    let next = change(
        10,
        BookSide::Ask,
        530,
        150,
        Some(best(Some(490), Some(520))),
    );
    assert_eq!(book.apply_price_change(&next), ChangeOutcome::Mismatch);
    book.tick_size_change(tick(1), at(20));
    assert_eq!(book.as_of(), Some(at(20)));
    let before = format!("{book:?}");
    let epochs = (
        book.depth_epoch(BookSide::Bid),
        book.depth_epoch(BookSide::Ask),
    );
    let between = snapshot(15, &[(480, 10)], &[(520, 10)]);
    assert_eq!(
        book.apply_snapshot(&between, Origin::Rest),
        SnapshotOutcome::Stale
    );
    assert_eq!(
        format!("{book:?}"),
        before,
        "a stale snapshot changes nothing"
    );
    assert_eq!(
        (
            book.depth_epoch(BookSide::Bid),
            book.depth_epoch(BookSide::Ask)
        ),
        epochs
    );
    assert!(book.needs_snapshot());
    assert_eq!(book.depth(BookSide::Bid, p(20)), None);
}

#[test]
fn a_size_change_at_a_desynced_best_keeps_it() {
    let mut book = synced_book();
    let next = change(2, BookSide::Ask, 530, 150, Some(best(Some(490), Some(520))));
    assert_eq!(book.apply_price_change(&next), ChangeOutcome::Mismatch);
    // Frames without a report: a size at the best, or any change at a worse price, keeps it.
    for (second, side, price, size) in [
        (3, BookSide::Bid, 490, 50),
        (4, BookSide::Bid, 480, 0),
        (5, BookSide::Bid, 485, 10),
        (6, BookSide::Ask, 520, 70),
        (7, BookSide::Ask, 540, 0),
    ] {
        let frame = change(second, side, price, size, None);
        assert_eq!(book.apply_price_change(&frame), ChangeOutcome::Applied);
        assert_eq!(book.best(), best(Some(490), Some(520)), "second {second}");
    }
    // A new better price, or a removal at the best, leaves that side unknown.
    let better = change(8, BookSide::Bid, 495, 10, None);
    book.apply_price_change(&better);
    assert_eq!(book.best(), best(None, Some(520)));
    let removal = change(9, BookSide::Ask, 520, 0, None);
    book.apply_price_change(&removal);
    assert_eq!(book.best(), best(None, None));
}

#[test]
fn a_zero_size_after_a_repeated_price_removes_the_level() {
    let mut book = Book::new(tick(10));
    let repeated = snapshot(
        0,
        &[(500, 10), (500, 0), (490, 0), (490, 20)],
        &[(520, 5), (520, 0)],
    );
    assert_eq!(
        book.apply_snapshot(&repeated, Origin::Socket),
        SnapshotOutcome::Applied
    );
    assert_eq!(book.best(), best(Some(490), None));
    assert_eq!(
        book.depth(BookSide::Bid, p(20)),
        Some(Usdc::from_micros(9_800_000).unwrap())
    );
}

#[test]
fn an_unreported_change_at_or_above_a_desynced_best_leaves_that_side_unknown() {
    let mut book = synced_book();
    let next = change(2, BookSide::Ask, 530, 150, Some(best(Some(490), Some(520))));
    assert_eq!(book.apply_price_change(&next), ChangeOutcome::Mismatch);
    // The reported best bid goes in a frame that reports no best levels: no bid is known.
    let removal = change(3, BookSide::Bid, 490, 0, None);
    assert_eq!(book.apply_price_change(&removal), ChangeOutcome::Applied);
    assert_eq!(book.best(), best(None, Some(520)));
    // A better ask than the reported one leaves the ask unknown too.
    let better = change(4, BookSide::Ask, 510, 10, None);
    assert_eq!(book.apply_price_change(&better), ChangeOutcome::Applied);
    assert_eq!(book.best(), best(None, None));
    // A fresh report brings both back, and a snapshot repairs the book.
    let report = change(5, BookSide::Bid, 480, 10, Some(best(Some(480), Some(510))));
    assert_eq!(book.apply_price_change(&report), ChangeOutcome::Applied);
    assert_eq!(book.best(), best(Some(480), Some(510)));
    let removal = change(6, BookSide::Ask, 510, 0, None);
    book.apply_price_change(&removal);
    assert_eq!(book.best(), best(Some(480), None));
    let repair = snapshot(7, &[(480, 10)], &[(515, 10)]);
    assert_eq!(
        book.apply_snapshot(&repair, Origin::Rest),
        SnapshotOutcome::Applied
    );
    assert_eq!(book.best(), best(Some(480), Some(515)));
}

#[test]
fn a_reconnect_starts_a_new_epoch_and_waits_for_the_snapshot() {
    let mut book = synced_book();
    let epoch = book.epoch();
    let bid_depth = book.depth_epoch(BookSide::Bid);
    book.reconnect();
    assert_ne!(book.epoch(), epoch);
    assert_ne!(book.depth_epoch(BookSide::Bid), bid_depth);
    assert!(book.needs_snapshot());
    assert_eq!(book.best(), Best::default());
    assert_eq!(book.depth(BookSide::Bid, p(20)), None);
    let frame = change(5, BookSide::Bid, 500, 10, None);
    assert_eq!(book.apply_price_change(&frame), ChangeOutcome::NoSnapshot);
    // The snapshot sent on subscribe applies; the book keeps refusing older frames.
    let fresh = snapshot(6, &[(480, 10)], &[(520, 10)]);
    assert_eq!(
        book.apply_snapshot(&fresh, Origin::Socket),
        SnapshotOutcome::Applied
    );
    assert_eq!(book.best(), best(Some(480), Some(520)));
    let old = snapshot(4, &[(400, 10)], &[(600, 10)]);
    assert_eq!(
        book.apply_snapshot(&old, Origin::Rest),
        SnapshotOutcome::Stale
    );
}
