//! U0T: the seeded PRNG.

use std::collections::BTreeSet;
use std::num::{NonZeroU64, NonZeroUsize};

use polyzing_testkit::prng::XorShift64;

fn first_three(seed: u64) -> [u64; 3] {
    let mut rng = XorShift64::new(seed);
    [rng.next_u64(), rng.next_u64(), rng.next_u64()]
}

#[test]
fn sequences_match_the_reference_implementation() {
    // Computed independently: splitmix64(seed) as the state, then xorshift64 (13, 7, 17).
    assert_eq!(
        first_three(0),
        [
            0x6661_260e_8cc5_7df4,
            0x2ed7_a803_1b23_0a0f,
            0x1383_0ddd_eb20_2fdb
        ]
    );
    assert_eq!(
        first_three(42),
        [
            0xfb4d_394f_8ead_bd08,
            0x5eca_1bf6_459a_a472,
            0x6848_8c8e_0042_cdba
        ]
    );
}

#[test]
fn the_seed_that_scrambles_to_zero_still_generates() {
    // splitmix64 maps this seed to 0, xorshift's fixed point.
    let seed = 7_046_029_254_386_353_131;
    assert_eq!(
        first_three(seed),
        [
            0xdc1b_77ae_0bf3_4dad,
            0x64f0_eeb9_026e_6076,
            0x7b07_ce91_e590_6136
        ]
    );
}

#[test]
fn same_seed_same_sequence_and_clones_continue_alike() {
    let mut a = XorShift64::new(7);
    let mut b = XorShift64::new(7);
    a.next_u64();
    b.next_u64();
    let mut c = a.clone();
    for _ in 0..100 {
        let next = a.next_u64();
        assert_eq!(next, b.next_u64());
        assert_eq!(next, c.next_u64());
    }
}

#[test]
fn neighbouring_seeds_diverge() {
    assert_ne!(first_three(1), first_three(2));
    assert_ne!(first_three(u64::MAX), first_three(u64::MAX - 1));
}

#[test]
fn below_stays_in_range_and_covers_it() {
    let mut rng = XorShift64::new(3);
    assert!((0..100).all(|_| rng.below(NonZeroU64::MIN) == 0));
    let six = NonZeroU64::new(6).unwrap();
    let seen: BTreeSet<u64> = (0..1_000).map(|_| rng.below(six)).collect();
    assert_eq!(seen, (0..6).collect());
    assert!((0..1_000).all(|_| rng.below(NonZeroU64::MAX) < u64::MAX));
    let half = NonZeroU64::new(1 << 63).unwrap();
    assert!((0..1_000).all(|_| rng.below(half) < 1 << 63));
}

#[test]
fn index_below_stays_in_range() {
    let mut rng = XorShift64::new(4);
    assert!((0..100).all(|_| rng.index_below(NonZeroUsize::MIN) == 0));
    let ten = NonZeroUsize::new(10).unwrap();
    assert!((0..1_000).all(|_| rng.index_below(ten) < 10));
}

#[test]
fn fill_bytes_handles_empty_and_partial_words() {
    let mut rng = XorShift64::new(5);
    let mut empty: [u8; 0] = [];
    rng.fill_bytes(&mut empty);

    let mut nine = [0_u8; 9];
    XorShift64::new(5).fill_bytes(&mut nine);
    let mut reference = XorShift64::new(5);
    let first = reference.next_u64().to_le_bytes();
    let second = reference.next_u64().to_le_bytes();
    assert_eq!(nine[..8], first);
    assert_eq!(nine[8], second[0]);
}

#[test]
fn shuffle_is_a_reproducible_permutation() {
    let original: Vec<u32> = (0..50).collect();
    let mut a = original.clone();
    let mut b = original.clone();
    XorShift64::new(9).shuffle(&mut a);
    XorShift64::new(9).shuffle(&mut b);
    assert_eq!(a, b);
    assert_ne!(a, original, "50 items left in order");
    let mut sorted = a.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, original);
}

#[test]
fn shuffle_of_empty_and_single_slices_is_a_no_op() {
    let mut rng = XorShift64::new(10);
    let mut empty: [u8; 0] = [];
    rng.shuffle(&mut empty);
    let mut one = [7];
    rng.shuffle(&mut one);
    assert_eq!(one, [7]);
}
