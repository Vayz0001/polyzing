//! A seeded xorshift PRNG for reproducible generated inputs.
//!
//! Not for secrets: anything secret comes from ring's CSPRNG.

use std::num::{NonZeroU64, NonZeroUsize};

/// Marsaglia's xorshift64 (shifts 13, 7, 17): a seed gives the same sequence on every
/// platform and every run, so a failing generated input can be replayed from its seed.
#[derive(Clone, Debug)]
pub struct XorShift64 {
    /// Never zero: zero is the generator's fixed point.
    state: u64,
}

/// Stands in for the one seed whose splitmix64 image is zero.
const NONZERO_FALLBACK: u64 = 0x9E37_79B9_7F4A_7C15;

impl XorShift64 {
    /// A generator seeded with `seed`. Every seed is valid, zero included: the seed is
    /// scrambled with splitmix64 first, so nearby seeds give unrelated sequences.
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        let state = splitmix64(seed);
        Self {
            state: if state == 0 { NONZERO_FALLBACK } else { state },
        }
    }

    /// The next 64 random bits.
    pub const fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }

    /// A uniform value in `0..bound`, without modulo bias.
    pub fn below(&mut self, bound: NonZeroU64) -> u64 {
        let bound = bound.get();
        // Draws above the largest multiple of `bound` that fits are rejected; 2^64 mod bound
        // of the 2^64 possible draws are.
        let max_accepted = u64::MAX - (u64::MAX % bound + 1) % bound;
        loop {
            let draw = self.next_u64();
            if draw <= max_accepted {
                return draw % bound;
            }
        }
    }

    /// A uniform index in `0..len`.
    pub fn index_below(&mut self, len: NonZeroUsize) -> usize {
        // usize is at most 64 bits on every supported target, so both conversions are exact.
        let bound = NonZeroU64::try_from(len).unwrap_or(NonZeroU64::MAX);
        usize::try_from(self.below(bound)).unwrap_or(0)
    }

    /// Fills `bytes` with random bytes.
    pub fn fill_bytes(&mut self, bytes: &mut [u8]) {
        for chunk in bytes.chunks_mut(8) {
            let word = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
    }

    /// Shuffles `items` in place with a Fisher-Yates shuffle.
    pub fn shuffle<T>(&mut self, items: &mut [T]) {
        for last in (1..items.len()).rev() {
            let Some(len) = NonZeroUsize::new(last + 1) else {
                continue;
            };
            let pick = self.index_below(len);
            items.swap(last, pick);
        }
    }
}

/// The splitmix64 finaliser: a bijection on u64.
const fn splitmix64(seed: u64) -> u64 {
    let mut z = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}
