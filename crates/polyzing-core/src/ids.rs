//! Identifiers.
//!
//! Object ids are UUIDs with a public text form `<prefix>_<32 lowercase hex digits>`, such as
//! `evt_0190f0e4b9a87c3d8e2f1a2b3c4d5e6f`. User-created objects and connector events get a UUIDv7
//! from [`new`](EventId::new); alerts, transitions, deliveries and digests get a UUIDv8 from
//! [`fact_id`], so a replay reproduces them (A §3.7). Chain values (`0x` hex) and [`TokenId`]
//! (decimal) parse at the boundary; every parser accepts uppercase hex digits and every display
//! is lowercase, so one value has one text form. Serde uses the text forms.
//!
//! Parsing does not check a UUID's version: stored ids round-trip through `from_uuid`, and the
//! version is a property of how an id was made, not of whether it names a row.

use std::fmt::{self, Write as _};
use std::num::NonZeroU32;
use std::str::FromStr;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::{Builder, Timestamp, Uuid};

use crate::clock::UtcMillis;

/// Why an id's text form was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum IdError {
    /// The text does not start with the expected prefix (`evt_`, `0x`).
    #[error("expected the prefix {expected:?}")]
    WrongPrefix {
        /// The prefix the type requires.
        expected: &'static str,
    },
    /// The body has the wrong number of digits.
    #[error("expected {expected} digits after the prefix")]
    WrongLength {
        /// The number of digits the type requires.
        expected: usize,
    },
    /// A character is not a hex digit.
    #[error("not a hex digit")]
    BadHex,
    /// A character is not in the base32 alphabet (`a-z`, `2-7`).
    #[error("not a base32 digit")]
    BadBase32,
    /// Not a canonical unsigned decimal: empty, a sign, a space, a leading zero or a non-digit.
    #[error("not a canonical unsigned decimal")]
    BadDecimal,
    /// A decimal above 2^256 - 1.
    #[error("larger than 2^256 - 1")]
    TooLarge,
}

/// Serializes and deserializes a type through its `Display` and `FromStr` forms.
macro_rules! serde_as_text {
    ($name:ident) => {
        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_str(self)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let text = String::deserialize(deserializer)?;
                text.parse().map_err(D::Error::custom)
            }
        }
    };
}

/// Declares a UUID-backed id with a public prefix; `v7` adds [`EventId::new`]-style
/// constructors, `v8` makes it a [`FactIdKind`].
macro_rules! uuid_id {
    ($(#[$meta:meta])* $name:ident = $prefix:literal, v7) => {
        uuid_id!($(#[$meta])* $name = $prefix);

        impl $name {
            /// A new UUIDv7 id stamped with `now`, clamped to the 48-bit millisecond range of
            /// UUIDv7 (1970 to 10889). The 74 random bits come from the operating system.
            #[must_use]
            pub fn new(now: UtcMillis) -> Self {
                Self(new_v7(now))
            }
        }
    };
    ($(#[$meta:meta])* $name:ident = $prefix:literal, v8) => {
        uuid_id!($(#[$meta])* $name = $prefix);

        impl sealed::Sealed for $name {}

        impl FactIdKind for $name {
            const PREFIX: &'static str = $prefix;

            fn from_digest(uuid: Uuid) -> Self {
                Self(uuid)
            }
        }
    };
    ($(#[$meta:meta])* $name:ident = $prefix:literal) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(Uuid);

        impl $name {
            /// The public prefix, without its underscore.
            pub const PREFIX: &'static str = $prefix;

            /// The id of a stored UUID.
            #[must_use]
            pub const fn from_uuid(uuid: Uuid) -> Self {
                Self(uuid)
            }

            /// The UUID, for storage.
            #[must_use]
            pub const fn as_uuid(self) -> Uuid {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}_{}", $prefix, self.0.simple())
            }
        }

        impl FromStr for $name {
            type Err = IdError;

            fn from_str(text: &str) -> Result<Self, IdError> {
                let digits = text
                    .strip_prefix(concat!($prefix, "_"))
                    .ok_or(IdError::WrongPrefix { expected: concat!($prefix, "_") })?;
                Ok(Self(Uuid::from_bytes(decode_hex(digits)?)))
            }
        }

        serde_as_text!($name);
    };
}

uuid_id! {
    /// A tenant, the owner of every user row (A §11). UUIDv7, public form `ten_...`.
    TenantId = "ten", v7
}

uuid_id! {
    /// A user of a tenant. UUIDv7, public form `usr_...`.
    UserId = "usr", v7
}

uuid_id! {
    /// A connector or system event, assigned at acceptance. UUIDv7, except that a system event
    /// derived from a stable key (such as `system.rule_route_dropped`) may use a hash-derived id,
    /// so a repeat is a duplicate; nothing orders events by id. Public form `evt_...`.
    EventId = "evt", v7
}

uuid_id! {
    /// An alert. UUIDv8 of its natural key `(tenant, rule, fact_key)`, so a replay reproduces it
    /// (A §3.7). Public form `alr_...`.
    AlertId = "alr", v8
}

uuid_id! {
    /// An alert transition. UUIDv8 of `(alert_id, n)` (A §3.7). Public form `trn_...`.
    TransitionId = "trn", v8
}

uuid_id! {
    /// A delivery row. UUIDv8 of `(transition_id, destination_id)` (A §3.7); it is the
    /// `webhook-id` header, so a receiver sees the same id on every retry. Public form `dlv_...`.
    DeliveryId = "dlv", v8
}

uuid_id! {
    /// A rule. UUIDv7, public form `rul_...`.
    RuleId = "rul", v7
}

uuid_id! {
    /// A destination. UUIDv7, public form `dst_...`.
    DestinationId = "dst", v7
}

uuid_id! {
    /// A connector source. UUIDv7, public form `src_...`.
    SourceId = "src", v7
}

uuid_id! {
    /// A list of wallets, markets, tokens or tags. UUIDv7, public form `lst_...`.
    ListId = "lst", v7
}

uuid_id! {
    /// A mute. UUIDv7, public form `mut_...`.
    MuteId = "mut", v7
}

uuid_id! {
    /// A quiet-hours schedule. UUIDv7, public form `sch_...`.
    ScheduleId = "sch", v7
}

uuid_id! {
    /// A digest window of one destination. UUIDv8 of its natural key, so closing it twice inserts
    /// one delivery row (A §7.7). Public form `dig_...`.
    DigestId = "dig", v8
}

/// The largest UUIDv7 timestamp: 48 bits of milliseconds.
const V7_MAX_MILLIS: u64 = (1 << 48) - 1;

fn new_v7(now: UtcMillis) -> Uuid {
    let millis = u64::try_from(now.as_millis())
        .unwrap_or(0)
        .min(V7_MAX_MILLIS);
    let nanos = u32::try_from(millis % 1000).unwrap_or(0) * 1_000_000;
    Uuid::new_v7(Timestamp::from_unix_time(millis / 1000, nanos, 0, 0))
}

mod sealed {
    /// Keeps [`super::FactIdKind`] to the ids this module declares.
    pub trait Sealed {}
}

/// An id derived from a natural key by [`fact_id`]: `AlertId`, `TransitionId`, `DeliveryId` and
/// `DigestId`.
pub trait FactIdKind: sealed::Sealed + Sized {
    /// The type's public prefix, hashed in front of the key.
    const PREFIX: &'static str;

    /// The id of a UUID made by [`fact_id`].
    fn from_digest(uuid: Uuid) -> Self;
}

/// The UUIDv8 id of `natural_key`: the first 128 bits of `SHA-256(prefix ":" natural_key)`, with
/// the version and variant bits set (A §3.7).
///
/// The same key always gives the same id, so a replay reproduces alerts, transitions and
/// deliveries, and a webhook receiver sees one `webhook-id`. The type's prefix is hashed too, so
/// an `AlertId` and a `DeliveryId` of the same key differ. Callers build the key from typed parts
/// with separators that cannot occur inside a part.
#[must_use]
pub fn fact_id<T: FactIdKind>(natural_key: &str) -> T {
    let mut context = ring::digest::Context::new(&ring::digest::SHA256);
    context.update(T::PREFIX.as_bytes());
    context.update(b":");
    context.update(natural_key.as_bytes());
    let digest = context.finish();
    let mut bytes = [0u8; 16];
    for (byte, hashed) in bytes.iter_mut().zip(digest.as_ref()) {
        *byte = *hashed;
    }
    T::from_digest(Builder::from_custom_bytes(bytes).into_uuid())
}

/// Declares a fixed-length byte value whose text form is `0x` and lowercase hex.
macro_rules! hex_id {
    ($(#[$meta:meta])* $name:ident, $len:literal) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name([u8; $len]);

        impl $name {
            /// The value of these bytes.
            #[must_use]
            pub const fn from_bytes(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }

            /// The bytes.
            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("0x")?;
                self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
            }
        }

        impl FromStr for $name {
            type Err = IdError;

            fn from_str(text: &str) -> Result<Self, IdError> {
                let digits = text
                    .strip_prefix("0x")
                    .ok_or(IdError::WrongPrefix { expected: "0x" })?;
                decode_hex(digits).map(Self)
            }
        }

        serde_as_text!($name);
    };
}

hex_id! {
    /// A Polygon address (20 bytes), lowercase hex in its text form. Checksummed (mixed-case)
    /// input is accepted without verifying the checksum.
    Wallet, 20
}

hex_id! {
    /// A transaction hash (32 bytes).
    TxHash, 32
}

hex_id! {
    /// A block hash (32 bytes).
    BlockHash, 32
}

hex_id! {
    /// A market condition id (32 bytes); a V2 `bytes31` id is right-padded with zeros (A §4), so
    /// its text form ends in `00`.
    ConditionId, 32
}

impl ConditionId {
    /// The condition id of a V2 `bytes31` value: its bytes followed by one zero byte.
    #[must_use]
    pub fn from_bytes31(bytes: [u8; 31]) -> Self {
        let mut padded = [0u8; 32];
        for (slot, byte) in padded.iter_mut().zip(bytes) {
            *slot = byte;
        }
        Self(padded)
    }
}

/// `N` bytes from exactly `2 * N` hex digits of either case.
fn decode_hex<const N: usize>(digits: &str) -> Result<[u8; N], IdError> {
    let digits = digits.as_bytes();
    if digits.len() != 2 * N {
        return Err(IdError::WrongLength { expected: 2 * N });
    }
    let mut bytes = [0u8; N];
    let (pairs, _) = digits.as_chunks::<2>();
    for (byte, pair) in bytes.iter_mut().zip(pairs) {
        let mut value = 0u8;
        for &digit in pair {
            let nibble = char::from(digit).to_digit(16).ok_or(IdError::BadHex)?;
            value = (value << 4) | u8::try_from(nibble).map_err(|_| IdError::BadHex)?;
        }
        *byte = value;
    }
    Ok(bytes)
}

/// An outcome token id: a uint256 with its own decimal parse and display (A §4). Real ids have
/// about 75 to 77 digits; any canonical decimal up to 2^256 - 1 parses.
///
/// The text form is canonical: digits only, no sign, no spaces, and no leading zero except for
/// `0` itself, so one token has one text form. Ordered numerically.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TokenId([u8; 32]);

impl TokenId {
    /// The token id of a big-endian uint256.
    #[must_use]
    pub const fn from_be_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The big-endian uint256.
    #[must_use]
    pub const fn as_be_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The digits of 2^256 - 1.
const U256_MAX_DIGITS: usize = 78;

impl FromStr for TokenId {
    type Err = IdError;

    fn from_str(text: &str) -> Result<Self, IdError> {
        let digits = text.as_bytes();
        let canonical = !digits.is_empty()
            && digits.iter().all(u8::is_ascii_digit)
            && (digits.len() == 1 || digits.first() != Some(&b'0'));
        if !canonical {
            return Err(IdError::BadDecimal);
        }
        if digits.len() > U256_MAX_DIGITS {
            return Err(IdError::TooLarge);
        }
        let mut value = [0u8; 32];
        for digit in digits {
            // value = value * 10 + digit, byte by byte from the least significant end.
            let mut carry = u16::from(digit - b'0');
            for byte in value.iter_mut().rev() {
                let next = u16::from(*byte) * 10 + carry;
                *byte = next.to_be_bytes()[1];
                carry = next >> 8;
            }
            if carry != 0 {
                return Err(IdError::TooLarge);
            }
        }
        Ok(Self(value))
    }
}

impl fmt::Display for TokenId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut value = self.0;
        let mut digits = [0u8; U256_MAX_DIGITS];
        let mut start = U256_MAX_DIGITS;
        // Repeated division by 10 yields the digits from the least significant one.
        loop {
            let mut remainder = 0u16;
            for byte in &mut value {
                let current = (remainder << 8) | u16::from(*byte);
                *byte = (current / 10).to_be_bytes()[1];
                remainder = current % 10;
            }
            start -= 1;
            if let Some(slot) = digits.get_mut(start) {
                *slot = b'0' + remainder.to_be_bytes()[1];
            }
            if value == [0; 32] || start == 0 {
                break;
            }
        }
        let text = digits.get(start..).unwrap_or_default();
        f.write_str(std::str::from_utf8(text).map_err(|_| fmt::Error)?)
    }
}

serde_as_text!(TokenId);

/// The public id of an API key: the `key_id` part of `pzk_<key_id>_<secret>` (A §8.3). Ten bytes,
/// written as 16 lowercase RFC 4648 base32 characters (`a-z`, `2-7`, no padding).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ApiKeyId([u8; 10]);

/// The RFC 4648 base32 alphabet, lowercase.
const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

impl ApiKeyId {
    /// The key id of these bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 10]) -> Self {
        Self(bytes)
    }

    /// The bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 10] {
        &self.0
    }
}

impl fmt::Display for ApiKeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bits = self
            .0
            .iter()
            .fold(0u128, |acc, &byte| (acc << 8) | u128::from(byte));
        (0..16).rev().try_for_each(|i| {
            let index = usize::try_from((bits >> (5 * i)) & 0x1f).map_err(|_| fmt::Error)?;
            f.write_char(char::from(*BASE32.get(index).ok_or(fmt::Error)?))
        })
    }
}

impl FromStr for ApiKeyId {
    type Err = IdError;

    /// Uppercase is accepted and normalised.
    fn from_str(text: &str) -> Result<Self, IdError> {
        if text.len() != 16 {
            return Err(IdError::WrongLength { expected: 16 });
        }
        let mut bits = 0u128;
        for symbol in text.bytes() {
            let lower = symbol.to_ascii_lowercase();
            let value = BASE32
                .iter()
                .position(|&s| s == lower)
                .ok_or(IdError::BadBase32)?;
            bits = (bits << 5) | u128::try_from(value).map_err(|_| IdError::BadBase32)?;
        }
        let mut bytes = [0u8; 10];
        for (byte, wide) in bytes.iter_mut().zip(&bits.to_be_bytes()[6..]) {
            *byte = *wide;
        }
        Ok(Self(bytes))
    }
}

/// A Polygon block number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BlockNumber(u64);

impl BlockNumber {
    /// Block `number`.
    #[must_use]
    pub const fn new(number: u64) -> Self {
        Self(number)
    }

    /// The number.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Commit order: assigned by the writer to every event and alert transition inside its transaction,
/// strictly increasing across lanes (A §7.6, §10.1). Pull and SSE cursors encode it.
///
/// Never negative: [`Seq::ZERO`] sorts before every assigned value and is the cursor that starts at
/// the beginning.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(into = "i64", try_from = "i64")]
pub struct Seq(i64);

impl Seq {
    /// Before everything.
    pub const ZERO: Self = Self(0);

    /// Sequence number `value`, or `None` when it is negative.
    #[must_use]
    pub const fn new(value: i64) -> Option<Self> {
        if value < 0 { None } else { Some(Self(value)) }
    }

    /// The number, as SQLite stores it.
    #[must_use]
    pub const fn get(self) -> i64 {
        self.0
    }

    /// The next number, or `None` at `i64::MAX`.
    #[must_use]
    pub const fn checked_next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(next) => Some(Self(next)),
            None => None,
        }
    }
}

impl From<Seq> for i64 {
    fn from(seq: Seq) -> Self {
        seq.0
    }
}

impl TryFrom<i64> for Seq {
    type Error = &'static str;

    fn try_from(value: i64) -> Result<Self, Self::Error> {
        Self::new(value).ok_or("a seq is never negative")
    }
}

/// A tenant's config revision, bumped by every save of rules, lists, destinations, mutes, schedules
/// or tenant settings; the engine installs a compiled set only if its revision is newer (A §6.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ConfigRevision(u64);

impl ConfigRevision {
    /// Revision `number`.
    #[must_use]
    pub const fn new(number: u64) -> Self {
        Self(number)
    }

    /// The number.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// The next revision, or `None` at `u64::MAX`.
    #[must_use]
    pub const fn checked_next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(next) => Some(Self(next)),
            None => None,
        }
    }
}

/// Declares a counter that starts at one.
macro_rules! counter_from_one {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(NonZeroU32);

        impl $name {
            /// The first one.
            pub const FIRST: Self = Self(NonZeroU32::MIN);

            /// Number `number`, or `None` for zero.
            #[must_use]
            pub const fn new(number: u32) -> Option<Self> {
                match NonZeroU32::new(number) {
                    Some(number) => Some(Self(number)),
                    None => None,
                }
            }

            /// The number.
            #[must_use]
            pub const fn get(self) -> u32 {
                self.0.get()
            }

            /// The next one, or `None` at `u32::MAX`.
            #[must_use]
            pub const fn checked_next(self) -> Option<Self> {
                match self.0.checked_add(1) {
                    Some(next) => Some(Self(next)),
                    None => None,
                }
            }
        }
    };
}

counter_from_one! {
    /// The number of an immutable rule version within its rule (1, 2, ...). Alerts store
    /// `(rule_id, rule_version)` (A §6.6).
    RuleVersion
}

counter_from_one! {
    /// A rule's state generation: kept when only routes, name, severity or format change, new when
    /// trigger, where or frequency change; rule state is loaded only for the active generation (A
    /// §6.6).
    StateGeneration
}

/// The exchange generation a fact comes from (A §3.3): CTF and NegRisk exchanges are `CtfV1`,
/// ExchangeV3 and the PositionManager are `PmV2`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProtocolVersion {
    /// The CTF Exchange and NegRisk CTF Exchange generation.
    CtfV1,
    /// The ExchangeV3 and PositionManager generation.
    PmV2,
}
