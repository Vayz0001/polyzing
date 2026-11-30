//! Identifiers.
//!
//! Stub: U01 fills this module: prefixed public forms, UUIDv7 constructors for user objects,
//! `fact_id::<T>(natural_key)` (UUIDv8 from the SHA-256 of a natural key), the hex forms of
//! chain ids with uppercase normalised, `TokenId`'s own 256-bit decimal form, and the
//! counters. The type names are frozen by U00b2; representations and methods are U01's.

/// A tenant, the owner of every user row (A §11). UUIDv7.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TenantId {}

/// A user of a tenant. UUIDv7.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UserId {}

/// A connector or system event, assigned at acceptance. UUIDv7, public form `evt_...`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EventId {}

/// An alert. UUIDv8 of its natural key `(tenant, rule, fact_key)`, so a replay reproduces it (A
/// §3.7). Public form `alr_...`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AlertId {}

/// An alert transition. UUIDv8 of `(alert_id, n)` (A §3.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransitionId {}

/// A delivery row. UUIDv8 of `(transition_id, destination_id)` (A §3.7); it is the `webhook-id`
/// header, so a receiver sees the same id on every retry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryId {}

/// A rule. UUIDv7, public form `rul_...`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RuleId {}

/// A destination. UUIDv7, public form `dst_...`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DestinationId {}

/// A connector source. UUIDv7, public form `src_...`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SourceId {}

/// The public id of an API key: the `key_id` part of `pzk_<key_id>_<secret>` (A §8.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ApiKeyId {}

/// A list of wallets, markets, tokens or tags. UUIDv7, public form `lst_...`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ListId {}

/// A mute. UUIDv7, public form `mut_...`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MuteId {}

/// A quiet-hours schedule. UUIDv7, public form `sch_...`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScheduleId {}

/// A digest window of one destination. UUIDv8 of its natural key, so closing it twice inserts one
/// delivery row (A §7.7). Public form `dig_...`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DigestId {}

/// A Polygon address (20 bytes), lowercase hex in its text form.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Wallet {}

/// A transaction hash (32 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TxHash {}

/// A block hash (32 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlockHash {}

/// An outcome token id: a uint256 with its own decimal parse and display, 75 to 77 digits (A §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TokenId {}

/// A market condition id (32 bytes); a V2 `bytes31` id is right-padded with zeros (A §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConditionId {}

/// A Polygon block number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlockNumber {}

/// Commit order: assigned by the writer to every event and alert transition inside its transaction,
/// strictly increasing across lanes (A §7.6, §10.1). Pull and SSE cursors encode it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Seq {}

/// A tenant's config revision, bumped by every save of rules, lists, destinations, mutes, schedules
/// or tenant settings; the engine installs a compiled set only if its revision is newer (A §6.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConfigRevision {}

/// The number of an immutable rule version within its rule (1, 2, ...). Alerts store `(rule_id,
/// rule_version)` (A §6.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RuleVersion {}

/// A rule's state generation: kept when only routes, name, severity or format change, new when
/// trigger, where or frequency change; rule state is loaded only for the active generation (A
/// §6.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StateGeneration {}

/// The exchange generation a fact comes from (A §3.3): CTF and NegRisk exchanges are `CtfV1`,
/// ExchangeV3 and the PositionManager are `PmV2`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProtocolVersion {
    /// The CTF Exchange and NegRisk CTF Exchange generation.
    CtfV1,
    /// The ExchangeV3 and PositionManager generation.
    PmV2,
}
