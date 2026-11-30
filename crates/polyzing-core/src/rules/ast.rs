//! The rule language's types (A §6.1): rules, lists and mutes as the API and the store carry
//! them.
//!
//! Stub: U07 fills them as serde types with unknown fields rejected everywhere. Frozen by
//! U00b2: the names below, `RuleStatus`'s variants (BUILD-PLAN 0.1), and the mute subject,
//! target and `spare_at` (`MuteSubject`, `MuteTarget`, `MuteBody`).

use crate::clock::UtcMillis;
use crate::event::envelope::SourceKind;
use crate::event::kinds::Tag;
use crate::ids::{ConditionId, DestinationId, RuleId, SourceId, Wallet};
use crate::money::Usdc;
use crate::severity::Severity;

/// A rule document, `polyzing.rule/v1`: name, enabled, labels, trigger, where, frequency,
/// severity, on_unknown, expires_at and routes (A §6.1). Each saved version stores one,
/// immutably. Fields: U07.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleBody {}

/// The indexable part of a rule: the trigger kind, its subjects and the kind's parameters
/// (A §6.1). Fields: U07.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trigger {}

/// A subject selector: explicit ids, a list, or `"any"`. Representation: U07.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subjects {}

/// A `where` tree of `all`, `any`, `not` and `{field, op, value}` leaves over the trigger's
/// field catalog, evaluated in three-valued logic. Representation: U07.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Condition {}

/// When a matching rule fires: `every_time`, `once` or `cooldown` with `group_by`, plus
/// `max_fires` and `max_age`; detector triggers add `clear_after` and `clear_ratio`. Fields: U07.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frequency {}

/// How a rule's alerts get their severity: a fixed level, `from_event`, or a default with
/// up to 5 tiers where the first matching tier wins. Representation: U07.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeveritySpec {}

/// One route of a rule: destination, `min_severity`, delivery (immediate or digest), quiet,
/// `silent_below`, `notify_clear`, mention and format (A §6.1). No throttle. Fields: U07.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {}

/// A rule label (at most 10 per rule); mutes and filters select rules by it.
/// Representation: U07.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Label {}

/// A list as created and renamed through `/v1/lists`: name and kind (wallets, markets, tokens
/// or tags). Fields: U07.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListBody {}

/// One list member, a wallet, market, token or tag, with an optional label.
/// Representation: U07.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListMember {}

/// A rule's status (A §6.1, §6.3). Variants frozen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RuleStatus {
    /// Evaluated; passing fires create alerts.
    Active,
    /// Not evaluated. Stopping a rule everywhere is pause, never a mute.
    Paused,
    /// Evaluated without firing: matches are recorded as `shadow` suppressions, counted before
    /// frequency limits (A §6.3).
    Shadow,
    /// Not evaluated because the tenant's plan no longer allows it; kept, never deleted (A §11).
    Suspended,
}

/// What a mute applies to (A §6.1). Variants frozen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MuteSubject {
    /// Alerts whose fact involves this wallet.
    Wallet(Wallet),
    /// Alerts on this market.
    Market(ConditionId),
    /// Alerts of this rule. "Snooze rule" is a rule mute targeting `Human` with an expiry.
    Rule(RuleId),
    /// Alerts on markets carrying this tag.
    Tag(Tag),
    /// Alerts of rules carrying this label.
    Label(Label),
    /// Alerts on events from this one connector source.
    Source(SourceId),
    /// Alerts on events from every source of this kind, such as all chain facts.
    SourceKind(SourceKind),
    /// Alerts whose notional is below this amount.
    BelowUsd(Usdc),
}

/// Which routes a mute silences (A §6.1). Variants frozen. There is no "everywhere": a mute is
/// a route outcome, so Machine routes, SSE and pull keep receiving.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MuteTarget {
    /// Every route to a Human-class destination.
    Human,
    /// The routes to this one destination.
    Destination(DestinationId),
}

/// A mute as created through `/v1/mutes`, a one-click mute or a Discord button. It never stops
/// a fire: a covered route below `spare_at` gets `RouteOutcome::Muted` (A §7.1). Fields frozen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MuteBody {
    /// What it applies to.
    pub subject: MuteSubject,
    /// Which routes it silences.
    pub target: MuteTarget,
    /// Alerts at or above this severity still deliver. The API defaults it to the tenant's
    /// quiet `bypass_at`, critical.
    pub spare_at: Severity,
    /// When it stops applying; `None` is forever.
    pub expires_at: Option<UtcMillis>,
}
