//! Rules, rule state, lists, destinations, mutes, schedules and tenant settings: the tenant
//! config rules compile from (A §6.3, §6.6, §7, §10.2).
//!
//! Every save here bumps the tenant's config revision in the same transaction and returns the new
//! revision. Saving a rule compiles it again inside its transaction against what a concurrent
//! write can change after the API compiled it: the tenant's destinations, lists and
//! `auto_route` destinations, and the plan limits. A body that no longer compiles there is
//! `StoreError::Limit` when a limit refused it and `StoreError::Conflict` otherwise; the API
//! reports pointer errors from its own compile first. `commit_batch` writes rule state,
//! suppressions and counters through the backend's transaction functions for
//! [`RuleStateWrite`], [`NewSuppression`] and [`RuleCountersIncrement`].

use std::future::Future;
use std::num::NonZeroU32;
use std::time::Duration;

use polyzing_core::clock::UtcMillis;
use polyzing_core::destination::{DestinationClass, DestinationKind, DestinationStatus};
use polyzing_core::entitlements::Limits;
use polyzing_core::event::fact::FactKey;
use polyzing_core::ids::{
    ConfigRevision, DestinationId, ListId, MuteId, RuleId, RuleVersion, ScheduleId,
    StateGeneration, TenantId,
};
use polyzing_core::rules::ast::{
    BoundedText, ListBody, ListMember, MentionId, MuteBody, RouteFormat, RuleBody, RuleStatus,
};
use polyzing_core::rules::firing::{GroupState, StateKey, Suppression};
use polyzing_core::schedule::QuietSchedule;
use serde::{Deserialize, Serialize};

use crate::auth::AuditActor;
use crate::error::{StoreError, StoreResult};

/// Why a rule or destination has its status, such as a plan downgrade: 1 to 200 characters.
pub type StatusReason = BoundedText<200>;
/// What a destination is called: 1 to 100 characters.
pub type DestinationName = BoundedText<100>;
/// What a quiet-hours schedule is called: 1 to 100 characters.
pub type ScheduleName = BoundedText<100>;

/// The most suppressions kept per rule; older ones are dropped as new ones arrive (A §7.8).
pub const SUPPRESSIONS_PER_RULE: usize = 1_000;

/// A saved rule version: rule id, version, state generation and the new config revision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedRule {
    /// The rule.
    pub rule: RuleId,
    /// The version just saved.
    pub version: RuleVersion,
    /// Its state generation: the previous version's when only routes, name, labels, severity
    /// or format changed, a new one otherwise (A §6.6).
    pub generation: StateGeneration,
    /// The tenant's config revision after the save.
    pub revision: ConfigRevision,
}

/// A rule: status and reason, built-in flag, current version and its body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredRule {
    /// The rule.
    pub id: RuleId,
    /// Whether it is evaluated and fires.
    pub status: RuleStatus,
    /// Why it has that status, when someone said.
    pub status_reason: Option<StatusReason>,
    /// The tenant's built-in system rule, which cannot be deleted (A §7.3).
    pub built_in: bool,
    /// The version in effect.
    pub current: StoredRuleVersion,
    /// When the rule was created.
    pub created_at: UtcMillis,
}

/// One immutable rule version: body, state generation, save time and first activation time
/// (A §6.3, §6.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredRuleVersion {
    /// The version number.
    pub version: RuleVersion,
    /// The state generation its frequency state belongs to.
    pub generation: StateGeneration,
    /// The body as saved, with absent `routes` filled from the `auto_route` destinations.
    pub body: RuleBody,
    /// When it was saved.
    pub saved_at: UtcMillis,
    /// When the engine first ran it; chain facts older than this are recorded, not delivered
    /// (A §3.3).
    pub activated_at: Option<UtcMillis>,
}

/// A status change of a rule, with its reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleStatusChange {
    /// The new status.
    pub status: RuleStatus,
    /// Why, such as a plan downgrade suspending the rule.
    pub reason: Option<StatusReason>,
}

/// What a save expects a rule to be when it runs: the version and status the caller read. A
/// Promote keeps the version and changes only the status, so both are compared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExpectedRule {
    /// The rule's current version.
    pub version: RuleVersion,
    /// The rule's status.
    pub status: RuleStatus,
}

/// A status change made only while the rule is still as the caller read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardedStatus {
    /// The rule as the caller read it.
    pub expected: ExpectedRule,
    /// The status to set.
    pub change: RuleStatusChange,
}

/// Everything a tenant's rule set compiles from, read in one transaction at one config
/// revision: active and shadow rules at their current versions, lists with members,
/// destinations, mutes with their expiry, schedules and tenant settings (A §6.3 step 2).
/// Mutes are not filtered by time here: route policy compares `expires_at` with the batch
/// time, which U10's `RouteCtx` carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigSnapshot {
    /// The config revision everything below was read at.
    pub revision: ConfigRevision,
    /// The active and shadow rules, oldest first.
    pub rules: Vec<StoredRule>,
    /// Every list, oldest first.
    pub lists: Vec<StoredList>,
    /// Every destination, whatever its status, oldest first.
    pub destinations: Vec<StoredDestination>,
    /// Every mute, expired or not.
    pub mutes: Vec<StoredMute>,
    /// Every schedule, oldest first.
    pub schedules: Vec<StoredSchedule>,
    /// The tenant's settings.
    pub settings: TenantSettings,
}

/// What is stored for one rule-state group besides its key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateEntry {
    /// Its fire count and latest fire.
    pub state: GroupState,
    /// When the state stops mattering, such as the end of a cooldown window; `None` keeps it
    /// while its generation is current, as a `once` or `max_fires` count must be.
    pub expires_at: Option<UtcMillis>,
    /// The group holds an open alert, such as a detector alert not cleared yet: it is never
    /// pruned until a later write says otherwise.
    pub holds_open_alert: bool,
}

/// One stored rule-state group: rule, state generation, group key and its state (A §5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleStateRow {
    /// The rule, generation and group.
    pub key: StateKey,
    /// Its state.
    pub entry: StateEntry,
}

/// What a batch does to one stored rule-state group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateChange {
    /// Replaces the group's state, or adds the group.
    Replace(StateEntry),
    /// Removes the group, such as one the 10,000-groups-per-rule LRU evicts (A §5).
    Remove,
}

/// Staged rule state of one `(rule, state_generation, group)` in a batch, replacing the stored
/// state. A write for a rule deleted meanwhile, or of another tenant, changes nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleStateWrite {
    /// The rule's tenant.
    pub tenant: TenantId,
    /// The rule, generation and group.
    pub key: StateKey,
    /// What happens to it.
    pub change: StateChange,
}

/// A stopped fire in a batch: rule and version, fact key, reason (cooldown, `max_fires`,
/// `max_age`, `Unknown`, shadow) and time (A §6.3 step 5). A suppression of a rule deleted
/// meanwhile, or of another tenant, is not recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewSuppression {
    /// The rule's tenant.
    pub tenant: TenantId,
    /// The rule.
    pub rule: RuleId,
    /// The version that matched.
    pub version: RuleVersion,
    /// The fact it matched.
    pub fact: FactKey,
    /// Why the gate stopped it.
    pub reason: Suppression,
    /// The batch time.
    pub at: UtcMillis,
}

/// A stored suppression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuppressionRow {
    /// The version that matched.
    pub version: RuleVersion,
    /// The fact it matched.
    pub fact: FactKey,
    /// Why the gate stopped it.
    pub reason: Suppression,
    /// The batch time.
    pub at: UtcMillis,
}

/// Additions to one rule's counters for one UTC day: matches, fires, suppressions (A §7.8).
/// Counters of a rule deleted meanwhile, or of another tenant, are not recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleCountersIncrement {
    /// The rule's tenant.
    pub tenant: TenantId,
    /// The rule.
    pub rule: RuleId,
    /// The batch time; the counts go to its UTC day.
    pub at: UtcMillis,
    /// Matches, before frequency limits.
    pub matches: u32,
    /// Fires.
    pub fires: u32,
    /// Stopped fires.
    pub suppressions: u32,
}

/// One rule's counters for one UTC day.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleCounters {
    /// The day's first millisecond, UTC midnight.
    pub day: UtcMillis,
    /// Matches, before frequency limits.
    pub matches: u64,
    /// Fires.
    pub fires: u64,
    /// Stopped fires.
    pub suppressions: u64,
}

/// A list with its members.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredList {
    /// The list.
    pub id: ListId,
    /// Its name and kind.
    pub body: ListBody,
    /// Its members, in the order they were first added.
    pub members: Vec<ListMember>,
    /// When it was created.
    pub created_at: UtcMillis,
}

/// A destination config sealed by the caller with `SecretCipher`, and what it sends to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedConfig {
    /// The whole kind config, secrets included, sealed: stored as `config_enc`.
    pub sealed: Vec<u8>,
    /// What the destination sends to, without secrets: a webhook's URL, a Discord webhook's id,
    /// a bot channel's guild and channel. The store keeps only its SHA-256, and bumps
    /// `config_generation` when it changes (A §7.1).
    pub target: String,
}

/// The most role ids, and the most user ids, a destination allows routes to mention. A mention
/// renders as at most 25 characters (`<@&`, a 20-digit snowflake, `>` and a space), so 25 roles
/// and 25 users fill at most 1,250 of Discord's 2,000 content characters (A §7.4).
pub const MAX_ALLOWED_MENTIONS: usize = 25;

/// The Discord role and user ids routes to a destination may mention (A §6.1, §7.4): at most
/// [`MAX_ALLOWED_MENTIONS`] of each, sorted, without duplicates. Stored as
/// `{"roles": [...], "users": [...]}` and checked again when read.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "MentionLists")]
pub struct AllowedMentions {
    roles: Vec<MentionId>,
    users: Vec<MentionId>,
}

/// More than [`MAX_ALLOWED_MENTIONS`] distinct role or user ids.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a destination allows at most 25 role and 25 user mentions")]
pub struct TooManyMentions;

impl AllowedMentions {
    /// The mentions of `roles` and `users`, each sorted and without duplicates.
    ///
    /// # Errors
    ///
    /// [`TooManyMentions`] when either holds more than [`MAX_ALLOWED_MENTIONS`] distinct ids.
    pub fn new(
        mut roles: Vec<MentionId>,
        mut users: Vec<MentionId>,
    ) -> Result<Self, TooManyMentions> {
        for ids in [&mut roles, &mut users] {
            ids.sort_unstable();
            ids.dedup();
            if ids.len() > MAX_ALLOWED_MENTIONS {
                return Err(TooManyMentions);
            }
        }
        Ok(Self { roles, users })
    }

    /// The role ids.
    #[must_use]
    pub fn roles(&self) -> &[MentionId] {
        &self.roles
    }

    /// The user ids.
    #[must_use]
    pub fn users(&self) -> &[MentionId] {
        &self.users
    }
}

/// The stored form of [`AllowedMentions`], checked by `TryFrom` when read.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MentionLists {
    roles: Vec<MentionId>,
    users: Vec<MentionId>,
}

impl TryFrom<MentionLists> for AllowedMentions {
    type Error = TooManyMentions;

    fn try_from(lists: MentionLists) -> Result<Self, TooManyMentions> {
        Self::new(lists.roles, lists.users)
    }
}

/// A destination to create: id, kind, class, name, `auto_route`, config sealed by the caller with
/// `SecretCipher`, digest cadence, default format, quiet schedule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewDestination {
    /// Its id, minted by the caller (`DestinationId::new(now)`), never taken from a request: the
    /// config is sealed for it before the row exists.
    pub id: DestinationId,
    /// What it sends with.
    pub kind: DestinationKind,
    /// Who reads it.
    pub class: DestinationClass,
    /// What it is called.
    pub name: DestinationName,
    /// Whether a rule saved without `routes` routes to it (A §7.1).
    pub auto_route: bool,
    /// Its config, sealed.
    pub config: SealedConfig,
    /// The ids routes to it may mention.
    pub mentions: AllowedMentions,
    /// Its digest cadence, 5 min to 24 h; `None` is 1 h (A §7.7).
    pub digest_every: Option<Duration>,
    /// The most alerts one digest lists; `None` is 25 (A §7.7).
    pub digest_max_items: Option<NonZeroU32>,
    /// The Human format routes without their own get (A §7.9).
    pub default_format: Option<RouteFormat>,
    /// Its quiet-hours schedule, one of the tenant's; `None` follows the tenant default.
    pub quiet_schedule: Option<ScheduleId>,
}

/// A change to a destination: name, class, `auto_route`, digest cadence, default format, quiet
/// schedule, sealed config. A `None` field is left as it is; `Some(None)` clears it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DestinationPatch {
    /// A new name.
    pub name: Option<DestinationName>,
    /// A new class.
    pub class: Option<DestinationClass>,
    /// A new `auto_route` flag.
    pub auto_route: Option<bool>,
    /// A new sealed config: a new target bumps `config_generation`, the same target with new
    /// secrets (a rotation) does not.
    pub config: Option<SealedConfig>,
    /// New allowed mentions.
    pub mentions: Option<AllowedMentions>,
    /// A new digest cadence.
    pub digest_every: Option<Option<Duration>>,
    /// A new digest size.
    pub digest_max_items: Option<Option<NonZeroU32>>,
    /// A new default format.
    pub default_format: Option<Option<RouteFormat>>,
    /// A new quiet schedule, one of the tenant's.
    pub quiet_schedule: Option<Option<ScheduleId>>,
}

/// A status change of a destination, with its reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DestinationStatusChange {
    /// The new status.
    pub status: DestinationStatus,
    /// Why, such as the permanent failure that disabled it.
    pub reason: Option<StatusReason>,
}

/// A destination, its config still sealed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredDestination {
    /// The destination.
    pub id: DestinationId,
    /// What it sends with.
    pub kind: DestinationKind,
    /// Who reads it.
    pub class: DestinationClass,
    /// What it is called.
    pub name: DestinationName,
    /// Whether a rule saved without `routes` routes to it.
    pub auto_route: bool,
    /// Its config, sealed (`config_enc`).
    pub config_enc: Vec<u8>,
    /// 1 at creation, bumped each time its target changes. Delivery rows keep the value they
    /// were committed with; a different one at send skips them (A §7.1).
    pub config_generation: u64,
    /// Whether it receives deliveries.
    pub status: DestinationStatus,
    /// Why it has that status, when someone said.
    pub status_reason: Option<StatusReason>,
    /// The ids routes to it may mention.
    pub mentions: AllowedMentions,
    /// Its digest cadence; `None` is 1 h.
    pub digest_every: Option<Duration>,
    /// The most alerts one digest lists; `None` is 25.
    pub digest_max_items: Option<NonZeroU32>,
    /// The Human format routes without their own get.
    pub default_format: Option<RouteFormat>,
    /// Its quiet-hours schedule; `None` follows the tenant default.
    pub quiet_schedule: Option<ScheduleId>,
    /// When it was created.
    pub created_at: UtcMillis,
}

/// A destination that needs a delivery actor: tenant, id and kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveDestination {
    /// Its tenant.
    pub tenant: TenantId,
    /// The destination.
    pub id: DestinationId,
    /// What it sends with.
    pub kind: DestinationKind,
}

/// A stored mute: id, body, creation time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredMute {
    /// The mute.
    pub id: MuteId,
    /// Its subject, target, `spare_at` and expiry.
    pub body: MuteBody,
    /// When it was created.
    pub created_at: UtcMillis,
}

/// A schedule to create or replace: name and `QuietSchedule`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewSchedule {
    /// What it is called.
    pub name: ScheduleName,
    /// Its zone, days, behaviour and `bypass_at`.
    pub schedule: QuietSchedule,
}

/// A stored schedule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredSchedule {
    /// The schedule.
    pub id: ScheduleId,
    /// What it is called.
    pub name: ScheduleName,
    /// Its zone, days, behaviour and `bypass_at`.
    pub schedule: QuietSchedule,
    /// When it was created.
    pub created_at: UtcMillis,
}

/// A tenant's settings: ops destination and default quiet schedule (A §8.1).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TenantSettings {
    /// Where system alerts go besides the inbox banner (A §7.3).
    pub ops_destination: Option<DestinationId>,
    /// The quiet hours of destinations without their own (A §7.7).
    pub default_quiet_schedule: Option<ScheduleId>,
}

/// A change to a tenant's settings. A `None` field is left as it is; `Some(None)` clears it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TenantSettingsPatch {
    /// A new ops destination, one of the tenant's.
    pub ops_destination: Option<Option<DestinationId>>,
    /// A new default quiet schedule, one of the tenant's.
    pub default_quiet_schedule: Option<Option<ScheduleId>>,
}

/// Rules and their immutable versions.
pub trait RuleStore: Send + Sync {
    /// Creates a rule with version 1 and state generation 1, checking `Limits::rules` and
    /// `Limits::any_rules` in the same transaction. Absent `routes` are filled from the
    /// tenant's `auto_route` destinations and stored that way (A §6.3 step 1).
    /// `StoreError::Limit` when a plan limit refuses it (including
    /// `Limits::detectors_per_token` and `Limits::book_tokens` for detector rules), and
    /// `StoreError::Conflict` when it no longer compiles against the tenant's config.
    fn create_rule(
        &self,
        tenant: TenantId,
        body: &RuleBody,
        status: RuleStatus,
        limits: &Limits,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<SavedRule>> + Send;

    /// Saves `body` as the rule's next immutable version. The state generation is kept when only
    /// routes, name, severity or format changed and is new otherwise (A §6.6), decided inside
    /// the transaction against the current version. Routes, limits and errors as for
    /// [`create_rule`](Self::create_rule); changing only a detector's threshold on its existing
    /// detector key is free.
    fn save_rule(
        &self,
        tenant: TenantId,
        rule: RuleId,
        body: &RuleBody,
        limits: &Limits,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<SavedRule>> + Send;

    /// Changes a rule's status. Promoting a shadow rule keeps its version (A §6.8).
    fn set_rule_status(
        &self,
        tenant: TenantId,
        rule: RuleId,
        change: &RuleStatusChange,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<ConfigRevision>> + Send;

    /// Saves `body` as the rule's next version and sets its status to `status.change` in one
    /// transaction, only while the rule's current version and status are `status.expected`:
    /// `StoreError::Conflict` when they differ, for the built-in system rule, and for a rule the
    /// plan suspended, whatever `status.expected` says; nothing is applied then. Routes, limits
    /// and the other errors as for [`save_rule`](Self::save_rule). The editor's "Save as
    /// shadow" saves through this, so a Promote cannot land between the body and the status
    /// (A §6.8).
    ///
    /// It compares the current version and status, not their history: a status changed and
    /// changed back since the caller read the rule, such as a Promote and then a return to
    /// shadow, is not detected.
    ///
    /// A backend without it answers `StoreError::Backend` and changes nothing.
    fn save_rule_as(
        &self,
        _tenant: TenantId,
        _rule: RuleId,
        _body: &RuleBody,
        _status: &GuardedStatus,
        _limits: &Limits,
        _now: UtcMillis,
    ) -> impl Future<Output = StoreResult<SavedRule>> + Send {
        std::future::ready(Err(StoreError::Backend(
            "this store cannot save a rule and its status together".into(),
        )))
    }

    /// Deletes a rule; `StoreError::Conflict` for the built-in system rule.
    fn delete_rule(
        &self,
        tenant: TenantId,
        rule: RuleId,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<ConfigRevision>> + Send;

    /// One rule of the tenant.
    fn rule(
        &self,
        tenant: TenantId,
        rule: RuleId,
    ) -> impl Future<Output = StoreResult<Option<StoredRule>>> + Send;

    /// The tenant's rules.
    fn rules(&self, tenant: TenantId) -> impl Future<Output = StoreResult<Vec<StoredRule>>> + Send;

    /// Every version of a rule, oldest first.
    fn rule_versions(
        &self,
        tenant: TenantId,
        rule: RuleId,
    ) -> impl Future<Output = StoreResult<Vec<StoredRuleVersion>>> + Send;

    /// One version of a rule; delivery rendering reads the version an alert was made with.
    fn rule_version(
        &self,
        tenant: TenantId,
        rule: RuleId,
        version: RuleVersion,
    ) -> impl Future<Output = StoreResult<Option<StoredRuleVersion>>> + Send;

    /// The tenant's built-in system rule, created if missing: every `system` event at `warn` or
    /// above becomes an alert routed to the ops destination (A §7.3). It cannot be deleted.
    fn ensure_system_rule(
        &self,
        tenant: TenantId,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<RuleId>> + Send;

    /// Sets `activated_at` to `at` on each version that has none (A §6.3 step 3). Chain facts
    /// older than a version's first activation are recorded, not delivered (A §3.3).
    fn record_activation(
        &self,
        tenant: TenantId,
        versions: &[(RuleId, RuleVersion)],
        at: UtcMillis,
    ) -> impl Future<Output = StoreResult<()>> + Send;

    /// Everything the tenant's rule set compiles from, at one config revision.
    fn snapshot(
        &self,
        tenant: TenantId,
    ) -> impl Future<Output = StoreResult<ConfigSnapshot>> + Send;
}

/// Rule state, counters and suppressions.
pub trait RuleStateStore: Send + Sync {
    /// The stored state of each `(rule, generation)`, never of an older generation (A §6.6).
    /// The engine loads it when it activates a compiled set.
    fn load_rule_state(
        &self,
        tenant: TenantId,
        rules: &[(RuleId, StateGeneration)],
    ) -> impl Future<Output = StoreResult<Vec<RuleStateRow>>> + Send;

    /// Deletes, across tenants, the state groups expired at `now` that hold no open alert, and
    /// counts them: those past their `expires_at`, and those of a generation older than their
    /// rule's current version's. Runs in small writer jobs, so it never holds the writer long.
    fn prune_rule_state(&self, now: UtcMillis) -> impl Future<Output = StoreResult<u64>> + Send;

    /// A rule's counters for the UTC days that overlap `[from, to)` ("why so quiet?", A §7.8).
    fn rule_counters(
        &self,
        tenant: TenantId,
        rule: RuleId,
        from: UtcMillis,
        to: UtcMillis,
    ) -> impl Future<Output = StoreResult<Vec<RuleCounters>>> + Send;

    /// A rule's latest suppressions, newest first, at most `limit` (at most 1,000 are kept per
    /// rule, for 7 days).
    fn suppressions(
        &self,
        tenant: TenantId,
        rule: RuleId,
        limit: NonZeroU32,
    ) -> impl Future<Output = StoreResult<Vec<SuppressionRow>>> + Send;

    /// The rule's suppressions of `fact`, the recorded decision that explain returns (A §6.8,
    /// U48).
    fn suppressions_for_fact(
        &self,
        tenant: TenantId,
        rule: RuleId,
        fact: &FactKey,
    ) -> impl Future<Output = StoreResult<Vec<SuppressionRow>>> + Send;
}

/// Lists of wallets, markets, tokens or tags.
pub trait ListStore: Send + Sync {
    /// Creates an empty list.
    fn create_list(
        &self,
        tenant: TenantId,
        list: &ListBody,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<(ListId, ConfigRevision)>> + Send;

    /// Renames a list; its kind never changes.
    fn update_list(
        &self,
        tenant: TenantId,
        id: ListId,
        list: &ListBody,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<ConfigRevision>> + Send;

    /// Deletes a list; `StoreError::Conflict` while a rule references it.
    fn delete_list(
        &self,
        tenant: TenantId,
        id: ListId,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<ConfigRevision>> + Send;

    /// One list with its members.
    fn list(
        &self,
        tenant: TenantId,
        id: ListId,
    ) -> impl Future<Output = StoreResult<Option<StoredList>>> + Send;

    /// The tenant's lists with their members.
    fn lists(&self, tenant: TenantId) -> impl Future<Output = StoreResult<Vec<StoredList>>> + Send;

    /// Adds members; members already present keep their place and take the new label. Checks
    /// `Limits::wallets` and `Limits::markets` in the same transaction.
    fn add_members(
        &self,
        tenant: TenantId,
        id: ListId,
        members: &[ListMember],
        limits: &Limits,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<ConfigRevision>> + Send;

    /// Removes members; absent ones are ignored.
    fn remove_members(
        &self,
        tenant: TenantId,
        id: ListId,
        members: &[ListMember],
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<ConfigRevision>> + Send;
}

/// Destinations (A §7, §10.2).
///
/// Every mutation here takes an [`AuditActor`] and appends its own audit entry, targeting the
/// destination, in the transaction that makes the change, as `UserStore` describes: a failed
/// entry rolls the change back, and a failed call writes none. An entry holds ids and the action
/// only, never a config, target or secret.
pub trait DestinationStore: Send + Sync {
    /// Creates the destination `destination.id` with `config_generation` 1, checking
    /// `Limits::destinations` and `Limits::destination_kinds` in the same transaction, and returns
    /// that id with the new revision. `StoreError::Conflict` when a destination of any tenant
    /// already has the id; nothing is written then. Audited as [`DestinationCreated`].
    ///
    /// [`DestinationCreated`]: crate::auth::AuditAction::DestinationCreated
    fn create_destination(
        &self,
        tenant: TenantId,
        destination: &NewDestination,
        limits: &Limits,
        actor: AuditActor,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<(DestinationId, ConfigRevision)>> + Send;

    /// Changes a destination. `config_generation` is bumped when the target changes (a new URL or
    /// channel), not on a rename or a secret rotation (A §7.1). Returns the new revision and the
    /// destination as the write left it, read in the same transaction: its status and reason
    /// as they stand, whoever set them, and the `config_generation` the write decided. Audited
    /// as [`DestinationChanged`]; a config with a new secret goes through
    /// [`rotate_destination_secret`](Self::rotate_destination_secret) instead.
    ///
    /// [`DestinationChanged`]: crate::auth::AuditAction::DestinationChanged
    fn update_destination(
        &self,
        tenant: TenantId,
        id: DestinationId,
        patch: &DestinationPatch,
        actor: AuditActor,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<(ConfigRevision, StoredDestination)>> + Send;

    /// Changes a destination as [`update_destination`](Self::update_destination) does, where
    /// `patch.config` is a config sealed with a new secret, such as a webhook's rotated signing
    /// secret. Audited as [`DestinationSecretRotated`] and, in the same transaction, as
    /// [`DestinationChanged`] too when the patch changes anything else: another field, or the
    /// target. A patch without a config has no secret to rotate and is `StoreError::Conflict`;
    /// nothing is written then.
    ///
    /// [`DestinationSecretRotated`]: crate::auth::AuditAction::DestinationSecretRotated
    /// [`DestinationChanged`]: crate::auth::AuditAction::DestinationChanged
    fn rotate_destination_secret(
        &self,
        tenant: TenantId,
        id: DestinationId,
        patch: &DestinationPatch,
        actor: AuditActor,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<(ConfigRevision, StoredDestination)>> + Send;

    /// Changes a destination's status: its owner pausing it, or an actor disabling it after
    /// permanent failures (A §7.3). Audited as [`DestinationStatusChanged`], without the reason.
    ///
    /// [`DestinationStatusChanged`]: crate::auth::AuditAction::DestinationStatusChanged
    fn set_destination_status(
        &self,
        tenant: TenantId,
        id: DestinationId,
        change: &DestinationStatusChange,
        actor: AuditActor,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<ConfigRevision>> + Send;

    /// Deletes a destination. Its committed delivery rows stay for the delivery log. Audited as
    /// [`DestinationDeleted`].
    ///
    /// [`DestinationDeleted`]: crate::auth::AuditAction::DestinationDeleted
    fn delete_destination(
        &self,
        tenant: TenantId,
        id: DestinationId,
        actor: AuditActor,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<ConfigRevision>> + Send;

    /// One destination of the tenant.
    fn destination(
        &self,
        tenant: TenantId,
        id: DestinationId,
    ) -> impl Future<Output = StoreResult<Option<StoredDestination>>> + Send;

    /// The tenant's destinations.
    fn destinations(
        &self,
        tenant: TenantId,
    ) -> impl Future<Output = StoreResult<Vec<StoredDestination>>> + Send;

    /// Every active destination of every active tenant, for starting delivery actors.
    fn active_destinations(
        &self,
    ) -> impl Future<Output = StoreResult<Vec<ActiveDestination>>> + Send;
}

/// Mutes (A §6.1).
pub trait MuteStore: Send + Sync {
    /// Creates a mute.
    fn create_mute(
        &self,
        tenant: TenantId,
        mute: &MuteBody,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<(MuteId, ConfigRevision)>> + Send;

    /// Deletes a mute.
    fn delete_mute(
        &self,
        tenant: TenantId,
        id: MuteId,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<ConfigRevision>> + Send;

    /// The tenant's mutes that have not expired at `now`.
    fn mutes(
        &self,
        tenant: TenantId,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<Vec<StoredMute>>> + Send;
}

/// Quiet-hours schedules (A §7.7).
pub trait ScheduleStore: Send + Sync {
    /// Creates a schedule.
    fn create_schedule(
        &self,
        tenant: TenantId,
        schedule: &NewSchedule,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<(ScheduleId, ConfigRevision)>> + Send;

    /// Replaces a schedule.
    fn update_schedule(
        &self,
        tenant: TenantId,
        id: ScheduleId,
        schedule: &NewSchedule,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<ConfigRevision>> + Send;

    /// Deletes a schedule; `StoreError::Conflict` while a route, destination or the tenant
    /// default uses it.
    fn delete_schedule(
        &self,
        tenant: TenantId,
        id: ScheduleId,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<ConfigRevision>> + Send;

    /// One schedule of the tenant.
    fn schedule(
        &self,
        tenant: TenantId,
        id: ScheduleId,
    ) -> impl Future<Output = StoreResult<Option<StoredSchedule>>> + Send;

    /// The tenant's schedules.
    fn schedules(
        &self,
        tenant: TenantId,
    ) -> impl Future<Output = StoreResult<Vec<StoredSchedule>>> + Send;
}

/// Tenant settings (`GET/PATCH /v1/tenant`).
pub trait TenantSettingsStore: Send + Sync {
    /// The tenant's settings.
    fn tenant_settings(
        &self,
        tenant: TenantId,
    ) -> impl Future<Output = StoreResult<TenantSettings>> + Send;

    /// Changes the tenant's settings. A destination or schedule of another tenant is
    /// `StoreError::NotFound`.
    fn update_tenant_settings(
        &self,
        tenant: TenantId,
        patch: &TenantSettingsPatch,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<ConfigRevision>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(range: std::ops::Range<u64>) -> Vec<MentionId> {
        range.map(MentionId::new).collect()
    }

    #[test]
    fn a_destination_allows_at_most_25_roles_and_25_users() {
        let full = AllowedMentions::new(ids(1..26), ids(100..125)).unwrap();
        assert_eq!((full.roles().len(), full.users().len()), (25, 25));
        assert_eq!(
            AllowedMentions::new(ids(1..27), Vec::new()),
            Err(TooManyMentions)
        );
        assert_eq!(
            AllowedMentions::new(Vec::new(), ids(1..27)),
            Err(TooManyMentions)
        );
    }

    #[test]
    fn mention_ids_are_kept_sorted_and_once() {
        let mut roles = ids(1..26);
        roles.extend(ids(1..26).into_iter().rev());
        let mentions =
            AllowedMentions::new(roles, vec![MentionId::new(9), MentionId::new(3)]).unwrap();
        assert_eq!(mentions.roles(), ids(1..26).as_slice());
        assert_eq!(mentions.users(), &[MentionId::new(3), MentionId::new(9)]);
    }

    #[test]
    fn stored_mentions_are_checked_when_read() {
        let mentions = AllowedMentions::new(ids(5..7), ids(8..9)).unwrap();
        let json = serde_json::to_string(&mentions).unwrap();
        assert_eq!(json, r#"{"roles":["5","6"],"users":["8"]}"#);
        assert_eq!(
            serde_json::from_str::<AllowedMentions>(&json).unwrap(),
            mentions
        );
        let too_many = serde_json::json!({"roles": ids(1..27), "users": []});
        assert!(serde_json::from_value::<AllowedMentions>(too_many).is_err());
        let unknown = serde_json::json!({"roles": [], "users": [], "channels": []});
        assert!(serde_json::from_value::<AllowedMentions>(unknown).is_err());
    }
}
