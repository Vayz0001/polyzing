//! Rules, rule state, lists, destinations, mutes, schedules and tenant settings: the tenant
//! config rules compile from (A §6.3, §6.6, §7, §10.2).
//!
//! Stub: U12 fills the types and the SQLite implementation, and the transaction functions
//! `commit_batch` calls for rule state, suppressions and counters. Every save here bumps the
//! tenant's config revision in the same transaction and returns the new revision.

use std::future::Future;
use std::num::NonZeroU32;

use polyzing_core::clock::UtcMillis;
use polyzing_core::entitlements::Limits;
use polyzing_core::event::fact::FactKey;
use polyzing_core::ids::{
    ConfigRevision, DestinationId, ListId, MuteId, RuleId, RuleVersion, ScheduleId,
    StateGeneration, TenantId,
};
use polyzing_core::rules::ast::{ListBody, ListMember, MuteBody, RuleBody, RuleStatus};

use crate::error::StoreResult;

/// A saved rule version: rule id, version, state generation and the new config revision.
/// Fields: U12.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedRule {}

/// A rule: status and reason, built-in flag, current version and its body. Fields: U12.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredRule {}

/// One immutable rule version: body, state generation, save time and first activation time
/// (A §6.3, §6.6). Fields: U12.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredRuleVersion {}

/// A status change of a rule, with its reason. Fields: U12.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleStatusChange {}

/// Everything a tenant's rule set compiles from, read in one transaction at one config
/// revision: active and shadow rules at their current versions, lists with members,
/// destinations, mutes with their expiry, schedules and tenant settings (A §6.3 step 2).
/// Mutes are not filtered by time here: route policy compares `expires_at` with the batch
/// time, which U10's `RouteCtx` carries. Fields: U12.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigSnapshot {}

/// One stored rule-state group: rule, state generation, group key and its state (A §5).
/// Fields: U12.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleStateRow {}

/// Staged rule state of one `(rule, state_generation, group)` in a batch, replacing the stored
/// state. Fields: U12.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleStateWrite {}

/// A stopped fire in a batch: rule and version, fact key, reason (cooldown, `max_fires`,
/// `max_age`, `Unknown`, shadow) and time (A §6.3 step 5). Fields: U12.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewSuppression {}

/// A stored suppression. Fields: U12.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuppressionRow {}

/// Additions to one rule's counters for one UTC day: matches, fires, suppressions (A §7.8).
/// Fields: U12.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleCountersIncrement {}

/// One rule's counters for one UTC day. Fields: U12.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleCounters {}

/// A list with its members. Fields: U12.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredList {}

/// A destination to create: kind, class, name, `auto_route`, config sealed by the caller with
/// `SecretCipher`, digest cadence, default format, quiet schedule. Fields: U12.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewDestination {}

/// A change to a destination: name, class, `auto_route`, digest cadence, default format, quiet
/// schedule, sealed config. Fields: U12.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DestinationPatch {}

/// A status change of a destination, with its reason. Fields: U12.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DestinationStatusChange {}

/// A destination, its config still sealed. Fields: U12.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredDestination {}

/// A destination that needs a delivery actor: tenant, id and kind. Fields: U12.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveDestination {}

/// A stored mute: id, body, creation time. Fields: U12.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredMute {}

/// A schedule to create or replace: name and `QuietSchedule`. Fields: U12.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewSchedule {}

/// A stored schedule. Fields: U12.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredSchedule {}

/// A tenant's settings: ops destination and default quiet schedule (A §8.1). Fields: U12.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantSettings {}

/// A change to a tenant's settings. Fields: U12.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TenantSettingsPatch {}

/// Rules and their immutable versions.
pub trait RuleStore: Send + Sync {
    /// Creates a rule with version 1 and state generation 1, checking `Limits::rules` and
    /// `Limits::any_rules` in the same transaction.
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
    /// the transaction against the current version.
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
    /// counts them.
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
pub trait DestinationStore: Send + Sync {
    /// Creates a destination with `config_generation` 1, checking `Limits::destinations` and
    /// `Limits::destination_kinds` in the same transaction.
    fn create_destination(
        &self,
        tenant: TenantId,
        destination: &NewDestination,
        limits: &Limits,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<(DestinationId, ConfigRevision)>> + Send;

    /// Changes a destination. `config_generation` is bumped when the target changes (a new URL or
    /// channel), not on a rename or a secret rotation (A §7.1).
    fn update_destination(
        &self,
        tenant: TenantId,
        id: DestinationId,
        patch: &DestinationPatch,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<ConfigRevision>> + Send;

    /// Changes a destination's status: its owner pausing it, or an actor disabling it after
    /// permanent failures (A §7.3).
    fn set_destination_status(
        &self,
        tenant: TenantId,
        id: DestinationId,
        change: &DestinationStatusChange,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<ConfigRevision>> + Send;

    /// Deletes a destination. Its committed delivery rows stay for the delivery log.
    fn delete_destination(
        &self,
        tenant: TenantId,
        id: DestinationId,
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
