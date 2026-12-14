//! Shared test support for the web's tests (U00b3): a store that refuses every call, the SQLite
//! store with switches for the states tests need, fakes for the seams `AppCtx` reads through, and
//! an `AppCtx` built from them. Units replace pieces with real ones as they need.

use std::future::{Future, ready};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::Router;
use futures_util::future::BoxFuture;
use metrics_exporter_prometheus::PrometheusBuilder;
use polyzing_core::clock::{Clock, SystemClock, UtcMillis};
use polyzing_core::crypto::{PasswordHash, SessionTokenHash};
use polyzing_core::entitlements::{ConfigEntitlements, Limits};
use polyzing_core::event::fact::FactKey;
use polyzing_core::ids::{
    AlertId, ApiKeyId, ConfigRevision, DeliveryId, DestinationId, DigestId, EventId, ListId,
    MuteId, RuleId, RuleVersion, ScheduleId, Seq, SourceId, StateGeneration, TenantId, UserId,
};
use polyzing_core::rules::ast::{ListBody, ListMember, MuteBody, RuleBody, RuleStatus};
use polyzing_core::seams::{
    Activation, EngineControl, EngineUnavailable, IngestBatch, IngestSink, NotConfigured, RuleTest,
    SubmitOutcome,
};
use polyzing_delivery::kinds::{DuplicateKind, KindRegistry};
use polyzing_store::alerts::{
    AlertDetail, AlertFilter, AlertMatch, AlertStore, AlertSummary, FloodAssignment, FloodTrip,
    TransitionRow,
};
use polyzing_store::auth::{
    ApiKeyStore, ApiKeySummary, AuditActor, AuditEntry, AuditLog, KeyUse, NewApiKey, NewSession,
    NewSource, OwnerCredentials, Role, SessionStore, SourcePatch, SourceStore, StoredApiKey,
    StoredAuditEntry, StoredSession, StoredSource, StoredUser, UserStore,
};
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::events::{
    DedupHit, DedupLookup, EventFilter, EventStore, StoredEvent, StoredPublicEvent, StreamTopic,
};
use polyzing_store::outbox::{
    AttemptCommit, ClaimToken, ClaimedDelivery, DeliveryError, DeliveryQueue, DigestClose,
    DigestMember, DueDigest, ExternalId, FailDisposition, LeaseOutcome, SkipReason, SystemNotice,
};
use polyzing_store::rules::{
    ActiveDestination, ConfigSnapshot, DestinationPatch, DestinationStatusChange, DestinationStore,
    GuardedStatus, ListStore, MuteStore, NewDestination, NewSchedule, RuleCounters, RuleStateRow,
    RuleStateStore, RuleStatusChange, RuleStore, SavedRule, ScheduleStore, StoredDestination,
    StoredList, StoredMute, StoredRule, StoredRuleVersion, StoredSchedule, SuppressionRow,
    TenantSettings, TenantSettingsPatch, TenantSettingsStore,
};
use polyzing_store::tenancy::{Tenant, TenantSlug, TenantStatus, TenantStore};
use polyzing_store::usage::{UsageIncrement, UsageRow, UsageStore};
use polyzing_store_sqlite::read_pool::READ_TIME_LIMIT;
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_store_sqlite::writer::WriterOptions;
use polyzing_web::api::reader::{StreamCursor, StreamPage, StreamQuery};
use polyzing_web::ctx::{
    AppCtx, CommittedRead, StorageStatus, StorageView, WebSettings, WriterState,
};
use secrecy::SecretBox;
use tokio::sync::watch;

/// A store whose every operation fails with `StoreError::Closed`.
#[derive(Clone, Copy, Debug, Default)]
pub struct NullStore;

/// Implements the listed trait methods as "the store is closed".
macro_rules! closed {
    ($(fn $name:ident(&self $(, $arg:ty)*) -> $out:ty;)*) => {
        $(
            fn $name(&self $(, _: $arg)*) -> impl Future<Output = StoreResult<$out>> + Send {
                ready(Err(StoreError::Closed))
            }
        )*
    };
}

impl TenantStore for NullStore {
    closed! {
        fn ensure_default_tenant(&self, UtcMillis) -> TenantId;
        fn create_tenant(&self, &TenantSlug, UtcMillis) -> TenantId;
        fn tenant(&self, TenantId) -> Option<Tenant>;
        fn tenants(&self) -> Vec<Tenant>;
        fn config_revision(&self, TenantId) -> ConfigRevision;
    }
}

impl UserStore for NullStore {
    closed! {
        fn create_owner(&self, TenantId, &PasswordHash, AuditActor, UtcMillis) -> UserId;
        fn owner_credentials(&self, TenantId) -> Option<OwnerCredentials>;
        fn set_password(&self, TenantId, UserId, &PasswordHash, AuditActor, UtcMillis) -> u64;
        fn user(&self, TenantId, UserId) -> Option<StoredUser>;
        fn role(&self, TenantId, UserId) -> Option<Role>;
    }
}

impl SessionStore for NullStore {
    closed! {
        fn create_session(&self, TenantId, &NewSession, AuditActor) -> ();
        fn session(&self, &SessionTokenHash, UtcMillis) -> Option<StoredSession>;
        fn touch_session(&self, TenantId, &SessionTokenHash, UtcMillis) -> ();
        fn delete_session(&self, TenantId, &SessionTokenHash, AuditActor, UtcMillis) -> ();
        fn delete_user_sessions(&self, TenantId, UserId, AuditActor, UtcMillis) -> u64;
    }
}

impl SourceStore for NullStore {
    closed! {
        fn create_source(&self, TenantId, &NewSource, &Limits, AuditActor, UtcMillis) -> SourceId;
        fn update_source(&self, TenantId, SourceId, &SourcePatch, AuditActor, UtcMillis) -> ();
        fn delete_source(&self, TenantId, SourceId, AuditActor, UtcMillis) -> ();
        fn source(&self, TenantId, SourceId) -> Option<StoredSource>;
        fn sources(&self, TenantId) -> Vec<StoredSource>;
    }
}

impl ApiKeyStore for NullStore {
    closed! {
        fn create_api_key(&self, TenantId, &NewApiKey, AuditActor, UtcMillis) -> ();
        fn api_key(&self, ApiKeyId, UtcMillis) -> Option<StoredApiKey>;
        fn api_keys(&self, TenantId) -> Vec<ApiKeySummary>;
        fn revoke_api_key(&self, TenantId, ApiKeyId, AuditActor, UtcMillis) -> ();
        fn record_key_uses(&self, &[KeyUse]) -> ();
    }
}

impl AuditLog for NullStore {
    closed! {
        fn append_audit(&self, TenantId, &AuditEntry) -> ();
        fn audit_entries(&self, TenantId, NonZeroU32) -> Vec<StoredAuditEntry>;
    }
}

impl RuleStore for NullStore {
    closed! {
        fn create_rule(&self, TenantId, &RuleBody, RuleStatus, &Limits, UtcMillis) -> SavedRule;
        fn save_rule(&self, TenantId, RuleId, &RuleBody, &Limits, UtcMillis) -> SavedRule;
        fn set_rule_status(&self, TenantId, RuleId, &RuleStatusChange, UtcMillis) -> ConfigRevision;
        fn delete_rule(&self, TenantId, RuleId, UtcMillis) -> ConfigRevision;
        fn rule(&self, TenantId, RuleId) -> Option<StoredRule>;
        fn rules(&self, TenantId) -> Vec<StoredRule>;
        fn rule_versions(&self, TenantId, RuleId) -> Vec<StoredRuleVersion>;
        fn rule_version(&self, TenantId, RuleId, RuleVersion) -> Option<StoredRuleVersion>;
        fn ensure_system_rule(&self, TenantId, UtcMillis) -> RuleId;
        fn record_activation(&self, TenantId, &[(RuleId, RuleVersion)], UtcMillis) -> ();
        fn snapshot(&self, TenantId) -> ConfigSnapshot;
    }
}

impl RuleStateStore for NullStore {
    closed! {
        fn load_rule_state(&self, TenantId, &[(RuleId, StateGeneration)]) -> Vec<RuleStateRow>;
        fn prune_rule_state(&self, UtcMillis) -> u64;
        fn rule_counters(&self, TenantId, RuleId, UtcMillis, UtcMillis) -> Vec<RuleCounters>;
        fn suppressions(&self, TenantId, RuleId, NonZeroU32) -> Vec<SuppressionRow>;
        fn suppressions_for_fact(&self, TenantId, RuleId, &FactKey) -> Vec<SuppressionRow>;
    }
}

impl ListStore for NullStore {
    closed! {
        fn create_list(&self, TenantId, &ListBody, UtcMillis) -> (ListId, ConfigRevision);
        fn update_list(&self, TenantId, ListId, &ListBody, UtcMillis) -> ConfigRevision;
        fn delete_list(&self, TenantId, ListId, UtcMillis) -> ConfigRevision;
        fn list(&self, TenantId, ListId) -> Option<StoredList>;
        fn lists(&self, TenantId) -> Vec<StoredList>;
        fn add_members(
            &self,
            TenantId,
            ListId,
            &[ListMember],
            &Limits,
            UtcMillis
        ) -> ConfigRevision;
        fn remove_members(&self, TenantId, ListId, &[ListMember], UtcMillis) -> ConfigRevision;
    }
}

impl DestinationStore for NullStore {
    closed! {
        fn create_destination(
            &self,
            TenantId,
            &NewDestination,
            &Limits,
            AuditActor,
            UtcMillis
        ) -> (DestinationId, ConfigRevision);
        fn update_destination(
            &self,
            TenantId,
            DestinationId,
            &DestinationPatch,
            AuditActor,
            UtcMillis
        ) -> (ConfigRevision, StoredDestination);
        fn rotate_destination_secret(
            &self,
            TenantId,
            DestinationId,
            &DestinationPatch,
            AuditActor,
            UtcMillis
        ) -> (ConfigRevision, StoredDestination);
        fn set_destination_status(
            &self,
            TenantId,
            DestinationId,
            &DestinationStatusChange,
            AuditActor,
            UtcMillis
        ) -> ConfigRevision;
        fn delete_destination(
            &self,
            TenantId,
            DestinationId,
            AuditActor,
            UtcMillis
        ) -> ConfigRevision;
        fn destination(&self, TenantId, DestinationId) -> Option<StoredDestination>;
        fn destinations(&self, TenantId) -> Vec<StoredDestination>;
        fn active_destinations(&self) -> Vec<ActiveDestination>;
    }
}

impl MuteStore for NullStore {
    closed! {
        fn create_mute(&self, TenantId, &MuteBody, UtcMillis) -> (MuteId, ConfigRevision);
        fn delete_mute(&self, TenantId, MuteId, UtcMillis) -> ConfigRevision;
        fn mutes(&self, TenantId, UtcMillis) -> Vec<StoredMute>;
    }
}

impl ScheduleStore for NullStore {
    closed! {
        fn create_schedule(
            &self,
            TenantId,
            &NewSchedule,
            UtcMillis
        ) -> (ScheduleId, ConfigRevision);
        fn update_schedule(&self, TenantId, ScheduleId, &NewSchedule, UtcMillis) -> ConfigRevision;
        fn delete_schedule(&self, TenantId, ScheduleId, UtcMillis) -> ConfigRevision;
        fn schedule(&self, TenantId, ScheduleId) -> Option<StoredSchedule>;
        fn schedules(&self, TenantId) -> Vec<StoredSchedule>;
    }
}

impl TenantSettingsStore for NullStore {
    closed! {
        fn tenant_settings(&self, TenantId) -> TenantSettings;
        fn update_tenant_settings(
            &self,
            TenantId,
            &TenantSettingsPatch,
            UtcMillis
        ) -> ConfigRevision;
    }
}

impl AlertStore for NullStore {
    closed! {
        fn alerts_for_facts(&self, &[FactKey]) -> Vec<AlertMatch>;
        fn flood_trips_since(&self, UtcMillis) -> Vec<FloodTrip>;
        fn recent_flood_assignments(&self, UtcMillis) -> Vec<FloodAssignment>;
        fn open_signal_alerts(&self) -> Vec<AlertMatch>;
        fn transitions_after(&self, TenantId, Seq, &AlertFilter, NonZeroU32) -> Vec<TransitionRow>;
        fn recent_alerts(
            &self,
            TenantId,
            Option<Seq>,
            &AlertFilter,
            NonZeroU32
        ) -> Vec<AlertSummary>;
        fn alert(&self, TenantId, AlertId) -> Option<AlertDetail>;
        fn alert_for_fact(&self, TenantId, RuleId, &FactKey) -> Option<AlertDetail>;
        fn newest_alert_on_fact(&self, TenantId, &FactKey) -> Option<AlertId>;
        fn acknowledge(&self, TenantId, AlertId, UtcMillis) -> ();
    }
}

impl EventStore for NullStore {
    closed! {
        fn lookup_dedup(&self, &[DedupLookup]) -> Vec<DedupHit>;
        fn public_events_for_facts(&self, &[FactKey]) -> Vec<StoredPublicEvent>;
        fn events_after(&self, TenantId, Seq, &EventFilter, NonZeroU32) -> Vec<StoredEvent>;
        fn events_between(&self, TenantId, UtcMillis, UtcMillis, NonZeroU32) -> Vec<StoredEvent>;
        fn event(&self, TenantId, EventId) -> Option<StoredEvent>;
        fn events_present(&self, TenantId, &[EventId]) -> Vec<EventId>;
        fn pruned_through(&self, TenantId, StreamTopic) -> Option<Seq>;
    }
}

impl DeliveryQueue for NullStore {
    closed! {
        fn claim(
            &self,
            TenantId,
            DestinationId,
            &ClaimToken,
            UtcMillis,
            Duration,
            NonZeroU32
        ) -> Vec<ClaimedDelivery>;
        fn mark_sent(&self, TenantId, DeliveryId, &ClaimToken, UtcMillis) -> LeaseOutcome;
        fn complete(
            &self,
            TenantId,
            DeliveryId,
            &ClaimToken,
            Option<&ExternalId>,
            UtcMillis
        ) -> AttemptCommit;
        fn retry_at(
            &self,
            TenantId,
            DeliveryId,
            &ClaimToken,
            UtcMillis,
            &DeliveryError,
            UtcMillis
        ) -> AttemptCommit;
        fn fail(
            &self,
            TenantId,
            DeliveryId,
            &ClaimToken,
            &DeliveryError,
            FailDisposition,
            UtcMillis
        ) -> AttemptCommit;
        fn expire(&self, TenantId, DeliveryId, &ClaimToken, Duration, UtcMillis) -> LeaseOutcome;
        fn skip(&self, TenantId, DeliveryId, &ClaimToken, &SkipReason, UtcMillis) -> LeaseOutcome;
        fn renew(&self, TenantId, DeliveryId, &ClaimToken, UtcMillis) -> LeaseOutcome;
        fn next_due(&self, TenantId, DestinationId) -> Option<UtcMillis>;
        fn release_all_leases(&self, UtcMillis) -> u64;
        fn due_digests(&self, UtcMillis) -> Vec<DueDigest>;
        fn digest_members(&self, TenantId, DigestId) -> Vec<DigestMember>;
        fn close_digest(&self, TenantId, DigestId, &DigestClose, UtcMillis) -> Option<DeliveryId>;
        fn requeue_skipped(&self, TenantId, DestinationId, UtcMillis) -> u64;
        fn due_system_notices(&self, TenantId, UtcMillis, NonZeroU32) -> Vec<SystemNotice>;
    }
}

impl UsageStore for NullStore {
    closed! {
        fn add(&self, &[UsageIncrement]) -> ();
        fn usage(&self, TenantId, UtcMillis, UtcMillis) -> Vec<UsageRow>;
    }
}

/// SQLite for every store trait, with switches tests flip: `suspended` makes every tenant
/// read as suspended, `refuse_deletes` makes every session delete fail as a full writer would,
/// and `delete_before_save_as` makes the next `save_rule_as` find its rule deleted.
pub struct TestStore {
    /// The store every call goes to.
    pub sqlite: SqliteStore,
    /// Every tenant reads as suspended.
    pub suspended: AtomicBool,
    /// Every session delete fails with `StoreError::Saturated`.
    pub refuse_deletes: AtomicBool,
    /// The next `save_rule_as` deletes its rule first, as a delete that won the race with it
    /// would; then the switch is off again.
    pub delete_before_save_as: AtomicBool,
}

impl TestStore {
    /// A fresh database in `dir` on `clock`, with both switches off.
    pub async fn open(dir: &Path, clock: Arc<dyn Clock>) -> StoreResult<Self> {
        Self::open_with_read_limit(dir, clock, READ_TIME_LIMIT).await
    }

    /// [`TestStore::open`] with each pool read limited to `read_limit` on `clock`.
    pub async fn open_with_read_limit(
        dir: &Path,
        clock: Arc<dyn Clock>,
        read_limit: Duration,
    ) -> StoreResult<Self> {
        let path = dir.join("polyzing.db");
        Ok(Self {
            sqlite: SqliteStore::open_with_read_limit(
                &path,
                clock,
                WriterOptions::default(),
                read_limit,
            )
            .await?,
            suspended: AtomicBool::new(false),
            refuse_deletes: AtomicBool::new(false),
            delete_before_save_as: AtomicBool::new(false),
        })
    }

    fn as_seen(&self, row: Tenant) -> Tenant {
        if self.suspended.load(Ordering::SeqCst) {
            Tenant {
                status: TenantStatus::Suspended,
                ..row
            }
        } else {
            row
        }
    }

    async fn delete_or_refuse(
        &self,
        tenant: TenantId,
        token: &SessionTokenHash,
        actor: AuditActor,
        now: UtcMillis,
    ) -> StoreResult<()> {
        if self.refuse_deletes.load(Ordering::SeqCst) {
            return Err(StoreError::Saturated);
        }
        self.sqlite.delete_session(tenant, token, actor, now).await
    }
}

/// Forwards the listed trait methods to SQLite.
macro_rules! forward {
    ($(fn $name:ident(&self $(, $arg:ident: $ty:ty)*) -> $out:ty;)*) => {
        $(
            fn $name(&self $(, $arg: $ty)*) -> impl Future<Output = StoreResult<$out>> + Send {
                self.sqlite.$name($($arg),*)
            }
        )*
    };
}

impl TenantStore for TestStore {
    forward! {
        fn ensure_default_tenant(&self, now: UtcMillis) -> TenantId;
        fn create_tenant(&self, slug: &TenantSlug, now: UtcMillis) -> TenantId;
        fn config_revision(&self, tenant: TenantId) -> ConfigRevision;
    }

    async fn tenant(&self, tenant: TenantId) -> StoreResult<Option<Tenant>> {
        Ok(self
            .sqlite
            .tenant(tenant)
            .await?
            .map(|row| self.as_seen(row)))
    }

    async fn tenants(&self) -> StoreResult<Vec<Tenant>> {
        let rows = self.sqlite.tenants().await?;
        Ok(rows.into_iter().map(|row| self.as_seen(row)).collect())
    }
}

impl UserStore for TestStore {
    forward! {
        fn create_owner(
            &self,
            tenant: TenantId,
            password: &PasswordHash,
            actor: AuditActor,
            now: UtcMillis
        ) -> UserId;
        fn owner_credentials(&self, tenant: TenantId) -> Option<OwnerCredentials>;
        fn set_password(
            &self,
            tenant: TenantId,
            user: UserId,
            password: &PasswordHash,
            actor: AuditActor,
            now: UtcMillis
        ) -> u64;
        fn user(&self, tenant: TenantId, user: UserId) -> Option<StoredUser>;
        fn role(&self, tenant: TenantId, user: UserId) -> Option<Role>;
    }
}

impl SessionStore for TestStore {
    forward! {
        fn create_session(&self, tenant: TenantId, session: &NewSession, actor: AuditActor) -> ();
        fn session(&self, token: &SessionTokenHash, now: UtcMillis) -> Option<StoredSession>;
        fn touch_session(&self, tenant: TenantId, token: &SessionTokenHash, now: UtcMillis) -> ();
        fn delete_user_sessions(
            &self,
            tenant: TenantId,
            user: UserId,
            actor: AuditActor,
            now: UtcMillis
        ) -> u64;
    }

    fn delete_session(
        &self,
        tenant: TenantId,
        token: &SessionTokenHash,
        actor: AuditActor,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<()>> + Send {
        self.delete_or_refuse(tenant, token, actor, now)
    }
}

impl SourceStore for TestStore {
    forward! {
        fn create_source(
            &self,
            tenant: TenantId,
            source: &NewSource,
            limits: &Limits,
            actor: AuditActor,
            now: UtcMillis
        ) -> SourceId;
        fn update_source(
            &self,
            tenant: TenantId,
            id: SourceId,
            patch: &SourcePatch,
            actor: AuditActor,
            now: UtcMillis
        ) -> ();
        fn delete_source(
            &self,
            tenant: TenantId,
            id: SourceId,
            actor: AuditActor,
            now: UtcMillis
        ) -> ();
        fn source(&self, tenant: TenantId, id: SourceId) -> Option<StoredSource>;
        fn sources(&self, tenant: TenantId) -> Vec<StoredSource>;
    }
}

impl ApiKeyStore for TestStore {
    forward! {
        fn create_api_key(
            &self,
            tenant: TenantId,
            key: &NewApiKey,
            actor: AuditActor,
            now: UtcMillis
        ) -> ();
        fn api_key(&self, id: ApiKeyId, now: UtcMillis) -> Option<StoredApiKey>;
        fn api_keys(&self, tenant: TenantId) -> Vec<ApiKeySummary>;
        fn revoke_api_key(
            &self,
            tenant: TenantId,
            id: ApiKeyId,
            actor: AuditActor,
            now: UtcMillis
        ) -> ();
        fn record_key_uses(&self, uses: &[KeyUse]) -> ();
    }
}

impl AuditLog for TestStore {
    forward! {
        fn append_audit(&self, tenant: TenantId, entry: &AuditEntry) -> ();
        fn audit_entries(&self, tenant: TenantId, limit: NonZeroU32) -> Vec<StoredAuditEntry>;
    }
}

impl RuleStore for TestStore {
    forward! {
        fn create_rule(
            &self,
            tenant: TenantId,
            body: &RuleBody,
            status: RuleStatus,
            limits: &Limits,
            now: UtcMillis
        ) -> SavedRule;
        fn save_rule(
            &self,
            tenant: TenantId,
            rule: RuleId,
            body: &RuleBody,
            limits: &Limits,
            now: UtcMillis
        ) -> SavedRule;
        fn set_rule_status(
            &self,
            tenant: TenantId,
            rule: RuleId,
            change: &RuleStatusChange,
            now: UtcMillis
        ) -> ConfigRevision;
        fn delete_rule(&self, tenant: TenantId, rule: RuleId, now: UtcMillis) -> ConfigRevision;
        fn rule(&self, tenant: TenantId, rule: RuleId) -> Option<StoredRule>;
        fn rules(&self, tenant: TenantId) -> Vec<StoredRule>;
        fn rule_versions(&self, tenant: TenantId, rule: RuleId) -> Vec<StoredRuleVersion>;
        fn rule_version(
            &self,
            tenant: TenantId,
            rule: RuleId,
            version: RuleVersion
        ) -> Option<StoredRuleVersion>;
        fn ensure_system_rule(&self, tenant: TenantId, now: UtcMillis) -> RuleId;
        fn record_activation(
            &self,
            tenant: TenantId,
            versions: &[(RuleId, RuleVersion)],
            at: UtcMillis
        ) -> ();
        fn snapshot(&self, tenant: TenantId) -> ConfigSnapshot;
    }

    async fn save_rule_as(
        &self,
        tenant: TenantId,
        rule: RuleId,
        body: &RuleBody,
        status: &GuardedStatus,
        limits: &Limits,
        now: UtcMillis,
    ) -> StoreResult<SavedRule> {
        if self.delete_before_save_as.swap(false, Ordering::SeqCst) {
            self.sqlite.delete_rule(tenant, rule, now).await?;
        }
        self.sqlite
            .save_rule_as(tenant, rule, body, status, limits, now)
            .await
    }
}

impl RuleStateStore for TestStore {
    forward! {
        fn load_rule_state(
            &self,
            tenant: TenantId,
            rules: &[(RuleId, StateGeneration)]
        ) -> Vec<RuleStateRow>;
        fn prune_rule_state(&self, now: UtcMillis) -> u64;
        fn rule_counters(
            &self,
            tenant: TenantId,
            rule: RuleId,
            from: UtcMillis,
            to: UtcMillis
        ) -> Vec<RuleCounters>;
        fn suppressions(
            &self,
            tenant: TenantId,
            rule: RuleId,
            limit: NonZeroU32
        ) -> Vec<SuppressionRow>;
        fn suppressions_for_fact(
            &self,
            tenant: TenantId,
            rule: RuleId,
            fact: &FactKey
        ) -> Vec<SuppressionRow>;
    }
}

impl ListStore for TestStore {
    forward! {
        fn create_list(
            &self,
            tenant: TenantId,
            list: &ListBody,
            now: UtcMillis
        ) -> (ListId, ConfigRevision);
        fn update_list(
            &self,
            tenant: TenantId,
            id: ListId,
            list: &ListBody,
            now: UtcMillis
        ) -> ConfigRevision;
        fn delete_list(&self, tenant: TenantId, id: ListId, now: UtcMillis) -> ConfigRevision;
        fn list(&self, tenant: TenantId, id: ListId) -> Option<StoredList>;
        fn lists(&self, tenant: TenantId) -> Vec<StoredList>;
        fn add_members(
            &self,
            tenant: TenantId,
            id: ListId,
            members: &[ListMember],
            limits: &Limits,
            now: UtcMillis
        ) -> ConfigRevision;
        fn remove_members(
            &self,
            tenant: TenantId,
            id: ListId,
            members: &[ListMember],
            now: UtcMillis
        ) -> ConfigRevision;
    }
}

impl DestinationStore for TestStore {
    forward! {
        fn create_destination(
            &self,
            tenant: TenantId,
            destination: &NewDestination,
            limits: &Limits,
            actor: AuditActor,
            now: UtcMillis
        ) -> (DestinationId, ConfigRevision);
        fn update_destination(
            &self,
            tenant: TenantId,
            id: DestinationId,
            patch: &DestinationPatch,
            actor: AuditActor,
            now: UtcMillis
        ) -> (ConfigRevision, StoredDestination);
        fn rotate_destination_secret(
            &self,
            tenant: TenantId,
            id: DestinationId,
            patch: &DestinationPatch,
            actor: AuditActor,
            now: UtcMillis
        ) -> (ConfigRevision, StoredDestination);
        fn set_destination_status(
            &self,
            tenant: TenantId,
            id: DestinationId,
            change: &DestinationStatusChange,
            actor: AuditActor,
            now: UtcMillis
        ) -> ConfigRevision;
        fn delete_destination(
            &self,
            tenant: TenantId,
            id: DestinationId,
            actor: AuditActor,
            now: UtcMillis
        ) -> ConfigRevision;
        fn destination(&self, tenant: TenantId, id: DestinationId) -> Option<StoredDestination>;
        fn destinations(&self, tenant: TenantId) -> Vec<StoredDestination>;
        fn active_destinations(&self) -> Vec<ActiveDestination>;
    }
}

impl MuteStore for TestStore {
    forward! {
        fn create_mute(
            &self,
            tenant: TenantId,
            mute: &MuteBody,
            now: UtcMillis
        ) -> (MuteId, ConfigRevision);
        fn delete_mute(&self, tenant: TenantId, id: MuteId, now: UtcMillis) -> ConfigRevision;
        fn mutes(&self, tenant: TenantId, now: UtcMillis) -> Vec<StoredMute>;
    }
}

impl ScheduleStore for TestStore {
    forward! {
        fn create_schedule(
            &self,
            tenant: TenantId,
            schedule: &NewSchedule,
            now: UtcMillis
        ) -> (ScheduleId, ConfigRevision);
        fn update_schedule(
            &self,
            tenant: TenantId,
            id: ScheduleId,
            schedule: &NewSchedule,
            now: UtcMillis
        ) -> ConfigRevision;
        fn delete_schedule(&self, tenant: TenantId, id: ScheduleId, now: UtcMillis) -> ConfigRevision;
        fn schedule(&self, tenant: TenantId, id: ScheduleId) -> Option<StoredSchedule>;
        fn schedules(&self, tenant: TenantId) -> Vec<StoredSchedule>;
    }
}

impl TenantSettingsStore for TestStore {
    forward! {
        fn tenant_settings(&self, tenant: TenantId) -> TenantSettings;
        fn update_tenant_settings(
            &self,
            tenant: TenantId,
            patch: &TenantSettingsPatch,
            now: UtcMillis
        ) -> ConfigRevision;
    }
}

impl AlertStore for TestStore {
    forward! {
        fn alerts_for_facts(&self, keys: &[FactKey]) -> Vec<AlertMatch>;
        fn flood_trips_since(&self, since: UtcMillis) -> Vec<FloodTrip>;
        fn recent_flood_assignments(&self, now: UtcMillis) -> Vec<FloodAssignment>;
        fn open_signal_alerts(&self) -> Vec<AlertMatch>;
        fn transitions_after(
            &self,
            tenant: TenantId,
            after: Seq,
            filter: &AlertFilter,
            limit: NonZeroU32
        ) -> Vec<TransitionRow>;
        fn recent_alerts(
            &self,
            tenant: TenantId,
            before: Option<Seq>,
            filter: &AlertFilter,
            limit: NonZeroU32
        ) -> Vec<AlertSummary>;
        fn alert(&self, tenant: TenantId, id: AlertId) -> Option<AlertDetail>;
        fn alert_for_fact(
            &self,
            tenant: TenantId,
            rule: RuleId,
            fact: &FactKey
        ) -> Option<AlertDetail>;
        fn newest_alert_on_fact(&self, tenant: TenantId, fact: &FactKey) -> Option<AlertId>;
        fn acknowledge(&self, tenant: TenantId, id: AlertId, now: UtcMillis) -> ();
    }
}

impl EventStore for TestStore {
    forward! {
        fn lookup_dedup(&self, keys: &[DedupLookup]) -> Vec<DedupHit>;
        fn public_events_for_facts(&self, keys: &[FactKey]) -> Vec<StoredPublicEvent>;
        fn events_after(
            &self,
            tenant: TenantId,
            after: Seq,
            filter: &EventFilter,
            limit: NonZeroU32
        ) -> Vec<StoredEvent>;
        fn events_between(
            &self,
            tenant: TenantId,
            from: UtcMillis,
            to: UtcMillis,
            limit: NonZeroU32
        ) -> Vec<StoredEvent>;
        fn event(&self, tenant: TenantId, id: EventId) -> Option<StoredEvent>;
        fn events_present(&self, tenant: TenantId, ids: &[EventId]) -> Vec<EventId>;
        fn pruned_through(&self, tenant: TenantId, topic: StreamTopic) -> Option<Seq>;
    }
}

impl DeliveryQueue for TestStore {
    forward! {
        fn claim(
            &self,
            tenant: TenantId,
            destination: DestinationId,
            token: &ClaimToken,
            now: UtcMillis,
            lease: Duration,
            max: NonZeroU32
        ) -> Vec<ClaimedDelivery>;
        fn mark_sent(
            &self,
            tenant: TenantId,
            delivery: DeliveryId,
            token: &ClaimToken,
            now: UtcMillis
        ) -> LeaseOutcome;
        fn complete(
            &self,
            tenant: TenantId,
            delivery: DeliveryId,
            token: &ClaimToken,
            external: Option<&ExternalId>,
            now: UtcMillis
        ) -> AttemptCommit;
        fn retry_at(
            &self,
            tenant: TenantId,
            delivery: DeliveryId,
            token: &ClaimToken,
            at: UtcMillis,
            error: &DeliveryError,
            now: UtcMillis
        ) -> AttemptCommit;
        fn fail(
            &self,
            tenant: TenantId,
            delivery: DeliveryId,
            token: &ClaimToken,
            error: &DeliveryError,
            disposition: FailDisposition,
            now: UtcMillis
        ) -> AttemptCommit;
        fn expire(
            &self,
            tenant: TenantId,
            delivery: DeliveryId,
            token: &ClaimToken,
            max_delivery_delay: Duration,
            now: UtcMillis
        ) -> LeaseOutcome;
        fn skip(
            &self,
            tenant: TenantId,
            delivery: DeliveryId,
            token: &ClaimToken,
            reason: &SkipReason,
            now: UtcMillis
        ) -> LeaseOutcome;
        fn renew(
            &self,
            tenant: TenantId,
            delivery: DeliveryId,
            token: &ClaimToken,
            until: UtcMillis
        ) -> LeaseOutcome;
        fn next_due(&self, tenant: TenantId, destination: DestinationId) -> Option<UtcMillis>;
        fn release_all_leases(&self, now: UtcMillis) -> u64;
        fn due_digests(&self, now: UtcMillis) -> Vec<DueDigest>;
        fn digest_members(&self, tenant: TenantId, digest: DigestId) -> Vec<DigestMember>;
        fn close_digest(
            &self,
            tenant: TenantId,
            digest: DigestId,
            decision: &DigestClose,
            now: UtcMillis
        ) -> Option<DeliveryId>;
        fn requeue_skipped(
            &self,
            tenant: TenantId,
            destination: DestinationId,
            now: UtcMillis
        ) -> u64;
        fn due_system_notices(
            &self,
            tenant: TenantId,
            now: UtcMillis,
            limit: NonZeroU32
        ) -> Vec<SystemNotice>;
    }
}

impl UsageStore for TestStore {
    forward! {
        fn add(&self, increments: &[UsageIncrement]) -> ();
        fn usage(&self, tenant: TenantId, from: UtcMillis, to: UtcMillis) -> Vec<UsageRow>;
    }
}

/// An engine, reader and storage that are not running: every request says so.
#[derive(Clone, Copy, Debug, Default)]
pub struct Stopped;

impl IngestSink for Stopped {
    fn submit(
        &self,
        _batch: IngestBatch,
    ) -> BoxFuture<'_, Result<SubmitOutcome, EngineUnavailable>> {
        Box::pin(ready(Err(EngineUnavailable::Stopped)))
    }
}

impl EngineControl for Stopped {
    fn activate(
        &self,
        _tenant: TenantId,
        _saved: ConfigRevision,
    ) -> BoxFuture<'_, Result<Activation, EngineUnavailable>> {
        Box::pin(ready(Err(EngineUnavailable::Stopped)))
    }

    fn test_rule(
        &self,
        _tenant: TenantId,
        _rule: RuleId,
    ) -> BoxFuture<'_, Result<RuleTest, EngineUnavailable>> {
        Box::pin(ready(Err(EngineUnavailable::Stopped)))
    }

    fn acknowledge_flood(
        &self,
        _tenant: TenantId,
        _alert: AlertId,
    ) -> BoxFuture<'_, Result<(), EngineUnavailable>> {
        Box::pin(ready(Err(EngineUnavailable::Stopped)))
    }
}

impl CommittedRead for Stopped {
    fn commits(&self) -> watch::Receiver<Seq> {
        // The sender is dropped at once: a reader sees a closed channel, as after shutdown.
        watch::channel(Seq::ZERO).1
    }

    fn read<'a>(
        &'a self,
        _tenant: TenantId,
        _query: &'a StreamQuery,
        _after: &'a StreamCursor,
        _limit: NonZeroU32,
    ) -> BoxFuture<'a, StoreResult<StreamPage>> {
        Box::pin(ready(Err(StoreError::Closed)))
    }
}

impl StorageView for Stopped {
    fn status(&self) -> StorageStatus {
        StorageStatus {
            writer: WriterState::Stopped,
            database_bytes: None,
            last_backup: None,
        }
    }
}

/// An `AppCtx` over [`NullStore`], with nothing running, no destination kinds and every web
/// part not configured.
pub fn app_ctx() -> Result<AppCtx<NullStore>, DuplicateKind> {
    Ok(AppCtx {
        store: Arc::new(NullStore),
        clock: Arc::new(SystemClock),
        entitlements: Arc::new(ConfigEntitlements::new(Limits::default())),
        ingest: Arc::new(Stopped),
        engine: Arc::new(Stopped),
        committed: Arc::new(Stopped),
        storage: Arc::new(Stopped),
        enrich: Arc::new(NotConfigured),
        discord_setup: Arc::new(NotConfigured),
        health: Arc::new(NotConfigured),
        market_search: Arc::new(NotConfigured),
        wallet_status: Arc::new(NotConfigured),
        public_replay: Arc::new(NotConfigured),
        destination_kinds: Arc::new(KindRegistry::from_contributions([])?),
        api_key_pepper: Arc::new(SecretBox::new(Box::new([7; 32]))),
        settings: Arc::new(WebSettings {
            public_url: None,
            setup_token_path: PathBuf::from("setup-token"),
        }),
        metrics: PrometheusBuilder::new().build_recorder().handle(),
    })
}

/// The real router, every module's routes merged, with [`app_ctx`] as its state.
pub fn router() -> Result<Router, DuplicateKind> {
    Ok(polyzing_web::router::routes::<NullStore>().with_state(app_ctx()?))
}
