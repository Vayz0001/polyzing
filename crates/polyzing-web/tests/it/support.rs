//! Shared test support for the web's tests (U00b3): a store that refuses every call, fakes for
//! the seams `AppCtx` reads through, and an `AppCtx` built from them, so a test can build the
//! real router before the store units are in. Units replace pieces with real ones as they need.

use std::future::{Future, ready};
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use futures_util::future::BoxFuture;
use metrics_exporter_prometheus::PrometheusBuilder;
use polyzing_core::clock::{SystemClock, UtcMillis};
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
    AlertDetail, AlertFilter, AlertMatch, AlertStore, AlertSummary, FloodTrip, TransitionRow,
};
use polyzing_store::auth::{
    ApiKeyStore, ApiKeySummary, AuditEntry, AuditLog, KeyUse, NewApiKey, NewSession, NewSource,
    OwnerCredentials, Role, SessionStore, SourcePatch, SourceStore, StoredApiKey, StoredAuditEntry,
    StoredSession, StoredSource, StoredUser, UserStore,
};
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::events::{
    DedupHit, DedupLookup, EventFilter, EventStore, StoredEvent, StreamTopic,
};
use polyzing_store::outbox::{
    ClaimToken, ClaimedDelivery, DeliveryError, DeliveryQueue, DigestClose, DigestMember,
    DueDigest, ExternalId, LeaseOutcome, SkipReason,
};
use polyzing_store::rules::{
    ActiveDestination, ConfigSnapshot, DestinationPatch, DestinationStatusChange, DestinationStore,
    ListStore, MuteStore, NewDestination, NewSchedule, RuleCounters, RuleStateRow, RuleStateStore,
    RuleStatusChange, RuleStore, SavedRule, ScheduleStore, StoredDestination, StoredList,
    StoredMute, StoredRule, StoredRuleVersion, StoredSchedule, SuppressionRow, TenantSettings,
    TenantSettingsPatch, TenantSettingsStore,
};
use polyzing_store::tenancy::{Tenant, TenantSlug, TenantStore};
use polyzing_store::usage::{UsageIncrement, UsageRow, UsageStore};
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
        fn create_owner(&self, TenantId, &PasswordHash, UtcMillis) -> UserId;
        fn owner_credentials(&self, TenantId) -> Option<OwnerCredentials>;
        fn set_password(&self, TenantId, UserId, &PasswordHash, UtcMillis) -> u64;
        fn user(&self, TenantId, UserId) -> Option<StoredUser>;
        fn role(&self, TenantId, UserId) -> Option<Role>;
    }
}

impl SessionStore for NullStore {
    closed! {
        fn create_session(&self, TenantId, &NewSession) -> ();
        fn session(&self, &SessionTokenHash, UtcMillis) -> Option<StoredSession>;
        fn touch_session(&self, TenantId, &SessionTokenHash, UtcMillis) -> ();
        fn delete_session(&self, TenantId, &SessionTokenHash) -> ();
        fn delete_user_sessions(&self, TenantId, UserId) -> u64;
    }
}

impl SourceStore for NullStore {
    closed! {
        fn create_source(&self, TenantId, &NewSource, &Limits, UtcMillis) -> SourceId;
        fn update_source(&self, TenantId, SourceId, &SourcePatch, UtcMillis) -> ();
        fn delete_source(&self, TenantId, SourceId) -> ();
        fn source(&self, TenantId, SourceId) -> Option<StoredSource>;
        fn sources(&self, TenantId) -> Vec<StoredSource>;
    }
}

impl ApiKeyStore for NullStore {
    closed! {
        fn create_api_key(&self, TenantId, &NewApiKey, UtcMillis) -> ();
        fn api_key(&self, ApiKeyId, UtcMillis) -> Option<StoredApiKey>;
        fn api_keys(&self, TenantId) -> Vec<ApiKeySummary>;
        fn revoke_api_key(&self, TenantId, ApiKeyId, UtcMillis) -> ();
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
            UtcMillis
        ) -> (DestinationId, ConfigRevision);
        fn update_destination(
            &self,
            TenantId,
            DestinationId,
            &DestinationPatch,
            UtcMillis
        ) -> ConfigRevision;
        fn set_destination_status(
            &self,
            TenantId,
            DestinationId,
            &DestinationStatusChange,
            UtcMillis
        ) -> ConfigRevision;
        fn delete_destination(&self, TenantId, DestinationId, UtcMillis) -> ConfigRevision;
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
        fn acknowledge(&self, TenantId, AlertId, UtcMillis) -> ();
    }
}

impl EventStore for NullStore {
    closed! {
        fn lookup_dedup(&self, &[DedupLookup]) -> Vec<DedupHit>;
        fn events_after(&self, TenantId, Seq, &EventFilter, NonZeroU32) -> Vec<StoredEvent>;
        fn events_between(&self, TenantId, UtcMillis, UtcMillis, NonZeroU32) -> Vec<StoredEvent>;
        fn event(&self, TenantId, EventId) -> Option<StoredEvent>;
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
        ) -> LeaseOutcome;
        fn retry_at(
            &self,
            TenantId,
            DeliveryId,
            &ClaimToken,
            UtcMillis,
            &DeliveryError
        ) -> LeaseOutcome;
        fn fail(
            &self,
            TenantId,
            DeliveryId,
            &ClaimToken,
            &DeliveryError,
            UtcMillis
        ) -> LeaseOutcome;
        fn expire(&self, TenantId, DeliveryId, &ClaimToken, UtcMillis) -> LeaseOutcome;
        fn skip(&self, TenantId, DeliveryId, &ClaimToken, &SkipReason, UtcMillis) -> LeaseOutcome;
        fn renew(&self, TenantId, DeliveryId, &ClaimToken, UtcMillis) -> LeaseOutcome;
        fn next_due(&self, TenantId, DestinationId) -> Option<UtcMillis>;
        fn release_all_leases(&self, UtcMillis) -> u64;
        fn due_digests(&self, UtcMillis) -> Vec<DueDigest>;
        fn digest_members(&self, TenantId, DigestId) -> Vec<DigestMember>;
        fn close_digest(&self, TenantId, DigestId, &DigestClose, UtcMillis) -> Option<DeliveryId>;
        fn requeue_skipped(&self, TenantId, DestinationId, UtcMillis) -> u64;
    }
}

impl UsageStore for NullStore {
    closed! {
        fn add(&self, &[UsageIncrement]) -> ();
        fn usage(&self, TenantId, UtcMillis, UtcMillis) -> Vec<UsageRow>;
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
