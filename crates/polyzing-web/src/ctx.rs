//! The web's shared context, [`AppCtx`], and the seams it reads through (BUILD-PLAN U00b3).
//!
//! Every handler gets an `AppCtx` as axum state. Its fields are small traits, so polyzing-web
//! never depends on polyzing-sources or polyzing-discord: the engine's intake, the committed-row
//! reader and the web parts are injected by polyzing-app, and a part no component provides is
//! `polyzing_core::seams::NotConfigured`. Stores are reached through the store traits of
//! [`WebStore`], which is why `AppCtx` is generic over the store.
//!
//! Per-process mutable state a unit needs across requests (login lockout, per-key token buckets,
//! batched key uses and request counts) is the owning unit's own type, created once by
//! `polyzing-app`'s `start::web` and attached to the app as an `axum::Extension`; it is not a
//! field here. Filled by U00b3; frozen, changed only with owner approval.

use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::Arc;

use futures_util::future::BoxFuture;
use metrics_exporter_prometheus::PrometheusHandle;
use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::enrich::EnrichHook;
use polyzing_core::entitlements::Entitlements;
use polyzing_core::ids::{Seq, TenantId};
use polyzing_core::seams::{
    DiscordSetup, EngineControl, HealthView, IngestSink, MarketSearch, PublicReplay,
    WalletStatusView,
};
use polyzing_delivery::kinds::KindOpsRegistry;
use polyzing_store::alerts::AlertStore;
use polyzing_store::auth::{ApiKeyStore, AuditLog, SessionStore, SourceStore, UserStore};
use polyzing_store::error::StoreResult;
use polyzing_store::events::EventStore;
use polyzing_store::outbox::DeliveryQueue;
use polyzing_store::rules::{
    DestinationStore, ListStore, MuteStore, RuleStateStore, RuleStore, ScheduleStore,
    TenantSettingsStore,
};
use polyzing_store::tenancy::TenantStore;
use polyzing_store::usage::UsageStore;
use secrecy::SecretBox;
use tokio::sync::watch;
use url::Url;

use crate::api::reader::{StreamCursor, StreamPage, StreamQuery};

/// The store traits the web uses. Blanket-implemented: any store that implements them all is a
/// `WebStore`, as `polyzing_store_sqlite::store::SqliteStore` does once the store units are in.
pub trait WebStore:
    TenantStore
    + UserStore
    + SessionStore
    + SourceStore
    + ApiKeyStore
    + AuditLog
    + RuleStore
    + RuleStateStore
    + ListStore
    + DestinationStore
    + MuteStore
    + ScheduleStore
    + TenantSettingsStore
    + AlertStore
    + EventStore
    + DeliveryQueue
    + UsageStore
    + 'static
{
}

impl<T> WebStore for T where
    T: TenantStore
        + UserStore
        + SessionStore
        + SourceStore
        + ApiKeyStore
        + AuditLog
        + RuleStore
        + RuleStateStore
        + ListStore
        + DestinationStore
        + MuteStore
        + ScheduleStore
        + TenantSettingsStore
        + AlertStore
        + EventStore
        + DeliveryQueue
        + UsageStore
        + 'static
{
}

/// Committed rows in commit order, for the stream, pull and the live inbox (A §7.6). U18's
/// `CommittedReader` implements it over the store and the writer's high-water mark.
pub trait CommittedRead: Send + Sync {
    /// The writer's high-water `seq`: every row at or below it is committed. It changes after
    /// each commit; readers wake on it, at most once per stream every 100 ms, and then read rows
    /// after their cursor from the database, so the live tail and the fallback cannot skip a row.
    fn commits(&self) -> watch::Receiver<Seq>;

    /// The tenant's rows after `after` that `query` selects, in `seq` order, at most `limit`,
    /// never past the high-water mark read first; or a gap with a restart cursor when `after` is
    /// below a requested topic's `pruned_through_seq` (A §7.6).
    fn read<'a>(
        &'a self,
        tenant: TenantId,
        query: &'a StreamQuery,
        after: &'a StreamCursor,
        limit: NonZeroU32,
    ) -> BoxFuture<'a, StoreResult<StreamPage>>;
}

/// Whether the writer is taking jobs (A §3.9, §10.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WriterState {
    /// Taking jobs.
    Accepting,
    /// Taking jobs with its queue over 80% full.
    Degraded,
    /// Its queue is full: sources wait and ingest answers 503.
    Full,
    /// Stopped: shutting down, or a fatal storage error ended it.
    Stopped,
}

/// The storage side of the health page and `/readyz`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageStatus {
    /// The writer's state. `/readyz` fails unless it is accepting or degraded (A §12).
    pub writer: WriterState,
    /// The database's size in bytes, when known.
    pub database_bytes: Option<u64>,
    /// When the latest backup finished, if one has (A §10.5).
    pub last_backup: Option<UtcMillis>,
}

/// Storage health, read from memory without waiting; `polyzing-app` implements it over the
/// SQLite store.
pub trait StorageView: Send + Sync {
    /// The current storage status.
    fn status(&self) -> StorageStatus;
}

/// Settings the web reads from the core config section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebSettings {
    /// `POLYZING_PUBLIC_URL`, the address users reach the instance at: links in messages and
    /// snippets, and HSTS when it is https (A §9).
    pub public_url: Option<Url>,
    /// The one-time setup token's file, `data_dir/setup-token` (A §9). Its path may be logged;
    /// the token never is.
    pub setup_token_path: PathBuf,
}

/// The axum state of every handler.
pub struct AppCtx<S> {
    /// The store.
    pub store: Arc<S>,
    /// The clock every handler reads time from.
    pub clock: Arc<dyn Clock>,
    /// The tenant limits actions check (A §11).
    pub entitlements: Arc<dyn Entitlements>,
    /// Connector ingest into the engine (U14).
    pub ingest: Arc<dyn IngestSink>,
    /// Activation after saves, rule tests and flood acknowledgement.
    pub engine: Arc<dyn EngineControl>,
    /// Committed rows for the stream, pull and the live inbox (U18, U20).
    pub committed: Arc<dyn CommittedRead>,
    /// Storage health for `/readyz` and the health page.
    pub storage: Arc<dyn StorageView>,
    /// Resolves connector events' markets before ingest (A §3.3); `NotConfigured` without
    /// Polymarket sources.
    pub enrich: Arc<dyn EnrichHook>,
    /// The Discord bot's setup helpers (U17b).
    pub discord_setup: Arc<dyn DiscordSetup>,
    /// Source health (U37).
    pub health: Arc<dyn HealthView>,
    /// Market search (U37).
    pub market_search: Arc<dyn MarketSearch>,
    /// Followed wallets' status for the wallet page (U37), scoped to the tenant's own lists.
    pub wallet_status: Arc<dyn WalletStatusView>,
    /// Stored public rows for dry runs (U48), read only through the tenant's own lists.
    /// `polyzing-app`'s `start::web` builds it over the store, or passes `NotConfigured` where
    /// no public rows are stored.
    pub public_replay: Arc<dyn PublicReplay>,
    /// The operations of every destination kind built in this process (U21c dispatches on it).
    pub destination_kinds: Arc<KindOpsRegistry>,
    /// The HKDF subkey of the master key that API-key HMACs use (A §8.3, §13).
    pub api_key_pepper: Arc<SecretBox<[u8; 32]>>,
    /// Settings from the core config section.
    pub settings: Arc<WebSettings>,
    /// The Prometheus recorder's handle, rendered by `/metrics` (A §12).
    pub metrics: PrometheusHandle,
}

impl<S> Clone for AppCtx<S> {
    fn clone(&self) -> Self {
        Self {
            store: Arc::clone(&self.store),
            clock: Arc::clone(&self.clock),
            entitlements: Arc::clone(&self.entitlements),
            ingest: Arc::clone(&self.ingest),
            engine: Arc::clone(&self.engine),
            committed: Arc::clone(&self.committed),
            storage: Arc::clone(&self.storage),
            enrich: Arc::clone(&self.enrich),
            discord_setup: Arc::clone(&self.discord_setup),
            health: Arc::clone(&self.health),
            market_search: Arc::clone(&self.market_search),
            wallet_status: Arc::clone(&self.wallet_status),
            public_replay: Arc::clone(&self.public_replay),
            destination_kinds: Arc::clone(&self.destination_kinds),
            api_key_pepper: Arc::clone(&self.api_key_pepper),
            settings: Arc::clone(&self.settings),
            metrics: self.metrics.clone(),
        }
    }
}
