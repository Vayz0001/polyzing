//! Components and what they contribute when they start (BUILD-PLAN U00b3).
//!
//! `run_with` starts the app in three phases:
//! 1. The engine, then every other built component except delivery actors and the web:
//!    `webhooks`, `discord`, `discord_bot`, `digests`, `retention`, `backups`, `sources`,
//!    `lifecycle` and `gateway`. Each `start` returns a [`Component`]: its tasks, its stop trigger,
//!    and its contributions: senders and destination-kind operations keyed by `DestinationKind`,
//!    and [`WebParts`]. `sources` also returns the `sources::SourceLinks` it shares with
//!    `lifecycle` (the token resolver, the market catalogue, the CLOB lifecycle hints), and
//!    `run_with` passes them to `lifecycle::start`, so lifecycle starts after sources and never
//!    builds a second copy of what they share.
//! 2. Delivery actors, with the `SenderRegistry` assembled from every contribution.
//! 3. The web, last, with the `KindOpsRegistry` and the merged web parts, any missing part
//!    filled by `NotConfigured` ([`WebParts::complete`]).
//!
//! A start module whose unit has not filled it yet has `BUILT = false`, and `run_with` skips it,
//! so a milestone's binary never runs a later milestone's stub. Components start by role
//! ([`ComponentName::role`]); v1 runs every role.
//!
//! Filled by U00b3: this module's items. The start modules are stubs for the units they name.

pub mod backups;
pub mod delivery;
pub mod digests;
pub mod discord;
pub mod discord_bot;
pub mod engine;
pub mod gateway;
pub mod lifecycle;
pub mod retention;
pub mod sources;
pub mod web;
pub mod webhooks;

use std::fmt;
use std::io;
use std::str::FromStr;
use std::sync::Arc;

use polyzing_core::clock::Clock;
use polyzing_core::destination::DestinationKind;
use polyzing_core::enrich::EnrichHook;
use polyzing_core::entitlements::Entitlements;
use polyzing_core::seams::{
    DiscordSetup, HealthView, MarketSearch, NotConfigured, StopSignal, StopTrigger,
    WalletStatusView, stop_signal,
};
use polyzing_delivery::kinds::{DestinationKindOps, DuplicateKind};
use polyzing_delivery::registry::Sender;
use polyzing_engine::engine::EngineHandle;
use polyzing_store::error::{BackendError, StoreError};
use polyzing_store_sqlite::store::SqliteStore;
use secrecy::SecretBox;
use tokio::task::JoinHandle;
use url::Url;

use crate::config::ConfigError;

/// The HKDF subkeys of the master key (A §13). Derived once by `crate::keys`; never logged.
#[derive(Debug)]
pub struct SubKeys {
    /// The key of the `SecretCipher` that seals destination secrets.
    pub aead: SecretBox<[u8; 32]>,
    /// The pepper of API-key HMACs.
    pub api_key_pepper: SecretBox<[u8; 32]>,
}

/// What every component's `start` gets, built by `run_with` before any component starts.
pub struct StartCtx {
    /// The store: the writer, the read pool and the engine's reader behind one value.
    pub store: SqliteStore,
    /// The clock every component reads time from.
    pub clock: Arc<dyn Clock>,
    /// The tenant limits (A §11).
    pub entitlements: Arc<dyn Entitlements>,
    /// The engine's handle; the engine itself runs as the `engine` component.
    pub engine: EngineHandle,
    /// The master key's subkeys.
    pub keys: Arc<SubKeys>,
    /// `POLYZING_PUBLIC_URL`, for "Open in PolyZing" links and snippets (A §7.4).
    pub public_url: Option<Url>,
}

/// A process role: components start by role so a later split is a flag (A §2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    /// Sources, market-state, ingest, the engine and the writer.
    Ingest,
    /// The web server.
    Web,
    /// Delivery actors, the digest closer and the Discord gateway.
    Delivery,
}

impl Role {
    /// Every role; `POLYZING_ROLES=all` runs them all.
    pub const ALL: [Self; 3] = [Self::Ingest, Self::Web, Self::Delivery];

    /// The role's name in `POLYZING_ROLES`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ingest => "ingest",
            Self::Web => "web",
            Self::Delivery => "delivery",
        }
    }
}

/// A name that is not one of [`Role::ALL`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("unknown role {0:?}")]
pub struct UnknownRole(pub String);

impl FromStr for Role {
    type Err = UnknownRole;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|role| role.as_str() == name)
            .ok_or_else(|| UnknownRole(name.to_owned()))
    }
}

/// Every component of milestones 1 to 3.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ComponentName {
    /// The engine task (U13, wired by U25a).
    Engine,
    /// Webhook destinations: their sender and kind operations (U16).
    Webhooks,
    /// Discord webhook destinations: their sender and kind operations (U17).
    Discord,
    /// Discord bot channels, setup helpers and guild auto-claim (U17b, milestone 2).
    DiscordBot,
    /// The digest closer (U23).
    Digests,
    /// The pruner (U24, milestone 2).
    Retention,
    /// Scheduled backups (U25b).
    Backups,
    /// The Polymarket sources and their demand-driven controller (U45, milestone 2).
    Sources,
    /// Market lifecycle and resolutions (U36, milestone 2).
    Lifecycle,
    /// The Discord gateway and its buttons and commands (U19a, milestone 2).
    Gateway,
    /// Delivery actors (U15b, wired by U25a).
    Delivery,
    /// The web server (U25a).
    Web,
}

impl ComponentName {
    /// Every component, in start order.
    pub const ALL: [Self; 12] = [
        Self::Engine,
        Self::Webhooks,
        Self::Discord,
        Self::DiscordBot,
        Self::Digests,
        Self::Retention,
        Self::Backups,
        Self::Sources,
        Self::Lifecycle,
        Self::Gateway,
        Self::Delivery,
        Self::Web,
    ];

    /// The component's name in logs and metrics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Engine => "engine",
            Self::Webhooks => "webhooks",
            Self::Discord => "discord",
            Self::DiscordBot => "discord_bot",
            Self::Digests => "digests",
            Self::Retention => "retention",
            Self::Backups => "backups",
            Self::Sources => "sources",
            Self::Lifecycle => "lifecycle",
            Self::Gateway => "gateway",
            Self::Delivery => "delivery",
            Self::Web => "web",
        }
    }

    /// The role that runs it (A §2): the writer's chores run with ingest, the senders with
    /// delivery.
    #[must_use]
    pub const fn role(self) -> Role {
        match self {
            Self::Engine | Self::Retention | Self::Backups | Self::Sources | Self::Lifecycle => {
                Role::Ingest
            }
            Self::Webhooks
            | Self::Discord
            | Self::DiscordBot
            | Self::Digests
            | Self::Gateway
            | Self::Delivery => Role::Delivery,
            Self::Web => Role::Web,
        }
    }
}

impl fmt::Display for ComponentName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a component's task ended other than by its stop signal.
#[derive(Debug, thiserror::Error)]
pub enum TaskError {
    /// A fatal storage error, which is only an I/O, full-disk or corruption error on commit: the
    /// process exits with code 75 (A §6.7). The engine's `EngineError::Fatal` maps here.
    #[error("fatal storage failure: {0}")]
    Fatal(#[source] StoreError),
    /// Any other failure, the engine's non-fatal `EngineError::Failed` included: the process
    /// stops and exits 1.
    #[error("{0}")]
    Failed(#[source] BackendError),
}

/// One task of a component.
#[derive(Debug)]
pub struct Task {
    /// Its name in logs.
    pub name: &'static str,
    /// Its handle; it ends once the component's stop signal fires, or with an error.
    pub handle: JoinHandle<Result<(), TaskError>>,
}

/// A part of the web that a component provides.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WebPart {
    /// [`DiscordSetup`] (U17b).
    DiscordSetup,
    /// [`HealthView`] (U37 through U45).
    Health,
    /// [`MarketSearch`] (U37 through U45).
    MarketSearch,
    /// The ingest [`EnrichHook`]: the token resolver (U30 through U45).
    Enrich,
    /// [`WalletStatusView`] (U33 and U37 through U45).
    WalletStatus,
}

impl fmt::Display for WebPart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::DiscordSetup => "discord_setup",
            Self::Health => "health",
            Self::MarketSearch => "market_search",
            Self::Enrich => "enrich",
            Self::WalletStatus => "wallet_status",
        })
    }
}

/// Web parts a component provides; each is provided by at most one component.
#[derive(Clone, Default)]
pub struct WebParts {
    /// The Discord bot's setup helpers.
    pub discord_setup: Option<Arc<dyn DiscordSetup>>,
    /// Source health.
    pub health: Option<Arc<dyn HealthView>>,
    /// Market search.
    pub market_search: Option<Arc<dyn MarketSearch>>,
    /// Market enrichment of connector events.
    pub enrich: Option<Arc<dyn EnrichHook>>,
    /// Followed wallets' status.
    pub wallet_status: Option<Arc<dyn WalletStatusView>>,
}

/// Every web part, each from its component or `NotConfigured`.
#[derive(Clone)]
pub struct CompleteWebParts {
    /// The Discord bot's setup helpers.
    pub discord_setup: Arc<dyn DiscordSetup>,
    /// Source health.
    pub health: Arc<dyn HealthView>,
    /// Market search.
    pub market_search: Arc<dyn MarketSearch>,
    /// Market enrichment of connector events.
    pub enrich: Arc<dyn EnrichHook>,
    /// Followed wallets' status.
    pub wallet_status: Arc<dyn WalletStatusView>,
}

/// Takes `mine` or `theirs`, refusing both.
fn one_of<T: ?Sized>(
    part: WebPart,
    mine: Option<Arc<T>>,
    theirs: Option<Arc<T>>,
) -> Result<Option<Arc<T>>, StartError> {
    match (mine, theirs) {
        (Some(_), Some(_)) => Err(StartError::DuplicateWebPart(part)),
        (mine, theirs) => Ok(mine.or(theirs)),
    }
}

impl WebParts {
    /// The parts of `self` and `other` together.
    ///
    /// # Errors
    ///
    /// [`StartError::DuplicateWebPart`] when both provide one part: a wiring bug.
    pub fn merge(self, other: Self) -> Result<Self, StartError> {
        Ok(Self {
            discord_setup: one_of(
                WebPart::DiscordSetup,
                self.discord_setup,
                other.discord_setup,
            )?,
            health: one_of(WebPart::Health, self.health, other.health)?,
            market_search: one_of(
                WebPart::MarketSearch,
                self.market_search,
                other.market_search,
            )?,
            enrich: one_of(WebPart::Enrich, self.enrich, other.enrich)?,
            wallet_status: one_of(
                WebPart::WalletStatus,
                self.wallet_status,
                other.wallet_status,
            )?,
        })
    }

    /// Every part, a missing one filled with `NotConfigured`, which says so on every call.
    #[must_use]
    pub fn complete(self) -> CompleteWebParts {
        CompleteWebParts {
            discord_setup: self
                .discord_setup
                .unwrap_or_else(|| Arc::new(NotConfigured)),
            health: self.health.unwrap_or_else(|| Arc::new(NotConfigured)),
            market_search: self
                .market_search
                .unwrap_or_else(|| Arc::new(NotConfigured)),
            enrich: self.enrich.unwrap_or_else(|| Arc::new(NotConfigured)),
            wallet_status: self
                .wallet_status
                .unwrap_or_else(|| Arc::new(NotConfigured)),
        }
    }
}

/// A started component: its tasks, its stop trigger and what it contributes.
pub struct Component {
    /// Which component.
    pub name: ComponentName,
    /// Asks its tasks to stop; `run_with` triggers components in the shutdown order (A §2).
    pub stop: StopTrigger,
    /// Its tasks.
    pub tasks: Vec<Task>,
    /// Its senders, for the `SenderRegistry`.
    pub senders: Vec<(DestinationKind, Arc<dyn Sender>)>,
    /// Its destination-kind operations, for the `KindOpsRegistry`.
    pub kind_ops: Vec<(DestinationKind, Arc<dyn DestinationKindOps>)>,
    /// Its web parts.
    pub web: WebParts,
}

impl Component {
    /// A component with no tasks or contributions yet, and the stop signal its tasks watch.
    #[must_use]
    pub fn new(name: ComponentName) -> (Self, StopSignal) {
        let (stop, signal) = stop_signal();
        let component = Self {
            name,
            stop,
            tasks: Vec::new(),
            senders: Vec::new(),
            kind_ops: Vec::new(),
            web: WebParts::default(),
        };
        (component, signal)
    }
}

/// Why the app did not start.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    /// The configuration is invalid.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// The store failed to open or migrate.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// An I/O step failed: the instance lock, the key file, the bind address.
    #[error("{what}: {source}")]
    Io {
        /// What was being done.
        what: &'static str,
        /// The error.
        #[source]
        source: io::Error,
    },
    /// Two components contributed one destination kind.
    #[error(transparent)]
    DuplicateKind(#[from] DuplicateKind),
    /// Two components provided one web part.
    #[error("two components provided the {0} web part")]
    DuplicateWebPart(WebPart),
    /// A component failed to start.
    #[error("{name}: {source}")]
    Component {
        /// Which component.
        name: ComponentName,
        /// Why.
        #[source]
        source: BackendError,
    },
}
