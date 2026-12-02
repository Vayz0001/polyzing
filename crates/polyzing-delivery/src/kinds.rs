//! What a destination kind provides to the generic destinations API (U21c), and the registry
//! that maps each kind to its provider (BUILD-PLAN U00b3).
//!
//! Webhooks (U16), Discord webhooks (U17) and Discord bot channels (U17b) each implement
//! [`DestinationKindOps`]; the component that builds a kind contributes it, and the app makes a
//! [`KindOpsRegistry`] of every contribution. The same [`KindRegistry`] holds the senders
//! (`crate::registry::SenderRegistry`). Filled by U00b3.

use std::fmt;
use std::sync::Arc;

use futures_util::future::BoxFuture;
use polyzing_core::destination::{DestinationClass, DestinationKind};
use polyzing_core::ids::{DestinationId, TenantId};
use polyzing_store::error::StoreError;
use polyzing_store::rules::StoredDestination;
use secrecy::SecretString;

/// One problem with a destination config, for a `/validation` problem (A §8.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigProblem {
    /// A JSON pointer into the config, such as `/url`.
    pub pointer: String,
    /// What is wrong, in words for the user. Never echoes a secret.
    pub detail: String,
}

/// A destination config, parsed, checked and sealed, ready for the destinations store.
#[derive(Debug)]
pub struct PreparedConfig {
    /// The whole kind config, secrets included, sealed with the instance's `SecretCipher` (A §13):
    /// stored as `config_enc`.
    pub sealed: Vec<u8>,
    /// The secret-free target to store for the selected class.
    pub target: ConfigTarget,
    /// The config as the API and pages show it, secrets masked.
    pub public: serde_json::Value,
    /// A secret to show once, in the create or rotate response only: a webhook's `whsec_`
    /// signing secret. `None` for kinds whose secret the user supplied.
    pub reveal: Option<SecretString>,
}

/// The target key whose changes invalidate queued deliveries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigTarget {
    /// All classes use the same target key.
    Endpoint(String),
    /// The target depends on the selected class, which determines which rows can be sent.
    ByClass {
        /// A Machine-class destination's target.
        machine: String,
        /// A Human-class destination's target.
        human: String,
    },
}

impl ConfigTarget {
    /// Select the target for the class being saved.
    #[must_use]
    pub fn for_class(self, class: DestinationClass) -> String {
        match self {
            Self::Endpoint(target) => target,
            Self::ByClass { machine, human } => match class {
                DestinationClass::Machine => machine,
                DestinationClass::Human => human,
            },
        }
    }
}

impl From<String> for ConfigTarget {
    fn from(target: String) -> Self {
        Self::Endpoint(target)
    }
}

/// Why a destination config was refused.
#[derive(Debug, thiserror::Error)]
pub enum PrepareError {
    /// The config is invalid: unknown fields, a URL the egress policy refuses, a Discord webhook
    /// URL with another host, a guild the tenant does not own. The API answers 422 with these
    /// pointers.
    #[error("the destination config is invalid")]
    Invalid(Vec<ConfigProblem>),
    /// A lookup the check needs failed for now, such as DNS for a webhook host; trying again
    /// later can succeed.
    #[error("the destination config could not be checked: {0}")]
    Unavailable(String),
    /// The store failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// A sealed config that cannot be opened: the master key changed or the blob is damaged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("the destination config cannot be opened")]
pub struct ConfigUnreadable;

/// The result of verifying a destination (`POST /v1/destinations/{id}/verify`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifyOutcome {
    /// The receiver accepted the test message: a signed `ping` for a webhook, a test message
    /// for Discord.
    Verified,
    /// It did not; `detail` says why, such as an HTTP status, without secrets.
    Failed {
        /// Why, for the user.
        detail: String,
    },
}

/// What one destination kind provides to the generic destinations API (U21c).
pub trait DestinationKindOps: Send + Sync {
    /// Parses and checks a config as the API received it, with unknown fields rejected, and seals
    /// it for `tenant`'s destination `id`. For a new destination the caller mints `id`
    /// (`DestinationId::new(now)`), never from the request, and stores it as `NewDestination::id`.
    /// `current` is the stored destination when the config of an existing one changes, so a kind
    /// can keep what the request leaves out, such as a webhook's signing secret; a `current` whose
    /// id is not `id` is refused as [`PrepareError::Invalid`] before anything is opened.
    fn prepare<'a>(
        &'a self,
        tenant: TenantId,
        id: DestinationId,
        config: &'a serde_json::Value,
        current: Option<&'a StoredDestination>,
    ) -> BoxFuture<'a, Result<PreparedConfig, PrepareError>>;

    /// `tenant`'s stored destination's config as the API and pages show it, secrets masked.
    ///
    /// # Errors
    ///
    /// [`ConfigUnreadable`] when the sealed config cannot be opened, as for a destination of
    /// another tenant.
    fn public_config(
        &self,
        tenant: TenantId,
        destination: &StoredDestination,
    ) -> Result<serde_json::Value, ConfigUnreadable>;

    /// Sends a test message to the destination and reports what the receiver did.
    fn verify<'a>(
        &'a self,
        tenant: TenantId,
        destination: &'a StoredDestination,
    ) -> BoxFuture<'a, VerifyOutcome>;
}

/// Two contributions for one destination kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("two components contributed the {0:?} destination kind")]
pub struct DuplicateKind(pub DestinationKind);

/// One provider per destination kind, assembled once at startup from the components'
/// contributions. A kind with no provider is not built, or not configured, in this process.
pub struct KindRegistry<T: ?Sized> {
    /// In contribution order; at most one entry per kind, and there are only a few kinds.
    by_kind: Vec<(DestinationKind, Arc<T>)>,
}

impl<T: ?Sized> KindRegistry<T> {
    /// The registry of `contributions`.
    ///
    /// # Errors
    ///
    /// [`DuplicateKind`] when two contributions name one kind: a wiring bug, refused at startup.
    pub fn from_contributions<I>(contributions: I) -> Result<Self, DuplicateKind>
    where
        I: IntoIterator<Item = (DestinationKind, Arc<T>)>,
    {
        let mut by_kind: Vec<(DestinationKind, Arc<T>)> = Vec::new();
        for (kind, provider) in contributions {
            if by_kind.iter().any(|(known, _)| *known == kind) {
                return Err(DuplicateKind(kind));
            }
            by_kind.push((kind, provider));
        }
        Ok(Self { by_kind })
    }

    /// The provider of `kind`, if one was contributed.
    #[must_use]
    pub fn get(&self, kind: DestinationKind) -> Option<&Arc<T>> {
        self.by_kind
            .iter()
            .find(|(known, _)| *known == kind)
            .map(|(_, provider)| provider)
    }

    /// The kinds with a provider, in contribution order.
    pub fn kinds(&self) -> impl Iterator<Item = DestinationKind> + '_ {
        self.by_kind.iter().map(|(kind, _)| *kind)
    }
}

impl<T: ?Sized> Clone for KindRegistry<T> {
    fn clone(&self) -> Self {
        Self {
            by_kind: self.by_kind.clone(),
        }
    }
}

impl<T: ?Sized> fmt::Debug for KindRegistry<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.kinds()).finish()
    }
}

/// The destination-kind operations of every kind built in this process.
pub type KindOpsRegistry = KindRegistry<dyn DestinationKindOps>;
