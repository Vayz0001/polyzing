//! The process-wide rustls crypto provider.
//!
//! ring is the only crypto provider in the tree (aws-lc is banned in `deny.toml`). Every
//! client constructor and every TLS test fake calls [`ensure_provider`] first, before
//! anything builds a rustls config: rustls installs a provider on its own when a config
//! is built first, and `ensure_provider` then refuses to vouch for it.

use std::sync::OnceLock;

/// Why PolyZing's ring provider is not the process-wide default.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TlsError {
    /// Some other code installed a rustls `CryptoProvider` before `ensure_provider`
    /// first ran, so the provider in use is not one PolyZing installed.
    #[error(
        "a rustls CryptoProvider was installed process-wide before ensure_provider ran; PolyZing only trusts the ring provider it installs itself"
    )]
    ProviderPreinstalled,
}

static OUTCOME: OnceLock<Result<(), TlsError>> = OnceLock::new();

/// Installs ring's default rustls `CryptoProvider` as the process-wide default.
///
/// Succeeds only when this function itself installed the provider. Idempotent: the first
/// outcome is cached for the life of the process, and concurrent first calls install
/// exactly once.
///
/// # Errors
///
/// [`TlsError::ProviderPreinstalled`] when any provider, even ring's unchanged default,
/// was installed by other code before the first call. rustls gives providers no identity,
/// so a provider PolyZing did not install cannot be shown to be ring's. TLS clients must
/// not be built then.
pub fn ensure_provider() -> Result<(), TlsError> {
    OUTCOME.get_or_init(install_ring).clone()
}

fn install_ring() -> Result<(), TlsError> {
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_ours| TlsError::ProviderPreinstalled)
}
