//! The process-wide rustls crypto provider.
//!
//! ring is the only crypto provider in the tree (aws-lc is banned in `deny.toml`), and no
//! dependency installs one for us, so rustls cannot pick a default by itself. Every client
//! constructor and every TLS test fake calls [`ensure_provider`] first.

use std::sync::OnceLock;

use rustls::crypto::CryptoProvider;

/// Why the ring provider could not be made the process-wide default.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TlsError {
    /// Something installed a different rustls `CryptoProvider` before `ensure_provider` ran.
    #[error(
        "a different rustls CryptoProvider is already installed process-wide; PolyZing needs ring's default provider"
    )]
    ForeignProvider,
}

static OUTCOME: OnceLock<Result<(), TlsError>> = OnceLock::new();

/// Installs ring's default rustls `CryptoProvider` as the process-wide default.
///
/// Idempotent and cheap after the first call: the first outcome is cached for the life
/// of the process. Ring's default provider being installed already, by anyone, is
/// success.
///
/// # Errors
///
/// [`TlsError::ForeignProvider`] when another provider (or a modified ring provider) was
/// installed before the first call. TLS clients must not be built then, because they
/// would use crypto PolyZing did not choose.
pub fn ensure_provider() -> Result<(), TlsError> {
    OUTCOME.get_or_init(install_ring).clone()
}

fn install_ring() -> Result<(), TlsError> {
    // On failure install_default hands back our provider, not the one installed before.
    if rustls::crypto::ring::default_provider()
        .install_default()
        .is_ok()
    {
        return Ok(());
    }
    match CryptoProvider::get_default() {
        Some(installed) => check_is_ring(installed),
        // Unreachable: install_default fails only when a provider is already set.
        None => Err(TlsError::ForeignProvider),
    }
}

/// rustls offers no identity for providers, so the installed one is compared with ring's
/// default through their `Debug` output, which names every cipher suite, key exchange
/// group, signature algorithm and the random and key sources (`Ring` versus `AwsLcRs`).
fn check_is_ring(installed: &CryptoProvider) -> Result<(), TlsError> {
    let ring = rustls::crypto::ring::default_provider();
    if format!("{installed:?}") == format!("{ring:?}") {
        Ok(())
    } else {
        Err(TlsError::ForeignProvider)
    }
}
