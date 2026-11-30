//! Webhook egress: `POLYZING_WEBHOOK_ALLOWED_CIDRS`, the admin-only CIDR allowlist inside which
//! webhooks may use plain http, with a startup warning; tests point at loopback through it
//! (A §13).
//!
//! Stub: U16 fills [`WebhooksConfig`] and sets [`BUILT`]. Frozen by U00b3: the names, and the
//! signatures of `from_env` and `redacted`.

use super::{ConfigError, ConfigLine, Env};

/// Whether this section is built: it is parsed only while true. U16 sets it when it fills
/// the section.
pub const BUILT: bool = false;

/// Webhook egress. Fields: U16.
#[derive(Clone, Debug)]
pub struct WebhooksConfig {}

impl WebhooksConfig {
    /// Parses the section from `env`.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] naming the first invalid variable.
    #[expect(clippy::todo, reason = "stub: U16")]
    pub fn from_env(_env: &Env) -> Result<Self, ConfigError> {
        todo!()
    }

    /// The section's variables for `polyzing config check`, secrets redacted.
    #[must_use]
    #[expect(clippy::todo, reason = "stub: U16")]
    pub fn redacted(&self) -> Vec<ConfigLine> {
        todo!()
    }
}
