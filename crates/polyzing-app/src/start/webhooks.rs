//! The webhooks component: contributes the webhook `Sender` and `DestinationKindOps` on the egress
//! client (A §7.5, §13); it has no tasks.
//!
//! One `WebhookSender` is both contributions. It seals and opens configs with the master key's
//! AEAD subkey and sends under an egress policy of the configured allowlist, which warns at
//! startup when the allowlist is set.
//!
//! Frozen by U00b3: the signature of `start` and `BUILT`.

use std::sync::Arc;

use polyzing_core::clock::Clock;
use polyzing_core::crypto::SecretCipher;
use polyzing_core::destination::DestinationKind;
use polyzing_delivery::kinds::DestinationKindOps;
use polyzing_delivery::registry::Sender;
use polyzing_delivery::webhook::WebhookSender;
use polyzing_net::egress::EgressPolicy;

use super::{Component, ComponentName, StartCtx, StartError};
use crate::config::webhooks::WebhooksConfig;

/// Whether this component is built: `run_with` starts it only while true.
pub const BUILT: bool = true;

/// Starts this component.
///
/// # Errors
///
/// [`StartError`] when it cannot start.
pub async fn start(ctx: &StartCtx, cfg: &WebhooksConfig) -> Result<Component, StartError> {
    let cipher = SecretCipher::from_bytes(&ctx.keys.aead).map_err(failed)?;
    let policy = policy(cfg, Arc::clone(&ctx.clock))?;
    let webhooks = Arc::new(
        WebhookSender::new(cipher, policy, Arc::clone(&ctx.clock))
            .map_err(failed)?
            .with_render_context(ctx.store.clone(), ctx.public_url.clone()),
    );
    // No tasks, so nothing watches the stop signal.
    let (mut component, _stop) = Component::new(ComponentName::Webhooks);
    let sender: Arc<dyn Sender> = Arc::clone(&webhooks) as Arc<dyn Sender>;
    let kind_ops: Arc<dyn DestinationKindOps> = webhooks;
    component.senders.push((DestinationKind::Webhook, sender));
    component
        .kind_ops
        .push((DestinationKind::Webhook, kind_ops));
    Ok(component)
}

/// The egress policy of `cfg`'s allowlist, resolving through the system resolver.
fn policy(cfg: &WebhooksConfig, clock: Arc<dyn Clock>) -> Result<EgressPolicy, StartError> {
    // A `Cidr` prints as `<address>/<prefix length>`, which always parses as a block.
    let allowlist = cfg
        .allowed_cidrs
        .iter()
        .map(|cidr| cidr.to_string().parse())
        .collect::<Result<Vec<_>, _>>()
        .map_err(failed)?;
    Ok(EgressPolicy::new(allowlist, clock))
}

fn failed(error: impl std::error::Error + Send + Sync + 'static) -> StartError {
    StartError::Component {
        name: ComponentName::Webhooks,
        source: Box::new(error),
    }
}

#[cfg(test)]
mod tests {
    use polyzing_core::clock::UtcMillis;
    use polyzing_testkit::clock::ManualClock;

    use super::*;

    #[test]
    fn the_policy_allows_exactly_the_configured_blocks() {
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(UtcMillis::UNIX_EPOCH));
        let cfg = WebhooksConfig {
            allowed_cidrs: ["127.0.0.1/32", "::ffff:10.0.0.0/104", "fd00::/8"]
                .into_iter()
                .map(|block| block.parse().unwrap())
                .collect(),
        };
        let allowing = policy(&cfg, Arc::clone(&clock)).unwrap();
        let allowed: Vec<String> = allowing
            .allowlist()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(allowed, ["127.0.0.1/32", "::ffff:10.0.0.0/104", "fd00::/8"]);
        let none = policy(&WebhooksConfig::default(), clock).unwrap();
        assert!(none.allowlist().is_empty());
    }
}
