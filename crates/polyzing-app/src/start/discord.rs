//! The Discord component: contributes the Discord webhook `Sender` and `DestinationKindOps` (A
//! §7.4); it has no tasks.
//!
//! One `DiscordSender` sends deliveries and the kind's test messages. It seals and opens configs
//! with the master key's AEAD subkey, reads rule versions from the store, links to
//! `POLYZING_PUBLIC_URL` when it is set, and sends to Discord's origin or the admin's
//! `POLYZING_DISCORD_PROXY` origin, with a startup warning while that is set.
//!
//! Frozen by U00b3: the signature of `start` and `BUILT`.

use std::sync::Arc;

use polyzing_core::crypto::SecretCipher;
use polyzing_core::destination::DestinationKind;
use polyzing_delivery::kinds::DestinationKindOps;
use polyzing_delivery::registry::Sender;
use polyzing_discord::sender::{DiscordSender, RuleVersions};
use polyzing_discord::webhook::DiscordWebhookKind;

use super::{Component, ComponentName, StartCtx, StartError};
use crate::config::discord::{DiscordConfig, PROXY};

/// Whether this component is built: `run_with` starts it only while true.
pub const BUILT: bool = true;

/// Starts this component.
///
/// # Errors
///
/// [`StartError`] when it cannot start.
pub async fn start(ctx: &StartCtx, cfg: &DiscordConfig) -> Result<Component, StartError> {
    let cipher = SecretCipher::from_bytes(&ctx.keys.aead).map_err(failed)?;
    if cfg.origin.is_replaced() {
        tracing::warn!(
            origin = %cfg.origin,
            "{PROXY} is set: every Discord request goes to this origin instead of Discord"
        );
    }
    let rules: Arc<dyn RuleVersions> = Arc::new(ctx.store.clone());
    let sender = Arc::new(
        DiscordSender::new(
            cipher,
            cfg.origin.clone(),
            Arc::clone(&ctx.clock),
            rules,
            ctx.public_url.clone(),
        )
        .map_err(failed)?,
    );
    let kind_ops: Arc<dyn DestinationKindOps> =
        Arc::new(DiscordWebhookKind::new(Arc::clone(&sender)));
    // No tasks, so nothing watches the stop signal.
    let (mut component, _stop) = Component::new(ComponentName::Discord);
    let sender: Arc<dyn Sender> = sender;
    component
        .senders
        .push((DestinationKind::DiscordWebhook, sender));
    component
        .kind_ops
        .push((DestinationKind::DiscordWebhook, kind_ops));
    Ok(component)
}

fn failed(error: impl std::error::Error + Send + Sync + 'static) -> StartError {
    StartError::Component {
        name: ComponentName::Discord,
        source: Box::new(error),
    }
}
