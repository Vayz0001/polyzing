//! The gateway component: the twilight gateway with buttons (U19a) and slash commands (U19) (A
//! §7.4, milestone 2).
//!
//! Without a bot token (`POLYZING_DISCORD_TOKEN_FILE` unset) it starts nothing. With one, a
//! `DiscordBot` of its own locates the gateway through Discord's origin or the admin's
//! `POLYZING_DISCORD_PROXY` origin, and one task keeps shard 0 connected until the stop signal.
//! Button presses act for the instance's default tenant, the self-host tenant that owns the bot's
//! guilds; a guild it does not own is ignored. Mutes the buttons save activate through the
//! engine handle, as the web's saves do.
//!
//! Frozen by U00b3: the signature of `start` and `BUILT`.

use std::sync::Arc;

use polyzing_core::crypto::SecretCipher;
use polyzing_core::seams::EngineControl;
use polyzing_discord::authz::Authorizer;
use polyzing_discord::buttons::Buttons;
use polyzing_discord::gateway::Gateway;
use polyzing_discord::sender::{DiscordBot, DiscordSender, RuleVersions};
use polyzing_store::tenancy::TenantStore as _;

use super::{Component, ComponentName, StartCtx, StartError, Task};
use crate::config::discord::DiscordConfig;
use crate::config::discord_bot::DiscordBotConfig;

/// Whether this component is built: `run_with` starts it only while true. U19a sets it when it
/// fills `start`.
pub const BUILT: bool = true;

/// Starts this component. `discord` carries the admin proxy setting the bot's requests honour.
///
/// # Errors
///
/// [`StartError`] when it cannot start.
pub async fn start(
    ctx: &StartCtx,
    discord: &DiscordConfig,
    bot: &DiscordBotConfig,
) -> Result<Component, StartError> {
    let (mut component, stop) = Component::new(ComponentName::Gateway);
    let Some(file) = &bot.token else {
        return Ok(component);
    };
    let rules: Arc<dyn RuleVersions> = Arc::new(ctx.store.clone());
    let sender = DiscordSender::new(
        SecretCipher::from_bytes(&ctx.keys.aead).map_err(failed)?,
        discord.origin.clone(),
        Arc::clone(&ctx.clock),
        rules,
        ctx.public_url.clone(),
    )
    .map_err(failed)?;
    let discord_bot = Arc::new(DiscordBot::new(Arc::new(sender), file.token.clone()));
    let self_host = ctx.store.ensure_default_tenant(ctx.clock.now()).await?;
    let engine: Arc<dyn EngineControl> = Arc::new(ctx.engine.clone());
    let buttons = Buttons::new(
        ctx.store.clone(),
        engine,
        SecretCipher::from_bytes(&ctx.keys.aead).map_err(failed)?,
        Arc::clone(&ctx.clock),
    );
    let gateway = Arc::new(
        Gateway::new(
            discord_bot,
            file.token.clone(),
            discord.origin.clone(),
            Arc::clone(&ctx.clock),
            Authorizer::new(ctx.store.clone(), self_host),
            buttons,
        )
        .map_err(failed)?,
    );
    let handle = tokio::spawn(async move {
        gateway.run(stop).await;
        Ok(())
    });
    component.tasks.push(Task {
        name: "gateway",
        handle,
    });
    Ok(component)
}

fn failed(error: impl std::error::Error + Send + Sync + 'static) -> StartError {
    StartError::Component {
        name: ComponentName::Gateway,
        source: Box::new(error),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use polyzing_core::clock::UtcMillis;
    use polyzing_core::entitlements::{ConfigEntitlements, Limits};
    use polyzing_engine::engine::Engine;
    use polyzing_net::http::DiscordOrigin;
    use polyzing_store_sqlite::store::SqliteStore;
    use polyzing_testkit::clock::ManualClock;
    use polyzing_testkit::fake_discord::{FakeDiscord, Reply};
    use polyzing_testkit::tempdir::TempDir;
    use secrecy::SecretBox;
    use serde_json::json;

    use super::*;
    use crate::config::Env;
    use crate::config::discord_bot::TOKEN_FILE;
    use crate::start::SubKeys;

    const T0: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);
    /// A token of the shape Discord issues, never a real one.
    const TOKEN: &str = "MTIzNDU2Nzg5MDEyMzQ1Njc4.Zz9fake.fake-signature_part_for_tests";

    async fn ctx(dir: &TempDir) -> StartCtx {
        let clock = Arc::new(ManualClock::new(T0));
        let store = SqliteStore::open(&dir.path().join("polyzing.db"), clock.clone())
            .await
            .unwrap();
        StartCtx {
            store,
            clock,
            entitlements: Arc::new(ConfigEntitlements::new(Limits::default())),
            engine: Engine::new().1,
            keys: Arc::new(SubKeys {
                aead: SecretBox::new(Box::new([7; 32])),
                api_key_pepper: SecretBox::new(Box::new([8; 32])),
            }),
            public_url: None,
        }
    }

    #[tokio::test]
    async fn without_a_token_nothing_starts() {
        let dir = TempDir::new().unwrap();
        let ctx = ctx(&dir).await;
        let component = start(
            &ctx,
            &DiscordConfig::default(),
            &DiscordBotConfig::default(),
        )
        .await
        .unwrap();
        assert!(component.tasks.is_empty());
        assert!(component.senders.is_empty());
        assert!(component.kind_ops.is_empty());
    }

    #[tokio::test]
    async fn with_a_token_it_locates_the_gateway_through_the_proxy_and_stops_on_signal() {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join("discord_token");
        std::fs::write(&file, format!("{TOKEN}\n")).unwrap();
        let bot = DiscordBotConfig::from_env(&Env::from_pairs([(
            TOKEN_FILE,
            file.display().to_string(),
        )]))
        .unwrap();
        let fake = FakeDiscord::spawn().await.unwrap();
        fake.reply([Reply::Status {
            status: 503,
            headers: Vec::new(),
            body: json!({"message": "unavailable"}).to_string(),
        }]);
        let discord = DiscordConfig {
            origin: DiscordOrigin::replacement(&fake.origin()).unwrap(),
        };
        let ctx = ctx(&dir).await;
        let component = start(&ctx, &discord, &bot).await.unwrap();
        let located = tokio::time::timeout(Duration::from_secs(10), fake.wait_for(1))
            .await
            .unwrap();
        assert_eq!(located[0].path, "/api/v10/gateway/bot");
        component.stop.stop();
        for task in component.tasks {
            tokio::time::timeout(Duration::from_secs(10), task.handle)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        }
    }
}
