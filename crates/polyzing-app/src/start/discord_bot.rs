//! The Discord bot component: contributes the bot-channel `Sender` and `DestinationKindOps` and the
//! `discord_setup` web part, and claims guilds at startup on self-host (A §7.4, milestone 2).
//!
//! Without a bot token (`POLYZING_DISCORD_TOKEN_FILE` unset) it contributes nothing, so the web
//! part stays `NotConfigured` and `discord_bot_channel` destinations are refused as not built.
//! With one, a `DiscordBot` of its own sends to Discord's origin or the admin's
//! `POLYZING_DISCORD_PROXY` origin (the Discord component warns while that is set), seals with the
//! master key's AEAD subkey, and reads rule versions from the store. The instance's default tenant
//! is the self-host tenant that claims the bot's guilds; one task claims them at startup, logging
//! and carrying on when Discord cannot be reached, as the setup page claims again when it opens,
//! and then waits for the stop signal.
//!
//! Frozen by U00b3: the signature of `start` and `BUILT`.

use std::sync::Arc;

use polyzing_core::crypto::SecretCipher;
use polyzing_core::destination::DestinationKind;
use polyzing_core::seams::DiscordSetup;
use polyzing_delivery::kinds::DestinationKindOps;
use polyzing_delivery::registry::Sender;
use polyzing_discord::installations::{DiscordBotChannelKind, Installations};
use polyzing_discord::sender::{DiscordBot, DiscordSender, RuleVersions};
use polyzing_discord::setup::BotSetup;
use polyzing_store::tenancy::TenantStore as _;

use super::{Component, ComponentName, StartCtx, StartError, Task, TaskError};
use crate::config::discord::DiscordConfig;
use crate::config::discord_bot::DiscordBotConfig;

/// Whether this component is built: `run_with` starts it only while true.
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
    let (mut component, stop) = Component::new(ComponentName::DiscordBot);
    let Some(file) = &bot.token else {
        return Ok(component);
    };
    let cipher = SecretCipher::from_bytes(&ctx.keys.aead).map_err(failed)?;
    let rules: Arc<dyn RuleVersions> = Arc::new(ctx.store.clone());
    let sender = DiscordSender::new(
        cipher,
        discord.origin.clone(),
        Arc::clone(&ctx.clock),
        rules,
        ctx.public_url.clone(),
    )
    .map_err(failed)?;
    let bot = Arc::new(DiscordBot::new(Arc::new(sender), file.token.clone()));
    let self_host = ctx.store.ensure_default_tenant(ctx.clock.now()).await?;
    let installs = Arc::new(Installations::new(
        ctx.store.clone(),
        Arc::clone(&bot),
        Arc::clone(&ctx.clock),
        self_host,
    ));
    let setup: Arc<dyn DiscordSetup> =
        Arc::new(BotSetup::new(Arc::clone(&installs)).map_err(failed)?);
    let kind: Arc<dyn DestinationKindOps> =
        Arc::new(DiscordBotChannelKind::new(Arc::clone(&installs)));
    let sender: Arc<dyn Sender> = bot;
    component
        .senders
        .push((DestinationKind::DiscordBotChannel, sender));
    component
        .kind_ops
        .push((DestinationKind::DiscordBotChannel, kind));
    component.web.discord_setup = Some(setup);
    let handle = tokio::spawn(async move {
        tokio::select! {
            () = stop.stopped() => return Ok::<(), TaskError>(()),
            claimed = installs.claim_all() => match claimed {
                Ok(owned) => tracing::info!(owned, "discord_bot: claimed the guilds the bot is in"),
                Err(error) => tracing::warn!(
                    %error,
                    "discord_bot: the bot's guilds could not be claimed now; the bot page claims them when it opens"
                ),
            },
        }
        stop.stopped().await;
        Ok(())
    });
    component.tasks.push(Task {
        name: "discord_bot_claim",
        handle,
    });
    Ok(component)
}

fn failed(error: impl std::error::Error + Send + Sync + 'static) -> StartError {
    StartError::Component {
        name: ComponentName::DiscordBot,
        source: Box::new(error),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::net::SocketAddr;
    use std::num::NonZeroU32;
    use std::sync::{Mutex, PoisonError};
    use std::time::Duration;

    use polyzing_core::clock::UtcMillis;
    use polyzing_core::crypto::PasswordHash;
    use polyzing_core::destination::DestinationClass;
    use polyzing_core::entitlements::{ConfigEntitlements, Limits};
    use polyzing_core::event::alert::{
        AlertTransition, TransitionKind, alert_id, delivery_id, transition_id,
    };
    use polyzing_core::event::fact::FactKey;
    use polyzing_core::ids::{DestinationId, EventId, RuleVersion};
    use polyzing_core::rules::ast::{RuleBody, RuleStatus};
    use polyzing_core::rules::catalog::{TriggerKind, example_facts};
    use polyzing_core::rules::policy::Notify;
    use polyzing_core::seams::{BotStatus, DiscordGuildId};
    use polyzing_core::severity::Severity;
    use polyzing_delivery::kinds::{KindOpsRegistry, VerifyOutcome};
    use polyzing_delivery::registry::{SendOutcome, SendRequest};
    use polyzing_engine::engine::Engine;
    use polyzing_net::http::DiscordOrigin;
    use polyzing_store::auth::{AuditActor, UserStore as _};
    use polyzing_store::discord::DiscordInstallationStore as _;
    use polyzing_store::outbox::{ClaimedDelivery, DeliveryContent};
    use polyzing_store::rules::{
        AllowedMentions, DestinationStore as _, NewDestination, RuleStore as _, SealedConfig,
    };
    use polyzing_store_sqlite::store::SqliteStore;
    use polyzing_testkit::clock::ManualClock;
    use polyzing_testkit::fake_discord::{FakeDiscord, Reply};
    use polyzing_testkit::tempdir::TempDir;
    use secrecy::SecretBox;
    use serde_json::json;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;
    use crate::config::Env;
    use crate::config::core::{BIND, CoreConfig, DATA_DIR};
    use crate::config::discord_bot::TOKEN_FILE;
    use crate::start::SubKeys;

    const T0: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);
    /// A token of the shape Discord issues, never a real one.
    const TOKEN: &str = "MTIzNDU2Nzg5MDEyMzQ1Njc4.Zz9fake.fake-signature_part_for_tests";
    const TOKEN_PART: &str = "fake-signature_part_for_tests";

    /// Every log line, kept for the test to read.
    #[derive(Clone, Default)]
    struct Logs(Arc<Mutex<Vec<u8>>>);

    impl Write for Logs {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Logs {
        fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap_or_else(PoisonError::into_inner))
                .into_owned()
        }
    }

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
    async fn without_a_token_nothing_is_contributed() {
        let dir = TempDir::new().unwrap();
        let ctx = ctx(&dir).await;
        let component = start(
            &ctx,
            &DiscordConfig::default(),
            &DiscordBotConfig::default(),
        )
        .await
        .unwrap();
        assert!(component.senders.is_empty());
        assert!(component.kind_ops.is_empty());
        assert!(component.tasks.is_empty());
        assert!(component.web.discord_setup.is_none());
    }

    #[tokio::test]
    async fn the_token_never_reaches_a_log_line_or_a_debug() {
        let logs = Logs::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .finish();
        let _logging = tracing::subscriber::set_default(subscriber);

        let dir = TempDir::new().unwrap();
        let file = dir.path().join("discord_token");
        std::fs::write(&file, format!("{TOKEN}\n")).unwrap();
        let bot = DiscordBotConfig::from_env(&Env::from_pairs([(
            TOKEN_FILE,
            file.display().to_string(),
        )]))
        .unwrap();
        let fake = FakeDiscord::spawn().await.unwrap();
        let unauthorized = || Reply::Status {
            status: 401,
            headers: Vec::new(),
            body: json!({"message": "401: Unauthorized", "code": 0}).to_string(),
        };
        fake.reply([unauthorized(), unauthorized(), unauthorized()]);
        let discord = DiscordConfig {
            origin: DiscordOrigin::replacement(&fake.origin()).unwrap(),
        };
        let ctx = ctx(&dir).await;
        let mut component = start(&ctx, &discord, &bot).await.unwrap();
        // The startup claim, refused.
        tokio::time::timeout(Duration::from_secs(10), fake.wait_for(1))
            .await
            .unwrap();
        let setup = component.web.discord_setup.clone().unwrap();
        let BotStatus::Ready { invite_url } = setup.status() else {
            unreachable!("a configured bot is ready");
        };
        let tenant = ctx.store.ensure_default_tenant(T0).await.unwrap();
        assert!(setup.guilds(tenant).await.is_err());
        let (_, kind) = component.kind_ops.pop().unwrap();
        let refused = kind
            .prepare(
                tenant,
                polyzing_core::ids::DestinationId::new(T0),
                &json!({"guild_id": "1", "channel_id": "2"}),
                None,
            )
            .await;
        component.stop.stop();
        for task in component.tasks {
            task.handle.await.unwrap().unwrap();
        }

        let logged = logs.text();
        assert!(logged.contains("401"), "the refusals are logged: {logged}");
        for shown in [
            logged,
            format!("{bot:?} {:?}", bot.redacted()),
            format!("{refused:?}"),
            invite_url.to_string(),
            format!("{:?}", setup.status()),
        ] {
            assert!(!shown.contains(TOKEN_PART), "{shown}");
        }
    }

    /// `request` sent to `addr` on a connection of its own, and the whole answer.
    async fn http(addr: SocketAddr, request: &str) -> String {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).await.unwrap();
        String::from_utf8_lossy(&answer).into_owned()
    }

    #[tokio::test]
    async fn the_bot_page_of_a_real_configuration_never_shows_the_token() {
        const PASSWORD: &str = "correct horse battery staple";
        let dir = TempDir::new().unwrap();
        let file = dir.path().join("discord_token");
        std::fs::write(&file, format!("{TOKEN}\n")).unwrap();
        let bot = DiscordBotConfig::from_env(&Env::from_pairs([(
            TOKEN_FILE,
            file.display().to_string(),
        )]))
        .unwrap();
        let fake = FakeDiscord::spawn().await.unwrap();
        let guilds = || Reply::Status {
            status: 200,
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            body: json!([{"id": "1100000000000000001", "name": "Trading desk"}]).to_string(),
        };
        // The startup claim, then the page's listing.
        fake.reply([guilds(), guilds()]);
        let discord = DiscordConfig {
            origin: DiscordOrigin::replacement(&fake.origin()).unwrap(),
        };
        let ctx = ctx(&dir).await;
        let tenant = ctx.store.ensure_default_tenant(T0).await.unwrap();
        let password = PasswordHash::hash(&PASSWORD.to_owned().into()).unwrap();
        ctx.store
            .create_owner(tenant, &password, AuditActor::System, T0)
            .await
            .unwrap();
        let mut component = start(&ctx, &discord, &bot).await.unwrap();
        tokio::time::timeout(Duration::from_secs(10), fake.wait_for(1))
            .await
            .unwrap();
        let core = CoreConfig::from_env(&Env::from_pairs([
            (DATA_DIR, dir.path().display().to_string()),
            (BIND, "127.0.0.1:0".to_owned()),
        ]))
        .unwrap();
        let kinds =
            KindOpsRegistry::from_contributions(std::mem::take(&mut component.kind_ops)).unwrap();
        let web = crate::start::web::start(
            &ctx,
            &core,
            std::mem::take(&mut component.web).complete(),
            kinds,
            crate::telemetry::metrics(),
        )
        .await
        .unwrap();
        let addr = web.local_addr;

        let form = format!("password={}", PASSWORD.replace(' ', "+"));
        let login = http(
            addr,
            &format!(
                "POST /login HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}",
                form.len()
            ),
        )
        .await;
        let session = login
            .lines()
            .filter_map(|line| line.split_once(':'))
            .filter(|(name, _)| name.eq_ignore_ascii_case("set-cookie"))
            .find_map(|(_, value)| value.trim().strip_prefix("__Host-pz_session="))
            .and_then(|rest| rest.split(';').next())
            .map(str::to_owned);
        assert!(session.is_some(), "no session cookie: {login}");
        let session = session.unwrap();
        let page = http(
            addr,
            &format!(
                "GET /discord HTTP/1.1\r\nHost: {addr}\r\nCookie: __Host-pz_session={session}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        web.component.stop.stop();
        component.stop.stop();
        for task in web.component.tasks.into_iter().chain(component.tasks) {
            task.handle.await.unwrap().unwrap();
        }

        assert!(page.starts_with("HTTP/1.1 200"), "{page}");
        assert!(page.contains("Add the bot to a server"), "{page}");
        assert!(page.contains("Trading desk"), "{page}");
        assert!(!page.contains(TOKEN_PART), "{page}");
        assert!(!page.contains("Zz9fake"), "{page}");
    }

    #[tokio::test]
    async fn a_send_and_a_verify_never_log_the_token() {
        const GUILD: u64 = 1_100_000_000_000_000_001;
        const CHANNEL: u64 = 1_110_000_000_000_000_001;
        let logs = Logs::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .finish();
        let _logging = tracing::subscriber::set_default(subscriber);

        let dir = TempDir::new().unwrap();
        let file = dir.path().join("discord_token");
        std::fs::write(&file, format!("{TOKEN}\n")).unwrap();
        let bot = DiscordBotConfig::from_env(&Env::from_pairs([(
            TOKEN_FILE,
            file.display().to_string(),
        )]))
        .unwrap();
        let fake = FakeDiscord::spawn().await.unwrap();
        let ok = |body: serde_json::Value| Reply::Status {
            status: 200,
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            body: body.to_string(),
        };
        let unauthorized = || Reply::Status {
            status: 401,
            headers: Vec::new(),
            body: json!({"message": "401: Unauthorized", "code": 0}).to_string(),
        };
        let everyone = GUILD.to_string();
        fake.reply([
            // The startup claim.
            ok(json!([{"id": everyone, "name": "Trading desk"}])),
            // Prepare: the channel, the bot's user, the guild and the bot's member.
            ok(json!({"id": CHANNEL.to_string(), "type": 0, "guild_id": everyone})),
            ok(json!({"id": "123456789012345678"})),
            ok(json!({"id": everyone, "owner_id": "1", "roles": [
                {"id": everyone, "permissions": "19456"},
            ]})),
            ok(json!({"roles": []})),
            // The verify and the send, refused.
            unauthorized(),
            unauthorized(),
        ]);
        let discord = DiscordConfig {
            origin: DiscordOrigin::replacement(&fake.origin()).unwrap(),
        };
        let ctx = ctx(&dir).await;
        let tenant = ctx.store.ensure_default_tenant(T0).await.unwrap();
        let mut component = start(&ctx, &discord, &bot).await.unwrap();
        tokio::time::timeout(Duration::from_secs(10), fake.wait_for(1))
            .await
            .unwrap();
        let (_, kind) = component.kind_ops.pop().unwrap();
        let (_, sender) = component.senders.pop().unwrap();
        // The startup claim may still be writing; claiming again is harmless.
        ctx.store
            .claim_guilds(tenant, &[DiscordGuildId::new(GUILD)], T0)
            .await
            .unwrap();

        let id = DestinationId::new(T0);
        let config = json!({"guild_id": everyone, "channel_id": CHANNEL.to_string()});
        let prepared = kind.prepare(tenant, id, &config, None).await.unwrap();
        let new = NewDestination {
            id,
            kind: DestinationKind::DiscordBotChannel,
            class: DestinationClass::Human,
            name: "Alerts".parse().unwrap(),
            auto_route: false,
            config: SealedConfig {
                sealed: prepared.sealed,
                target: prepared.target,
            },
            mentions: AllowedMentions::default(),
            digest_every: None,
            digest_max_items: None,
            default_format: None,
            quiet_schedule: None,
        };
        ctx.store
            .create_destination(tenant, &new, &Limits::default(), AuditActor::System, T0)
            .await
            .unwrap();
        let destination = ctx.store.destination(tenant, id).await.unwrap().unwrap();
        let body: RuleBody = serde_json::from_value(json!({
            "schema": "polyzing.rule/v1",
            "name": "Ops",
            "trigger": {"kind": "system"},
            "routes": [{"destination": id}],
        }))
        .unwrap();
        let saved = ctx
            .store
            .create_rule(tenant, &body, RuleStatus::Active, &Limits::default(), T0)
            .await
            .unwrap();
        let fact = FactKey::event(EventId::new(T0));
        let alert = alert_id(tenant, saved.rule, &fact);
        let transition = AlertTransition {
            alert_id: alert,
            id: transition_id(alert, NonZeroU32::MIN),
            n: NonZeroU32::MIN,
            kind: TransitionKind::Fired,
            at: T0,
            rule_id: saved.rule,
            rule_version: RuleVersion::FIRST,
            severity: Severity::Warn,
            facts: example_facts(TriggerKind::System).unwrap(),
            corrects: None,
        };
        let row = ClaimedDelivery {
            tenant,
            id: delivery_id(transition.id, id),
            destination: id,
            destination_generation: destination.config_generation,
            render_spec: json!({"class": "human", "style": "compact", "fields": ["event.kind"]}),
            notify: Notify::Push,
            attempts: 0,
            created_at: T0,
            queued_at: T0,
            lease_until: T0.saturating_add(Duration::from_secs(60)),
            event: None,
            content: DeliveryContent::Transition(transition),
        };

        let verified = kind.verify(tenant, &destination).await;
        let sent = sender
            .send(SendRequest {
                tenant,
                destination: &destination,
                delivery: &row,
                now: T0,
            })
            .await;
        component.stop.stop();
        for task in component.tasks {
            task.handle.await.unwrap().unwrap();
        }

        let posts: Vec<String> = fake
            .received()
            .iter()
            .filter(|request| request.method == "POST")
            .map(|request| request.path.clone())
            .collect();
        let messages = format!("/api/v10/channels/{CHANNEL}/messages");
        assert_eq!(posts, [messages.clone(), messages], "a verify and a send");
        assert!(
            matches!(verified, VerifyOutcome::Failed { .. }),
            "{verified:?}"
        );
        assert!(matches!(sent, SendOutcome::Permanent { .. }), "{sent:?}");
        let logged = logs.text();
        assert!(!logged.is_empty());
        for shown in [logged, format!("{verified:?} {sent:?}")] {
            assert!(!shown.contains(TOKEN_PART), "{shown}");
            assert!(!shown.contains("Zz9fake"), "{shown}");
        }
    }
}
