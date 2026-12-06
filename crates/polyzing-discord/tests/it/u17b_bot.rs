//! U17b: bot channels, guild admission and the setup listings against the fake Discord.
//!
//! Each test builds a `DiscordBot` over a `ManualClock`, rule versions the test supplies, the
//! SQLite store's installations and a `FakeDiscord` on loopback that replaces Discord's origin, as
//! `POLYZING_DISCORD_PROXY` does. The fake answers the bot's calls from a script, in order, and
//! records each; an unscripted call gets its 404. Tenant A is the instance's default (self-host)
//! tenant, B a second one. One test reads the raw request on a loopback socket to see the
//! `Authorization` header, which the fake does not record.

use std::collections::HashMap;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use futures_util::future::BoxFuture;
use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::crypto::MasterKey;
use polyzing_core::destination::{DestinationClass, DestinationKind, DestinationStatus};
use polyzing_core::event::alert::{
    AlertTransition, TransitionKind, alert_id, delivery_id, transition_id,
};
use polyzing_core::event::fact::FactKey;
use polyzing_core::ids::{DestinationId, EventId, RuleId, RuleVersion, StateGeneration, TenantId};
use polyzing_core::rules::ast::{MentionId, RuleBody};
use polyzing_core::rules::catalog::{TriggerKind, example_facts};
use polyzing_core::rules::policy::Notify;
use polyzing_core::seams::{DiscordGuildId, DiscordSetup, DiscordSetupError};
use polyzing_core::severity::Severity;
use polyzing_delivery::kinds::{DestinationKindOps, PrepareError, PreparedConfig, VerifyOutcome};
use polyzing_delivery::registry::{FailureScope, SendOutcome, SendRequest, Sender};
use polyzing_discord::installations::{DiscordBotChannelKind, Installations};
use polyzing_discord::sender::{BotToken, BotTokenError, DiscordBot, DiscordSender, RuleVersions};
use polyzing_discord::setup::BotSetup;
use polyzing_discord::webhook::TEST_MESSAGE;
use polyzing_net::http::DiscordOrigin;
use polyzing_store::discord::DiscordInstallationStore as _;
use polyzing_store::error::StoreResult;
use polyzing_store::outbox::{ClaimedDelivery, DeliveryContent, DeliveryError};
use polyzing_store::rules::{AllowedMentions, StoredDestination, StoredRuleVersion};
use polyzing_store::tenancy::{TenantSlug, TenantStore as _};
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::fake_discord::{FakeDiscord, Received, Reply};
use polyzing_testkit::tempdir::TempDir;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// 2025-11-24T16:00:00Z.
const T0: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);

/// How long a test waits, in real time, for what it expects.
const PATIENCE: Duration = Duration::from_secs(10);

/// A token of the shape Discord issues, never a real one: its first part is the base64 of
/// 123456789012345678, the bot's id.
const TOKEN: &str = "MTIzNDU2Nzg5MDEyMzQ1Njc4.Zz9fake.fake-signature_part_for_tests";
/// A part of [`TOKEN`] only the token holds.
const TOKEN_PART: &str = "fake-signature_part_for_tests";
const APPLICATION: u64 = 123_456_789_012_345_678;

const GUILD_A: u64 = 1_100_000_000_000_000_001;
const GUILD_B: u64 = 1_100_000_000_000_000_002;
const CHANNEL_A: u64 = 1_110_000_000_000_000_001;
const CHANNEL_B: u64 = 1_110_000_000_000_000_002;
const MESSAGE: u64 = 1_300_000_000_000_000_077;

// --- Rule versions -----------------------------------------------------------------------------

/// Rule versions the test sets; a missing one is `None`.
#[derive(Default)]
struct FakeRules {
    versions: Mutex<HashMap<(RuleId, RuleVersion), StoredRuleVersion>>,
}

impl RuleVersions for FakeRules {
    fn rule_version(
        &self,
        _tenant: TenantId,
        rule: RuleId,
        version: RuleVersion,
    ) -> BoxFuture<'_, StoreResult<Option<StoredRuleVersion>>> {
        let found = self
            .versions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(rule, version))
            .cloned();
        Box::pin(async move { Ok(found) })
    }
}

// --- The harness -------------------------------------------------------------------------------

struct Harness {
    /// The key every bot of the test seals and opens configs with.
    key: MasterKey,
    clock: ManualClock,
    rules: Arc<FakeRules>,
    store: SqliteStore,
    bot: Arc<DiscordBot>,
    installs: Arc<Installations<SqliteStore>>,
    kind: DiscordBotChannelKind<SqliteStore>,
    setup: BotSetup<SqliteStore>,
    fake: FakeDiscord,
    a: TenantId,
    b: TenantId,
    _dir: TempDir,
}

#[cfg(test)]
fn bot_on(
    origin: DiscordOrigin,
    clock: &ManualClock,
    rules: &Arc<FakeRules>,
    key: &MasterKey,
) -> DiscordBot {
    let sender = DiscordSender::new(
        key.secret_cipher().unwrap(),
        origin,
        Arc::new(clock.clone()),
        Arc::clone(rules) as Arc<dyn RuleVersions>,
        None,
    )
    .unwrap();
    DiscordBot::new(Arc::new(sender), BotToken::parse(TOKEN).unwrap())
}

#[cfg(test)]
async fn harness() -> Harness {
    let dir = TempDir::new().unwrap();
    let clock = ManualClock::new(T0);
    let store = SqliteStore::open(&dir.path().join("polyzing.db"), Arc::new(clock.clone()))
        .await
        .unwrap();
    let a = store.ensure_default_tenant(T0).await.unwrap();
    let b = store
        .create_tenant(&TenantSlug::new("second").unwrap(), T0)
        .await
        .unwrap();
    let fake = FakeDiscord::spawn().await.unwrap();
    let rules = Arc::new(FakeRules::default());
    let origin = DiscordOrigin::replacement(&fake.origin()).unwrap();
    let key = MasterKey::generate().unwrap();
    let bot = Arc::new(bot_on(origin, &clock, &rules, &key));
    let installs = Arc::new(Installations::new(
        store.clone(),
        Arc::clone(&bot),
        Arc::new(clock.clone()),
        a,
    ));
    Harness {
        kind: DiscordBotChannelKind::new(Arc::clone(&installs)),
        setup: BotSetup::new(Arc::clone(&installs)).unwrap(),
        key,
        clock,
        rules,
        store,
        bot,
        installs,
        fake,
        a,
        b,
        _dir: dir,
    }
}

fn guild(id: u64) -> DiscordGuildId {
    DiscordGuildId::new(id)
}

fn reply(status: u16, body: &Value) -> Reply {
    Reply::Status {
        status,
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        body: body.to_string(),
    }
}

fn guilds_reply(ids: &[(u64, &str)]) -> Reply {
    let guilds: Vec<Value> = ids
        .iter()
        .map(|(id, name)| json!({"id": id.to_string(), "name": name, "permissions": "0"}))
        .collect();
    reply(200, &Value::from(guilds))
}

fn channel_reply(channel: u64, guild: u64, kind: u8) -> Reply {
    reply(
        200,
        &json!({"id": channel.to_string(), "type": kind, "guild_id": guild.to_string(), "name": "alerts", "permission_overwrites": []}),
    )
}

/// The bot's user and its role in every guild, and a role that is not the bot's.
const BOT_USER: u64 = APPLICATION;
const BOT_ROLE: u64 = 1_200_000_000_000_000_001;
const OTHER_ROLE: u64 = 1_200_000_000_000_000_002;
/// View Channel, Send Messages and Embed Links, as Discord writes permissions.
const POST: &str = "19456";

fn channel_with(channel: u64, guild: u64, overwrites: &Value) -> Reply {
    reply(
        200,
        &json!({
            "id": channel.to_string(),
            "type": 0,
            "guild_id": guild.to_string(),
            "name": "alerts",
            "permission_overwrites": overwrites,
        }),
    )
}

/// What the bot reads of itself in `guild` to know where it may post: its user, the guild's roles
/// (@everyone allowed to post) and its member, holding `BOT_ROLE`.
fn membership(guild: u64) -> [Reply; 3] {
    [
        reply(
            200,
            &json!({"id": BOT_USER.to_string(), "username": "polyzing", "bot": true}),
        ),
        reply(
            200,
            &json!([
                {"id": guild.to_string(), "name": "@everyone", "permissions": POST, "position": 0},
                {"id": BOT_ROLE.to_string(), "name": "PolyZing", "permissions": "0", "position": 1},
                {"id": OTHER_ROLE.to_string(), "name": "Readers", "permissions": "0", "position": 2},
            ]),
        ),
        reply(
            200,
            &json!({"roles": [BOT_ROLE.to_string()], "joined_at": "2025-11-24T16:00:00Z"}),
        ),
    ]
}

/// `GET /guilds/{guild}`, small, owned by `owner`.
fn guild_of(guild: u64, owner: u64) -> Reply {
    reply(
        200,
        &json!({"id": guild.to_string(), "name": "Alpha", "owner_id": owner.to_string()}),
    )
}

fn config(guild: u64, channel: u64) -> Value {
    json!({"guild_id": guild.to_string(), "channel_id": channel.to_string()})
}

fn ids(ids: &[u64]) -> Vec<MentionId> {
    ids.iter().copied().map(MentionId::new).collect()
}

/// The pointers of an `Invalid` refusal, or a line saying what came instead.
fn pointers(prepared: Result<PreparedConfig, PrepareError>) -> Vec<String> {
    match prepared {
        Err(PrepareError::Invalid(problems)) => problems
            .into_iter()
            .map(|problem| problem.pointer)
            .collect(),
        other => vec![format!("not refused as invalid: {other:?}")],
    }
}

fn paths(received: &[Received]) -> Vec<String> {
    received
        .iter()
        .map(|request| format!("{} {}", request.method, request.path))
        .collect()
}

#[cfg(test)]
async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(PATIENCE, future).await.unwrap()
}

#[cfg(test)]
impl Harness {
    /// Claims the bot's guilds, `listed`, for A as startup does.
    async fn claim(&self, listed: &[(u64, &str)]) -> usize {
        self.fake.reply([guilds_reply(listed)]);
        within(self.installs.claim_all()).await.unwrap()
    }

    async fn prepare(
        &self,
        tenant: TenantId,
        config: &Value,
    ) -> Result<PreparedConfig, PrepareError> {
        let id = DestinationId::new(self.clock.now());
        within(self.kind.prepare(tenant, id, config, None)).await
    }

    /// A's Human bot channel destination for `CHANNEL_A` of `GUILD_A`, which A owns, that allows
    /// mentioning role 111 and user 222.
    async fn destination(&self) -> StoredDestination {
        self.destination_on(CHANNEL_A).await
    }

    /// As [`Self::destination`], for `channel` of `GUILD_A`.
    async fn destination_on(&self, channel: u64) -> StoredDestination {
        self.claim(&[(GUILD_A, "Alpha")]).await;
        self.fake.reply([channel_reply(channel, GUILD_A, 0)]);
        self.fake.reply(membership(GUILD_A));
        let id = DestinationId::new(self.clock.now());
        let prepared = within(
            self.kind
                .prepare(self.a, id, &config(GUILD_A, channel), None),
        )
        .await
        .unwrap();
        StoredDestination {
            id,
            kind: DestinationKind::DiscordBotChannel,
            class: DestinationClass::Human,
            name: "Alerts".parse().unwrap(),
            auto_route: false,
            config_enc: prepared.sealed,
            config_generation: 1,
            status: DestinationStatus::Active,
            status_reason: None,
            mentions: AllowedMentions::new(ids(&[111]), ids(&[222])).unwrap(),
            digest_every: None,
            digest_max_items: None,
            default_format: None,
            quiet_schedule: None,
            created_at: T0,
        }
    }

    /// Stores version 1 of a rule named "Ops" routed to `destination` with `mention`, and
    /// returns a Human row of its firing.
    fn routed(&self, destination: &StoredDestination, mention: Value) -> ClaimedDelivery {
        let rule = RuleId::new(T0);
        let mut route = json!({"destination": destination.id});
        if !mention.is_null() {
            route["mention"] = mention;
        }
        let body: RuleBody = serde_json::from_value(json!({
            "schema": "polyzing.rule/v1",
            "name": "Ops",
            "trigger": {"kind": "system"},
            "routes": [route],
        }))
        .unwrap();
        let version = StoredRuleVersion {
            version: RuleVersion::FIRST,
            generation: StateGeneration::FIRST,
            body,
            saved_at: T0,
            activated_at: Some(T0),
        };
        self.rules
            .versions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert((rule, RuleVersion::FIRST), version);
        let transition = firing(self.a, rule);
        ClaimedDelivery {
            tenant: self.a,
            id: delivery_id(transition.id, destination.id),
            destination: destination.id,
            destination_generation: destination.config_generation,
            render_spec: json!({"class": "human", "style": "compact", "fields": ["event.kind"]}),
            notify: Notify::Push,
            attempts: 0,
            created_at: T0,
            queued_at: T0,
            lease_until: T0.saturating_add(Duration::from_secs(60)),
            event: None,
            content: DeliveryContent::Transition(transition),
        }
    }

    async fn send(&self, destination: &StoredDestination, row: &ClaimedDelivery) -> SendOutcome {
        let request = SendRequest {
            tenant: self.a,
            destination,
            delivery: row,
            now: self.clock.now(),
        };
        within(self.bot.send(request)).await
    }
}

/// The firing of a warn alert of `tenant`'s `rule`, with a system event's facts.
#[cfg(test)]
fn firing(tenant: TenantId, rule: RuleId) -> AlertTransition {
    let fact = FactKey::event(EventId::new(T0));
    let alert = alert_id(tenant, rule, &fact);
    let n = NonZeroU32::MIN;
    AlertTransition {
        alert_id: alert,
        id: transition_id(alert, n),
        n,
        kind: TransitionKind::Fired,
        at: T0,
        rule_id: rule,
        rule_version: RuleVersion::FIRST,
        severity: Severity::Warn,
        facts: example_facts(TriggerKind::System).unwrap(),
        corrects: None,
    }
}

// --- Sending -----------------------------------------------------------------------------------

#[tokio::test]
async fn a_bot_alert_posts_to_its_channel_pinging_only_allowed_ids_and_keeps_the_message_id() {
    let h = harness().await;
    let destination = h.destination().await;
    let mention = json!({"roles": ["111", "999"], "users": ["888", "222", "222"]});
    let row = h.routed(&destination, mention);
    let before = h.fake.received().len();
    h.fake
        .reply([reply(200, &json!({"id": MESSAGE.to_string(), "type": 0}))]);

    assert_eq!(
        h.send(&destination, &row).await,
        SendOutcome::Sent(Some(MESSAGE.to_string().parse().unwrap()))
    );

    let received = h.fake.received();
    let request = received.get(before).unwrap();
    assert_eq!(received.len(), before + 1);
    assert_eq!(request.method, "POST");
    assert_eq!(
        request.path,
        format!("/api/v10/channels/{CHANNEL_A}/messages")
    );
    assert_eq!(request.content_type.as_deref(), Some("application/json"));
    let body = request.json();
    assert_eq!(
        body["allowed_mentions"],
        json!({"parse": [], "roles": ["111"], "users": ["222"]}),
        "{body}"
    );
    let content = body["content"].as_str().unwrap_or_default();
    assert!(
        content.contains("<@&111>") && content.contains("<@222>"),
        "{body}"
    );
    assert!(
        !content.contains("999") && !content.contains("888"),
        "{body}"
    );
    assert_eq!(body["embeds"][0]["title"], "Ops", "{body}");
}

#[tokio::test]
async fn a_route_without_a_mention_pings_nobody() {
    let h = harness().await;
    let destination = h.destination().await;
    let row = h.routed(&destination, Value::Null);
    let before = h.fake.received().len();
    h.fake
        .reply([reply(200, &json!({"id": MESSAGE.to_string()}))]);
    assert!(matches!(
        h.send(&destination, &row).await,
        SendOutcome::Sent(_)
    ));
    let body = h.fake.received()[before].json();
    assert_eq!(body["allowed_mentions"], json!({"parse": []}), "{body}");
    assert!(body.get("content").is_none(), "{body}");
}

#[tokio::test]
async fn discord_refusing_the_channel_disables_it_and_a_rate_limit_waits() {
    let h = harness().await;
    let destination = h.destination().await;
    let row = h.routed(&destination, Value::Null);
    for status in [401, 403, 404] {
        h.fake
            .reply([reply(status, &json!({"message": "no", "code": 50_001}))]);
        assert_eq!(
            h.send(&destination, &row).await,
            SendOutcome::Permanent {
                error: DeliveryError::Http(status),
                scope: FailureScope::Destination,
            },
            "{status}"
        );
    }
    h.fake
        .reply([Reply::with_headers(429, &[("retry-after", "7")])]);
    assert_eq!(
        h.send(&destination, &row).await,
        SendOutcome::Retry {
            after: Some(Duration::from_secs(7)),
            error: DeliveryError::Http(429),
        }
    );
    h.clock.advance(Duration::from_secs(7));
    h.fake.reply([reply(503, &json!({}))]);
    assert_eq!(
        h.send(&destination, &row).await,
        SendOutcome::Retry {
            after: None,
            error: DeliveryError::Http(503),
        }
    );
}

#[tokio::test]
async fn an_emptied_bucket_holds_the_channel_without_a_request() {
    let h = harness().await;
    let destination = h.destination().await;
    let row = h.routed(&destination, Value::Null);
    h.fake.reply([Reply::Status {
        status: 200,
        headers: vec![
            ("x-ratelimit-remaining".to_owned(), "0".to_owned()),
            ("x-ratelimit-reset-after".to_owned(), "3".to_owned()),
        ],
        body: json!({"id": MESSAGE.to_string()}).to_string(),
    }]);
    assert!(matches!(
        h.send(&destination, &row).await,
        SendOutcome::Sent(_)
    ));
    let sent = h.fake.received().len();
    assert_eq!(
        h.send(&destination, &row).await,
        SendOutcome::Retry {
            after: Some(Duration::from_secs(3)),
            error: DeliveryError::Http(429),
        }
    );
    assert_eq!(h.fake.received().len(), sent, "held without a request");
}

#[tokio::test]
async fn another_tenants_config_cannot_be_opened() {
    let h = harness().await;
    let destination = h.destination().await;
    let row = h.routed(&destination, Value::Null);
    assert!(h.kind.public_config(h.b, &destination).is_err());
    let request = SendRequest {
        tenant: h.b,
        destination: &destination,
        delivery: &row,
        now: T0,
    };
    let before = h.fake.received().len();
    assert!(matches!(
        within(h.bot.send(request)).await,
        SendOutcome::Permanent {
            error: DeliveryError::Render,
            ..
        }
    ));
    assert_eq!(h.fake.received().len(), before);
    assert_eq!(
        h.kind.public_config(h.a, &destination).unwrap(),
        config(GUILD_A, CHANNEL_A)
    );
}

#[tokio::test]
async fn verify_posts_a_test_message_that_pings_nobody() {
    let h = harness().await;
    let destination = h.destination().await;
    let before = h.fake.received().len();
    h.fake
        .reply([reply(200, &json!({"id": MESSAGE.to_string()}))]);
    assert_eq!(
        within(h.kind.verify(h.a, &destination)).await,
        VerifyOutcome::Verified
    );
    let request = &h.fake.received()[before];
    assert_eq!(
        request.path,
        format!("/api/v10/channels/{CHANNEL_A}/messages")
    );
    assert_eq!(
        request.json(),
        json!({"content": TEST_MESSAGE, "allowed_mentions": {"parse": []}})
    );
    h.fake.reply([reply(
        403,
        &json!({"message": "Missing Access", "code": 50_001}),
    )]);
    let outcome = within(h.kind.verify(h.a, &destination)).await;
    assert!(
        matches!(&outcome, VerifyOutcome::Failed { detail } if detail.contains("403")),
        "{outcome:?}"
    );
}

// --- Admission and listings --------------------------------------------------------------------

#[tokio::test]
async fn tenant_b_can_neither_target_nor_list_tenant_as_guild() {
    let h = harness().await;
    assert_eq!(h.claim(&[(GUILD_A, "Alpha")]).await, 1);

    // B names A's guild: refused before Discord is asked anything.
    let before = h.fake.received().len();
    assert_eq!(
        pointers(h.prepare(h.b, &config(GUILD_A, CHANNEL_A)).await),
        ["/guild_id"]
    );
    assert_eq!(
        within(h.setup.channels(h.b, guild(GUILD_A))).await,
        Err(DiscordSetupError::NotInstalled)
    );
    assert_eq!(
        within(h.setup.mentionable_roles(h.b, guild(GUILD_A))).await,
        Err(DiscordSetupError::NotInstalled)
    );
    assert_eq!(h.fake.received().len(), before);

    // B's listing omits A's guild, and B's listing claims nothing.
    h.fake
        .reply([guilds_reply(&[(GUILD_A, "Alpha"), (GUILD_B, "Beta")])]);
    assert_eq!(within(h.setup.guilds(h.b)).await, Ok(Vec::new()));
    assert!(h.store.installed_guilds(h.b).await.unwrap().is_empty());

    // B's own guild, with a channel of A's guild: refused alike.
    h.store
        .claim_guilds(h.b, &[guild(GUILD_B)], T0)
        .await
        .unwrap();
    h.fake.reply([channel_reply(CHANNEL_A, GUILD_A, 0)]);
    assert_eq!(
        pointers(h.prepare(h.b, &config(GUILD_B, CHANNEL_A)).await),
        ["/channel_id"]
    );
    h.fake.reply([reply(
        404,
        &json!({"message": "Unknown Channel", "code": 10_003}),
    )]);
    assert_eq!(
        pointers(h.prepare(h.b, &config(GUILD_B, CHANNEL_B)).await),
        ["/channel_id"]
    );

    // A's listing has its guild, B's only its own.
    h.fake
        .reply([guilds_reply(&[(GUILD_A, "Alpha"), (GUILD_B, "Beta")])]);
    let listed = within(h.setup.guilds(h.a)).await.unwrap();
    assert_eq!(
        listed.iter().map(|guild| guild.id).collect::<Vec<_>>(),
        [guild(GUILD_A)]
    );
    h.fake
        .reply([guilds_reply(&[(GUILD_A, "Alpha"), (GUILD_B, "Beta")])]);
    let listed = within(h.setup.guilds(h.b)).await.unwrap();
    assert_eq!(
        listed
            .iter()
            .map(|guild| guild.name.as_str())
            .collect::<Vec<_>>(),
        ["Beta"]
    );

    // B's own channel of its own guild is admitted.
    h.fake.reply([channel_reply(CHANNEL_B, GUILD_B, 5)]);
    h.fake.reply(membership(GUILD_B));
    let prepared = h.prepare(h.b, &config(GUILD_B, CHANNEL_B)).await.unwrap();
    assert_eq!(prepared.target, format!("{GUILD_B}/{CHANNEL_B}"));
    assert_eq!(prepared.public, config(GUILD_B, CHANNEL_B));
}

#[tokio::test]
async fn opening_the_setup_listing_claims_guilds_the_bot_joined_since_startup() {
    let h = harness().await;
    assert_eq!(h.claim(&[]).await, 0);
    h.fake.reply([guilds_reply(&[(GUILD_A, "Alpha <b>")])]);
    let listed = within(h.setup.guilds(h.a)).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "Alpha <b>");
    assert!(h.store.owns_guild(h.a, guild(GUILD_A)).await.unwrap());
    let received = h.fake.received();
    assert_eq!(
        paths(&received),
        [
            "GET /api/v10/users/@me/guilds?limit=50",
            "GET /api/v10/users/@me/guilds?limit=50"
        ]
    );
}

#[tokio::test]
async fn the_role_picker_lists_only_mentionable_roles_of_installed_guilds() {
    let h = harness().await;
    h.claim(&[(GUILD_A, "Alpha")]).await;
    h.fake.reply([reply(
        200,
        &json!([
            {"id": GUILD_A.to_string(), "name": "@everyone", "mentionable": true, "position": 0},
            {"id": "201", "name": "Quiet", "mentionable": false, "position": 3},
            {"id": "202", "name": "Traders", "mentionable": true, "position": 1, "color": 0},
            {"id": "203", "name": "Ops", "mentionable": true, "position": 2},
        ]),
    )]);
    let roles = within(h.setup.mentionable_roles(h.a, guild(GUILD_A)))
        .await
        .unwrap();
    assert_eq!(
        roles
            .iter()
            .map(|role| role.name.as_str())
            .collect::<Vec<_>>(),
        ["Ops", "Traders"]
    );
    assert_eq!(
        paths(&h.fake.received()).last().map(String::as_str),
        Some(format!("GET /api/v10/guilds/{GUILD_A}/roles").as_str())
    );
    assert_eq!(
        within(h.setup.mentionable_roles(h.a, guild(GUILD_B))).await,
        Err(DiscordSetupError::NotInstalled)
    );
}

#[tokio::test]
async fn the_channel_picker_lists_text_and_announcement_channels_in_order() {
    let h = harness().await;
    h.claim(&[(GUILD_A, "Alpha")]).await;
    h.fake.reply([reply(
        200,
        &json!([
            {"id": "301", "type": 2, "name": "voice", "position": 0},
            {"id": "302", "type": 0, "name": "general", "position": 2, "permission_overwrites": []},
            {"id": "303", "type": 4, "name": "category", "position": 0},
            {"id": "304", "type": 5, "name": "news", "position": 1, "permission_overwrites": []},
        ]),
    )]);
    h.fake.reply(membership(GUILD_A));
    let channels = within(h.setup.channels(h.a, guild(GUILD_A))).await.unwrap();
    assert_eq!(
        channels
            .iter()
            .map(|channel| channel.name.as_str())
            .collect::<Vec<_>>(),
        ["news", "general"]
    );
    h.fake.reply([reply(500, &json!({}))]);
    assert_eq!(
        within(h.setup.channels(h.a, guild(GUILD_A))).await,
        Err(DiscordSetupError::Unavailable)
    );
}

#[tokio::test]
async fn a_config_names_both_ids_as_strings_and_nothing_else() {
    let h = harness().await;
    h.claim(&[(GUILD_A, "Alpha")]).await;
    let before = h.fake.received().len();
    for (config, expected) in [
        (json!({}), vec!["/guild_id", "/channel_id"]),
        (
            json!({"guild_id": GUILD_A, "channel_id": "1"}),
            vec!["/guild_id"],
        ),
        (
            json!({"guild_id": "0", "channel_id": "01"}),
            vec!["/guild_id", "/channel_id"],
        ),
        (
            json!({"guild_id": GUILD_A.to_string(), "channel_id": "1", "token": "x"}),
            vec![""],
        ),
        (json!("x"), vec![""]),
    ] {
        assert_eq!(
            pointers(h.prepare(h.a, &config).await),
            expected,
            "{config}"
        );
    }
    assert_eq!(
        h.fake.received().len(),
        before,
        "refused before Discord is asked"
    );
    h.fake.reply([channel_reply(CHANNEL_A, GUILD_A, 2)]);
    assert_eq!(
        pointers(h.prepare(h.a, &config(GUILD_A, CHANNEL_A)).await),
        ["/channel_id"],
        "a voice channel"
    );
}

// --- The token ---------------------------------------------------------------------------------

#[test]
fn a_token_is_three_parts_the_first_the_bots_id() {
    let token = BotToken::parse(&format!("  {TOKEN}\n")).unwrap();
    assert_eq!(token.application_id().get(), APPLICATION);
    let padded = BotToken::parse("MTIzNDU2Nzg5MDEyMzQ1Njc4OQ==.a.b").unwrap();
    assert_eq!(padded.application_id().get(), 1_234_567_890_123_456_789);
    for (bad, error) in [
        ("", BotTokenError::Empty),
        ("a b.c.d", BotTokenError::Characters),
        ("MTIzNDU2Nzg5MDEyMzQ1Njc4.only", BotTokenError::Shape),
        ("MTIzNDU2Nzg5MDEyMzQ1Njc4.a.b.c", BotTokenError::Shape),
        ("MTIzNDU2Nzg5MDEyMzQ1Njc4..b", BotTokenError::Shape),
        ("bm90LWFuLWlk.a.b", BotTokenError::Id),
        ("MA.a.b", BotTokenError::Id),
    ] {
        assert_eq!(BotToken::parse(bad).err(), Some(error), "{bad:?}");
    }
    let long = format!("{TOKEN}{}", "a".repeat(300));
    assert_eq!(
        BotToken::parse(&long).err(),
        Some(BotTokenError::Characters)
    );
    assert!(!format!("{token:?}").contains(TOKEN_PART));
}

/// Serves one request on a loopback socket: returns the origin and a task giving the request's
/// head and body as text, the body read through its Content-Length, after answering `body` with
/// 200.
#[cfg(test)]
async fn one_request(body: &'static str) -> (String, tokio::task::JoinHandle<String>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut read = Vec::new();
        let mut buffer = [0_u8; 4096];
        let head_end = loop {
            if let Some(end) = read.windows(4).position(|w| w == b"\r\n\r\n") {
                break end + 4;
            }
            let n = socket.read(&mut buffer).await.unwrap();
            assert!(n > 0, "closed before the head ended");
            read.extend_from_slice(&buffer[..n]);
        };
        let length = String::from_utf8_lossy(&read[..head_end])
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().unwrap())
            })
            .unwrap_or(0);
        while read.len() < head_end + length {
            let n = socket.read(&mut buffer).await.unwrap();
            assert!(n > 0, "closed before the body ended");
            read.extend_from_slice(&buffer[..n]);
        }
        let answer = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        socket.write_all(answer.as_bytes()).await.unwrap();
        socket.shutdown().await.unwrap();
        String::from_utf8_lossy(&read).into_owned()
    });
    (origin, task)
}

#[tokio::test]
async fn the_token_goes_only_in_a_bot_authorization_header() {
    let clock = ManualClock::new(T0);
    let rules = Arc::new(FakeRules::default());
    let (origin, request) = one_request("[]").await;
    let bot = bot_on(
        DiscordOrigin::replacement(&origin).unwrap(),
        &clock,
        &rules,
        &MasterKey::generate().unwrap(),
    );
    let installs = Arc::new(Installations::new(
        NoInstalls,
        Arc::new(bot),
        Arc::new(clock.clone()),
        TenantId::new(T0),
    ));
    assert_eq!(within(installs.claim_all()).await.unwrap(), 0);
    let head = within(request).await.unwrap();
    let lower = head.to_ascii_lowercase();
    assert!(
        lower.starts_with("get /api/v10/users/@me/guilds?limit=50 http/1.1\r\n"),
        "{head}"
    );
    assert!(
        head.contains(&format!("\r\nauthorization: Bot {TOKEN}\r\n")),
        "{head}"
    );
    assert_eq!(head.matches(TOKEN_PART).count(), 1, "{head}");
    assert!(!format!("{installs:?}").contains(TOKEN_PART));
}

#[tokio::test]
async fn errors_and_debug_never_show_the_token() {
    let h = harness().await;
    h.fake.reply([reply(
        401,
        &json!({"message": "401: Unauthorized", "code": 0}),
    )]);
    let error = within(h.installs.claim_all()).await.unwrap_err();
    for shown in [
        format!("{error} {error:?}"),
        format!("{:?} {:?} {:?}", h.bot, h.installs, h.setup),
        format!("{:?}", h.setup.status()),
    ] {
        assert!(!shown.contains(TOKEN_PART), "{shown}");
    }
    h.fake.reply([reply(
        401,
        &json!({"message": "401: Unauthorized", "code": 0}),
    )]);
    h.store
        .claim_guilds(h.a, &[guild(GUILD_A)], T0)
        .await
        .unwrap();
    let refused = h.prepare(h.a, &config(GUILD_A, CHANNEL_A)).await;
    let shown = format!("{refused:?}");
    assert!(
        shown.contains("401") && !shown.contains(TOKEN_PART),
        "{shown}"
    );
}

/// An installation store that owns nothing, for a bot that only lists.
struct NoInstalls;

impl polyzing_store::discord::DiscordInstallationStore for NoInstalls {
    async fn claim_guilds(
        &self,
        _tenant: TenantId,
        _guilds: &[DiscordGuildId],
        _now: UtcMillis,
    ) -> StoreResult<Vec<DiscordGuildId>> {
        Ok(Vec::new())
    }

    async fn installed_guilds(&self, _tenant: TenantId) -> StoreResult<Vec<DiscordGuildId>> {
        Ok(Vec::new())
    }

    async fn owns_guild(&self, _tenant: TenantId, _guild: DiscordGuildId) -> StoreResult<bool> {
        Ok(false)
    }

    async fn button_allowlist(
        &self,
        _tenant: TenantId,
        _guild: DiscordGuildId,
    ) -> StoreResult<Vec<polyzing_core::seams::ButtonAllow>> {
        Ok(Vec::new())
    }

    async fn allow_button(
        &self,
        _tenant: TenantId,
        _guild: DiscordGuildId,
        _allow: polyzing_core::seams::ButtonAllow,
        _now: UtcMillis,
    ) -> StoreResult<polyzing_store::discord::AllowOutcome> {
        Err(polyzing_store::error::StoreError::NotFound)
    }

    async fn disallow_button(
        &self,
        _tenant: TenantId,
        _guild: DiscordGuildId,
        _allow: polyzing_core::seams::ButtonAllow,
    ) -> StoreResult<bool> {
        Ok(false)
    }
}

// --- Guild inventory --------------------------------------------------------------------------

/// The guilds of one page of the guild listing: `count` of them, ids from `first` up.
fn guild_page(first: u64, count: u64) -> Reply {
    let guilds: Vec<Value> = (first..first + count)
        .map(|id| json!({"id": id.to_string(), "name": format!("Guild {id}")}))
        .collect();
    reply(200, &Value::from(guilds))
}

/// Guilds per page and pages per listing: 50 guilds' JSON stays well under the client's 64 KiB.
const GUILD_PAGE: u64 = 50;
const GUILD_PAGES: u64 = 20;

#[tokio::test]
async fn a_bot_in_more_guilds_than_one_listing_reads_is_never_listed_in_part() {
    let h = harness().await;
    // Every page full, and one more guild past the last page read.
    h.fake.reply(
        (0..GUILD_PAGES)
            .map(|page| guild_page(GUILD_A + page * GUILD_PAGE, GUILD_PAGE))
            .chain([guild_page(GUILD_A + GUILD_PAGES * GUILD_PAGE, 1)]),
    );
    let claimed = within(h.installs.claim_all()).await;
    assert!(claimed.is_err(), "{claimed:?}");
    assert!(
        h.store.installed_guilds(h.a).await.unwrap().is_empty(),
        "nothing is claimed from a partial list"
    );
    let asked = paths(&h.fake.received());
    assert_eq!(asked.len(), usize::try_from(GUILD_PAGES + 1).unwrap());
    assert!(
        asked[0].ends_with(&format!("limit={GUILD_PAGE}")),
        "{asked:?}"
    );
    assert!(
        asked[1].contains(&format!("after={}", GUILD_A + GUILD_PAGE - 1)),
        "{asked:?}"
    );

    h.fake.reply(
        (0..GUILD_PAGES)
            .map(|page| guild_page(GUILD_A + page * GUILD_PAGE, GUILD_PAGE))
            .chain([guild_page(GUILD_A + GUILD_PAGES * GUILD_PAGE, 1)]),
    );
    assert_eq!(
        within(h.setup.guilds(h.a)).await.unwrap_err(),
        DiscordSetupError::Unavailable
    );
}

#[tokio::test]
async fn a_bot_in_as_many_guilds_as_one_listing_reads_lists_them_all() {
    let h = harness().await;
    // Every page full, then an empty one: the list is complete.
    h.fake.reply(
        (0..GUILD_PAGES)
            .map(|page| guild_page(GUILD_A + page * GUILD_PAGE, GUILD_PAGE))
            .chain([guild_page(0, 0)]),
    );
    let owned = within(h.installs.claim_all()).await.unwrap();
    assert_eq!(owned, usize::try_from(GUILD_PAGES * GUILD_PAGE).unwrap());
    assert_eq!(
        h.fake.received().len(),
        usize::try_from(GUILD_PAGES + 1).unwrap()
    );
}

// --- Where the bot may post --------------------------------------------------------------------

#[tokio::test]
async fn a_channel_the_bot_cannot_post_in_is_neither_listed_nor_admitted() {
    let h = harness().await;
    h.claim(&[(GUILD_A, "Alpha")]).await;
    let everyone = GUILD_A.to_string();
    let (role, member) = (0, 1);
    h.fake.reply([reply(
        200,
        &json!([
            {"id": "301", "type": 0, "name": "open", "position": 0, "permission_overwrites": []},
            {"id": "302", "type": 0, "name": "read-only", "position": 1, "permission_overwrites": [
                {"id": everyone, "type": role, "allow": "0", "deny": "2048"},
            ]},
            {"id": "303", "type": 0, "name": "hidden-but-ours", "position": 2, "permission_overwrites": [
                {"id": everyone, "type": role, "allow": "0", "deny": "1024"},
                {"id": BOT_ROLE.to_string(), "type": role, "allow": "1024", "deny": "0"},
            ]},
            {"id": "304", "type": 0, "name": "no-embeds-for-the-bot", "position": 3, "permission_overwrites": [
                {"id": BOT_ROLE.to_string(), "type": role, "allow": "16384", "deny": "0"},
                {"id": BOT_USER.to_string(), "type": member, "allow": "0", "deny": "16384"},
            ]},
            {"id": "305", "type": 0, "name": "others-only", "position": 4, "permission_overwrites": [
                {"id": everyone, "type": role, "allow": "0", "deny": "1024"},
                {"id": OTHER_ROLE.to_string(), "type": role, "allow": "1024", "deny": "0"},
            ]},
        ]),
    )]);
    h.fake.reply(membership(GUILD_A));
    // Roles deny some channels, so whether the bot owns the guild is read.
    h.fake.reply([guild_of(GUILD_A, 1_300_000_000_000_000_099)]);
    let channels = within(h.setup.channels(h.a, guild(GUILD_A))).await.unwrap();
    assert_eq!(
        channels
            .iter()
            .map(|channel| channel.name.as_str())
            .collect::<Vec<_>>(),
        ["open", "hidden-but-ours"]
    );

    let read_only = json!([{"id": everyone, "type": role, "allow": "0", "deny": "2048"}]);
    h.fake.reply([channel_with(CHANNEL_A, GUILD_A, &read_only)]);
    h.fake.reply(membership(GUILD_A));
    h.fake.reply([guild_of(GUILD_A, 1_300_000_000_000_000_099)]);
    assert_eq!(
        pointers(h.prepare(h.a, &config(GUILD_A, CHANNEL_A)).await),
        ["/channel_id"],
        "a read-only channel"
    );
    let asked = paths(&h.fake.received());
    assert_eq!(
        asked[asked.len() - 4..],
        [
            "GET /api/v10/users/@me".to_owned(),
            format!("GET /api/v10/guilds/{GUILD_A}/roles"),
            format!("GET /api/v10/guilds/{GUILD_A}/members/{BOT_USER}"),
            format!("GET /api/v10/guilds/{GUILD_A}"),
        ]
    );

    h.fake.reply([channel_with(CHANNEL_A, GUILD_A, &json!([]))]);
    h.fake.reply(membership(GUILD_A));
    assert!(h.prepare(h.a, &config(GUILD_A, CHANNEL_A)).await.is_ok());
    assert_eq!(
        paths(&h.fake.received()).last().map(String::as_str),
        Some(format!("GET /api/v10/guilds/{GUILD_A}/members/{BOT_USER}").as_str()),
        "the guild is not read when the roles allow posting"
    );
}

#[tokio::test]
async fn the_owner_may_post_where_its_roles_deny_and_an_unreadable_owner_is_not_the_owner() {
    let h = harness().await;
    h.claim(&[(GUILD_A, "Alpha")]).await;
    let read_only = json!([{"id": GUILD_A.to_string(), "type": 0, "allow": "0", "deny": "2048"}]);
    h.fake.reply([channel_with(CHANNEL_A, GUILD_A, &read_only)]);
    h.fake.reply(membership(GUILD_A));
    h.fake.reply([guild_of(GUILD_A, BOT_USER)]);
    assert!(h.prepare(h.a, &config(GUILD_A, CHANNEL_A)).await.is_ok());

    h.fake.reply([channel_with(CHANNEL_A, GUILD_A, &read_only)]);
    h.fake.reply(membership(GUILD_A));
    h.fake.reply([Reply::Status {
        status: 200,
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        body: large_guild(GUILD_A),
    }]);
    assert_eq!(
        pointers(h.prepare(h.a, &config(GUILD_A, CHANNEL_A)).await),
        ["/channel_id"]
    );
}

#[tokio::test]
async fn a_bot_post_carries_the_token_only_in_its_authorization_header() {
    let h = harness().await;
    let destination = h.destination().await;
    let row = h.routed(&destination, Value::Null);
    let (origin, request) = one_request(r#"{"id": "1300000000000000077"}"#).await;
    let bot = bot_on(
        DiscordOrigin::replacement(&origin).unwrap(),
        &h.clock,
        &h.rules,
        &h.key,
    );
    let send = SendRequest {
        tenant: h.a,
        destination: &destination,
        delivery: &row,
        now: T0,
    };
    let outcome = within(bot.send(send)).await;
    assert!(matches!(outcome, SendOutcome::Sent(_)), "{outcome:?}");
    let head = within(request).await.unwrap();
    assert!(
        head.to_ascii_lowercase().starts_with(&format!(
            "post /api/v10/channels/{CHANNEL_A}/messages http/1.1\r\n"
        )),
        "{head}"
    );
    assert!(
        head.contains(&format!("\r\nauthorization: Bot {TOKEN}\r\n")),
        "{head}"
    );
    let (_, body) = head.split_once("\r\n\r\n").unwrap();
    let message: Value = serde_json::from_str(body).unwrap();
    assert!(message.is_object(), "{body}");
    assert_eq!(head.matches(TOKEN_PART).count(), 1, "{head}");
}

#[tokio::test]
async fn a_held_channel_holds_every_destination_on_it_and_no_other() {
    let h = harness().await;
    let first = h.destination().await;
    let second = h.destination().await;
    let elsewhere = h.destination_on(CHANNEL_B).await;
    assert_ne!(first.id, second.id);
    h.fake.reply([Reply::Status {
        status: 200,
        headers: vec![
            ("x-ratelimit-remaining".to_owned(), "0".to_owned()),
            ("x-ratelimit-reset-after".to_owned(), "3".to_owned()),
        ],
        body: json!({"id": MESSAGE.to_string()}).to_string(),
    }]);
    assert!(matches!(
        h.send(&first, &h.routed(&first, Value::Null)).await,
        SendOutcome::Sent(_)
    ));
    let sent = h.fake.received().len();
    assert_eq!(
        h.send(&second, &h.routed(&second, Value::Null)).await,
        SendOutcome::Retry {
            after: Some(Duration::from_secs(3)),
            error: DeliveryError::Http(429),
        },
        "another destination on the held channel shares its hold"
    );
    assert_eq!(h.fake.received().len(), sent, "held without a request");

    h.fake
        .reply([reply(200, &json!({"id": MESSAGE.to_string()}))]);
    assert!(matches!(
        h.send(&elsewhere, &h.routed(&elsewhere, Value::Null)).await,
        SendOutcome::Sent(_)
    ));
    let received = h.fake.received();
    assert_eq!(received.len(), sent + 1, "another channel is not held");
    assert_eq!(
        received[sent].path,
        format!("/api/v10/channels/{CHANNEL_B}/messages")
    );
}

// --- Large guilds ------------------------------------------------------------------------------

/// Serves Discord on a loopback socket by path, whatever the order of the requests: each gets the
/// body `routes` gives its path and query with 200, or a 404. Returns the origin.
#[cfg(test)]
async fn by_path(routes: Vec<(String, String)>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut read = Vec::new();
            let mut buffer = [0_u8; 4096];
            while !String::from_utf8_lossy(&read).contains("\r\n\r\n") {
                match socket.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => read.extend_from_slice(&buffer[..n]),
                }
            }
            let head = String::from_utf8_lossy(&read).into_owned();
            let path = head.split(' ').nth(1).unwrap_or_default();
            let (status, body) = routes
                .iter()
                .find(|(route, _)| route == path)
                .map_or(("404 Not Found", "{}"), |(_, body)| {
                    ("200 OK", body.as_str())
                });
            let answer = format!(
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            // The client stops reading a body past its limit; the next request is a new socket.
            if socket.write_all(answer.as_bytes()).await.is_ok() {
                socket.shutdown().await.ok();
            }
        }
    });
    origin
}

/// `GET /guilds/{guild}` of a boosted guild owned by someone else: 500 emojis and 60 stickers
/// make it larger than the Discord client reads (64 KiB).
fn large_guild(guild: u64) -> String {
    let emojis: Vec<Value> = (0..500_u64)
        .map(|n| {
            json!({
                "id": (1_400_000_000_000_000_000 + n).to_string(),
                "name": format!("emoji_number_{n}"),
                "roles": [],
                "require_colons": true,
                "managed": false,
                "animated": n % 2 == 0,
                "available": true,
            })
        })
        .collect();
    let stickers: Vec<Value> = (0..60_u64)
        .map(|n| {
            json!({
                "id": (1_500_000_000_000_000_000 + n).to_string(),
                "name": format!("sticker {n}"),
                "description": "a sticker with a description long enough to take some room",
                "tags": "smile,wave,thumbs up",
                "type": 2,
                "format_type": 1,
                "available": true,
                "guild_id": guild.to_string(),
            })
        })
        .collect();
    json!({
        "id": guild.to_string(),
        "name": "Boosted",
        "owner_id": "1300000000000000099",
        "premium_tier": 3,
        "roles": [{"id": guild.to_string(), "name": "@everyone", "permissions": POST}],
        "emojis": emojis,
        "stickers": stickers,
    })
    .to_string()
}

/// `GET /guilds/{guild}/roles` where @everyone has `everyone`, and `BOT_ROLE` nothing more.
fn roles_body(guild: u64, everyone: &str) -> String {
    json!([
        {"id": guild.to_string(), "name": "@everyone", "permissions": everyone, "position": 0, "mentionable": false},
        {"id": BOT_ROLE.to_string(), "name": "PolyZing", "permissions": "0", "position": 1, "mentionable": false},
    ])
    .to_string()
}

/// A bot and its helpers on `origin`, sharing the harness's store, key, clock and rules.
#[cfg(test)]
fn on_origin(
    h: &Harness,
    origin: &str,
) -> (DiscordBotChannelKind<SqliteStore>, BotSetup<SqliteStore>) {
    let bot = bot_on(
        DiscordOrigin::replacement(origin).unwrap(),
        &h.clock,
        &h.rules,
        &h.key,
    );
    let installs = Arc::new(Installations::new(
        h.store.clone(),
        Arc::new(bot),
        Arc::new(h.clock.clone()),
        h.a,
    ));
    (
        DiscordBotChannelKind::new(Arc::clone(&installs)),
        BotSetup::new(installs).unwrap(),
    )
}

#[tokio::test]
async fn a_guild_larger_than_one_answer_is_admitted_and_listed() {
    let h = harness().await;
    h.store
        .claim_guilds(h.a, &[guild(GUILD_A)], T0)
        .await
        .unwrap();
    let large = large_guild(GUILD_A);
    assert!(large.len() > 80_000, "{}", large.len());
    let channel = json!({"id": CHANNEL_A.to_string(), "type": 0, "guild_id": GUILD_A.to_string(), "name": "alerts", "position": 0, "permission_overwrites": []});
    let origin = by_path(vec![
        (
            format!("/api/v10/channels/{CHANNEL_A}"),
            channel.to_string(),
        ),
        (
            format!("/api/v10/guilds/{GUILD_A}/channels"),
            json!([channel]).to_string(),
        ),
        (
            "/api/v10/users/@me".to_owned(),
            json!({"id": BOT_USER.to_string()}).to_string(),
        ),
        (format!("/api/v10/guilds/{GUILD_A}"), large),
        (
            format!("/api/v10/guilds/{GUILD_A}/roles"),
            roles_body(GUILD_A, POST),
        ),
        (
            format!("/api/v10/guilds/{GUILD_A}/members/{BOT_USER}"),
            json!({"roles": [BOT_ROLE.to_string()]}).to_string(),
        ),
    ])
    .await;
    let (kind, setup) = on_origin(&h, &origin);
    let id = DestinationId::new(h.clock.now());
    let prepared = within(kind.prepare(h.a, id, &config(GUILD_A, CHANNEL_A), None)).await;
    assert!(prepared.is_ok(), "{prepared:?}");
    let channels = within(setup.channels(h.a, guild(GUILD_A))).await;
    assert_eq!(
        channels.map(|channels| channels.len()),
        Ok(1),
        "the channel listing too"
    );
}

#[tokio::test]
async fn a_large_guild_omits_its_read_only_channel_and_lists_the_rest() {
    let h = harness().await;
    h.store
        .claim_guilds(h.a, &[guild(GUILD_A)], T0)
        .await
        .unwrap();
    let open = json!({"id": CHANNEL_A.to_string(), "type": 0, "guild_id": GUILD_A.to_string(), "name": "alerts", "position": 0, "permission_overwrites": []});
    let read_only = json!({"id": CHANNEL_B.to_string(), "type": 0, "guild_id": GUILD_A.to_string(), "name": "news", "position": 1, "permission_overwrites": [{"id": GUILD_A.to_string(), "type": 0, "allow": "0", "deny": "2048"}]});
    let origin = by_path(vec![
        (
            format!("/api/v10/channels/{CHANNEL_B}"),
            read_only.to_string(),
        ),
        (
            format!("/api/v10/guilds/{GUILD_A}/channels"),
            json!([open, read_only]).to_string(),
        ),
        (
            "/api/v10/users/@me".to_owned(),
            json!({"id": BOT_USER.to_string()}).to_string(),
        ),
        (format!("/api/v10/guilds/{GUILD_A}"), large_guild(GUILD_A)),
        (
            format!("/api/v10/guilds/{GUILD_A}/roles"),
            roles_body(GUILD_A, POST),
        ),
        (
            format!("/api/v10/guilds/{GUILD_A}/members/{BOT_USER}"),
            json!({"roles": [BOT_ROLE.to_string()]}).to_string(),
        ),
    ])
    .await;
    let (kind, setup) = on_origin(&h, &origin);
    let channels = within(setup.channels(h.a, guild(GUILD_A))).await.unwrap();
    assert_eq!(
        channels
            .iter()
            .map(|channel| channel.id.get())
            .collect::<Vec<_>>(),
        [CHANNEL_A]
    );
    let id = DestinationId::new(h.clock.now());
    let refused = within(kind.prepare(h.a, id, &config(GUILD_A, CHANNEL_B), None)).await;
    assert_eq!(pointers(refused), ["/channel_id"]);
}

// --- A timed-out bot ---------------------------------------------------------------------------

#[tokio::test]
async fn a_timed_out_bot_posts_nowhere_until_its_timeout_ends() {
    let h = harness().await;
    h.claim(&[(GUILD_A, "Alpha")]).await;
    // T0 is 16:00:00Z; the timeout ends ten minutes later.
    let until = "2025-11-24T16:10:00.000000+00:00";
    let timed_out = || {
        let [me, roles, _] = membership(GUILD_A);
        [
            me,
            roles,
            reply(
                200,
                &json!({"roles": [BOT_ROLE.to_string()], "communication_disabled_until": until}),
            ),
        ]
    };
    let listing = || {
        reply(
            200,
            &json!([{"id": CHANNEL_A.to_string(), "type": 0, "name": "alerts", "position": 0, "permission_overwrites": []}]),
        )
    };

    h.clock.advance(Duration::from_secs(599));
    h.fake.reply([listing()]);
    h.fake.reply(timed_out());
    assert_eq!(
        within(h.setup.channels(h.a, guild(GUILD_A))).await,
        Ok(Vec::new()),
        "a second before the timeout ends"
    );
    h.fake.reply([channel_with(CHANNEL_A, GUILD_A, &json!([]))]);
    h.fake.reply(timed_out());
    assert_eq!(
        pointers(h.prepare(h.a, &config(GUILD_A, CHANNEL_A)).await),
        ["/channel_id"]
    );

    h.clock.advance(Duration::from_secs(1));
    h.fake.reply([listing()]);
    h.fake.reply(timed_out());
    assert_eq!(
        within(h.setup.channels(h.a, guild(GUILD_A)))
            .await
            .map(|channels| channels.len()),
        Ok(1),
        "when the timeout ends"
    );
    h.fake.reply([channel_with(CHANNEL_A, GUILD_A, &json!([]))]);
    h.fake.reply(timed_out());
    assert!(h.prepare(h.a, &config(GUILD_A, CHANNEL_A)).await.is_ok());
}

// --- A global rate limit -----------------------------------------------------------------------

#[tokio::test]
async fn a_global_rate_limit_holds_every_channel_and_every_read_of_the_bot() {
    let h = harness().await;
    let first = h.destination().await;
    let other = h.destination_on(CHANNEL_B).await;
    h.fake.reply([Reply::Status {
        status: 429,
        headers: vec![
            ("content-type".to_owned(), "application/json".to_owned()),
            ("retry-after".to_owned(), "5".to_owned()),
            ("x-ratelimit-global".to_owned(), "true".to_owned()),
            ("x-ratelimit-scope".to_owned(), "global".to_owned()),
        ],
        body: json!({"message": "You are being rate limited.", "retry_after": 5.0, "global": true})
            .to_string(),
    }]);
    let held = SendOutcome::Retry {
        after: Some(Duration::from_secs(5)),
        error: DeliveryError::Http(429),
    };
    assert_eq!(h.send(&first, &h.routed(&first, Value::Null)).await, held);
    let before = h.fake.received().len();

    assert_eq!(
        h.send(&other, &h.routed(&other, Value::Null)).await,
        held,
        "another channel of the same bot waits too"
    );
    assert_eq!(
        within(h.setup.channels(h.a, guild(GUILD_A))).await,
        Err(DiscordSetupError::Unavailable),
        "and so does a setup read"
    );
    assert!(matches!(
        within(h.kind.verify(h.a, &other)).await,
        VerifyOutcome::Failed { .. }
    ));
    assert_eq!(
        h.fake.received().len(),
        before,
        "nothing reaches Discord before the limit ends"
    );

    h.clock.advance(Duration::from_secs(5));
    h.fake
        .reply([reply(200, &json!({"id": MESSAGE.to_string()}))]);
    assert!(matches!(
        h.send(&other, &h.routed(&other, Value::Null)).await,
        SendOutcome::Sent(_)
    ));
    assert_eq!(h.fake.received().len(), before + 1);
}

#[tokio::test]
async fn a_global_limit_met_on_a_read_holds_sends_and_a_route_limit_does_not() {
    let limited = |headers: &[(&str, &str)], body: &Value| Reply::Status {
        status: 429,
        headers: headers
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .chain([("retry-after".to_owned(), "5".to_owned())])
            .collect(),
        body: body.to_string(),
    };
    let none = json!({});
    for (answer, global) in [
        (limited(&[("x-ratelimit-global", "true")], &none), true),
        (limited(&[("x-ratelimit-scope", "global")], &none), true),
        (
            limited(&[], &json!({"retry_after": 5, "global": true})),
            true,
        ),
        (
            limited(
                &[("x-ratelimit-scope", "user")],
                &json!({"retry_after": 5, "global": false}),
            ),
            false,
        ),
    ] {
        let h = harness().await;
        let destination = h.destination().await;
        let row = h.routed(&destination, Value::Null);
        h.fake.reply([answer]);
        assert_eq!(
            within(h.setup.channels(h.a, guild(GUILD_A))).await,
            Err(DiscordSetupError::Unavailable)
        );
        let before = h.fake.received().len();
        h.fake
            .reply([reply(200, &json!({"id": MESSAGE.to_string()}))]);
        let sent = h.send(&destination, &row).await;
        if global {
            assert_eq!(
                sent,
                SendOutcome::Retry {
                    after: Some(Duration::from_secs(5)),
                    error: DeliveryError::Http(429),
                }
            );
            assert_eq!(h.fake.received().len(), before, "held without a request");
        } else {
            assert!(matches!(sent, SendOutcome::Sent(_)), "{sent:?}");
        }
    }
}

#[tokio::test]
async fn a_postable_channel_without_its_overwrites_is_unavailable_never_open() {
    let h = harness().await;
    h.claim(&[(GUILD_A, "Alpha")]).await;
    h.fake.reply([reply(
        200,
        &json!([
            {"id": "301", "type": 2, "name": "voice", "position": 0},
            {"id": "302", "type": 0, "name": "unknown", "position": 1},
        ]),
    )]);
    assert_eq!(
        within(h.setup.channels(h.a, guild(GUILD_A))).await,
        Err(DiscordSetupError::Unavailable)
    );
    let asked = h.fake.received().len();

    h.fake.reply([reply(
        200,
        &json!({"id": CHANNEL_A.to_string(), "type": 0, "guild_id": GUILD_A.to_string(), "name": "alerts"}),
    )]);
    let refused = h.prepare(h.a, &config(GUILD_A, CHANNEL_A)).await;
    assert!(
        matches!(refused, Err(PrepareError::Unavailable(_))),
        "{refused:?}"
    );
    assert_eq!(
        h.fake.received().len(),
        asked + 1,
        "refused on the channel alone, before the bot's membership is read"
    );

    // A channel nobody posts in needs none; an explicit empty list is no overwrite at all.
    h.fake.reply([reply(
        200,
        &json!([
            {"id": "301", "type": 2, "name": "voice", "position": 0},
            {"id": "302", "type": 0, "name": "open", "position": 1, "permission_overwrites": []},
        ]),
    )]);
    h.fake.reply(membership(GUILD_A));
    assert_eq!(
        within(h.setup.channels(h.a, guild(GUILD_A)))
            .await
            .map(|channels| channels.len()),
        Ok(1)
    );
}

/// As [`by_path`], but each request is answered only once the test lets it through: the
/// receiver yields each request's path as it arrives, and the semaphore's permits let answers go.
#[cfg(test)]
async fn gated(
    routes: Vec<(String, String)>,
) -> (
    String,
    tokio::sync::mpsc::UnboundedReceiver<String>,
    Arc<tokio::sync::Semaphore>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let (arrived, arrivals) = tokio::sync::mpsc::unbounded_channel();
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let permits = Arc::clone(&gate);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut read = Vec::new();
            let mut buffer = [0_u8; 4096];
            while !String::from_utf8_lossy(&read).contains("\r\n\r\n") {
                match socket.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => read.extend_from_slice(&buffer[..n]),
                }
            }
            let head = String::from_utf8_lossy(&read).into_owned();
            let path = head.split(' ').nth(1).unwrap_or_default().to_owned();
            if arrived.send(path.clone()).is_err() {
                return;
            }
            let Ok(permit) = permits.acquire().await else {
                return;
            };
            permit.forget();
            let body = routes
                .iter()
                .find(|(route, _)| *route == path)
                .map_or("{}", |(_, body)| body.as_str());
            let answer = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            if socket.write_all(answer.as_bytes()).await.is_ok() {
                socket.shutdown().await.ok();
            }
        }
    });
    (origin, arrivals, gate)
}

#[tokio::test]
async fn a_channel_check_gives_up_at_one_deadline_across_its_reads() {
    let h = harness().await;
    h.store
        .claim_guilds(h.a, &[guild(GUILD_A)], T0)
        .await
        .unwrap();
    let channel = json!({"id": CHANNEL_A.to_string(), "type": 0, "guild_id": GUILD_A.to_string(), "permission_overwrites": []});
    let (origin, mut arrivals, gate) = gated(vec![
        (
            format!("/api/v10/channels/{CHANNEL_A}"),
            channel.to_string(),
        ),
        (
            "/api/v10/users/@me".to_owned(),
            json!({"id": BOT_USER.to_string()}).to_string(),
        ),
    ])
    .await;
    let (kind, _) = on_origin(&h, &origin);
    let id = DestinationId::new(h.clock.now());
    let config = config(GUILD_A, CHANNEL_A);
    let prepare = kind.prepare(h.a, id, &config, None);
    // Each read answers inside the client's 10 s; together they pass 15 s.
    let slow_discord = async {
        within(arrivals.recv()).await;
        h.clock.advance(Duration::from_secs(9));
        gate.add_permits(1);
        within(arrivals.recv()).await;
        h.clock.advance(Duration::from_secs(6));
    };
    let (refused, ()) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(prepare, slow_discord)
    })
    .await
    .unwrap();
    assert!(
        matches!(&refused, Err(PrepareError::Unavailable(detail)) if detail.contains("15 s")),
        "{refused:?}"
    );
}
