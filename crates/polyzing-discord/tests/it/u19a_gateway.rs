//! U19a: the gateway against the fake gateway, button handlers and their authorization.
//!
//! Each test builds the gateway over a `ManualClock`, the SQLite store, an engine fake that
//! records what it is told, and a `FakeDiscord` on loopback replacing Discord's origin, as
//! `POLYZING_DISCORD_PROXY` does: the bot claims guild `GUILD` for the self-host tenant and
//! prepares a bot channel destination on `CHANNEL` through it. Every id is a synthetic snowflake;
//! interaction ids are made at the clock's time, so they are fresh unless the test says
//! otherwise.

use std::future::Future;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use futures_util::future::BoxFuture;
use polyzing_core::clock::{Clock as _, UtcMillis};
use polyzing_core::crypto::MasterKey;
use polyzing_core::destination::{DestinationClass, DestinationKind, DestinationStatus};
use polyzing_core::entitlements::Limits;
use polyzing_core::event::alert::{
    AlertTransition, TransitionKind, alert_id, delivery_id, transition_id,
};
use polyzing_core::event::envelope::Finality;
use polyzing_core::event::envelope::SourceKind;
use polyzing_core::event::fact::{ContentHash, FactKey};
use polyzing_core::ids::{
    AlertId, ConfigRevision, DestinationId, EventId, RuleId, RuleVersion, TenantId,
};
use polyzing_core::render::discord::ButtonAction;
use polyzing_core::rules::ast::{MuteSubject, MuteTarget, RuleBody, RuleStatus};
use polyzing_core::rules::mute::{AlertSubjects, MuteSet};
use polyzing_core::rules::policy::Notify;
use polyzing_core::seams::{Activation, EngineControl, EngineUnavailable, RuleTest, stop_signal};
use polyzing_core::seams::{
    ButtonAllow, DiscordGuildId, DiscordRoleId, DiscordSetup as _, DiscordSetupError,
    DiscordUserId, MAX_BUTTON_ALLOWS,
};
use polyzing_core::severity::Severity;
use polyzing_delivery::kinds::DestinationKindOps as _;
use polyzing_delivery::registry::{SendOutcome, SendRequest, Sender as _};
use polyzing_discord::authz::{Authority, Authorizer, Grant, Principal, allowed, authority};
use polyzing_discord::buttons::{Applied, Buttons, Done, Interaction, Refusal};
use polyzing_discord::gateway::{
    AUTHORIZE_WAIT, DRAIN_WAIT, Gateway, Handled, Ignored, MAX_PRESSES_IN_FLIGHT, SEEN_FOR,
};
use polyzing_discord::installations::{DiscordBotChannelKind, Installations};
use polyzing_discord::sender::{BotToken, DiscordBot, DiscordSender, RuleVersions};
use polyzing_discord::setup::BotSetup;
use polyzing_net::http::DiscordOrigin;
use polyzing_store::alerts::{AlertOrigin, AlertStore as _, NewAlert};
use polyzing_store::auth::AuditActor;
use polyzing_store::batch::{Batch, BatchCommitter as _, BatchItem, BatchLane};
use polyzing_store::discord::{AllowOutcome, DiscordInstallationStore as _};
use polyzing_store::error::StoreError;
use polyzing_store::outbox::{ClaimedDelivery, DeliveryContent};
use polyzing_store::rules::{
    AllowedMentions, DestinationStatusChange, DestinationStore as _, MuteStore as _,
    NewDestination, RuleStore as _, ScheduleStore as _, SealedConfig, TenantSettingsStore as _,
};
use polyzing_store::tenancy::TenantSlug;
use polyzing_store::tenancy::TenantStore as _;
use polyzing_store_sqlite::read_pool::READ_CONNECTIONS;
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_store_sqlite::writer::WriteLane;
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::fake_discord::{FakeDiscord, Received, Reply};
use polyzing_testkit::fake_gateway::{FakeGateway, SESSION_ID, Seen};
use polyzing_testkit::tempdir::TempDir;
use serde_json::{Value, json};
use twilight_model::application::interaction::Interaction as TwilightInteraction;
use twilight_model::guild::Permissions;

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
/// An interaction token, never a real one.
const INTERACTION_TOKEN: &str = "fake-interaction-token-part";

const GUILD: u64 = 1_100_000_000_000_000_001;
const OTHER_GUILD: u64 = 1_100_000_000_000_000_002;
const CHANNEL: u64 = 1_110_000_000_000_000_001;
const OTHER_CHANNEL: u64 = 1_110_000_000_000_000_002;
const BOT_ROLE: u64 = 1_200_000_000_000_000_001;
const MEMBER: u64 = 1_400_000_000_000_000_001;
const MESSAGE: u64 = 1_300_000_000_000_000_077;

/// Permissions as Discord writes them: Manage Guild, Administrator, and Send Messages alone.
const MANAGE_GUILD: &str = "32";
const ADMINISTRATOR: &str = "8";
const SEND_MESSAGES: &str = "2048";
/// View Channel, Send Messages and Embed Links.
const POST: &str = "19456";

const WALLET: &str = "0x1111111111111111111111111111111111111111";

/// Discord's epoch, in Unix milliseconds.
const DISCORD_EPOCH_MS: u64 = 1_420_070_400_000;

/// The `n`th synthetic snowflake made at `at`.
#[cfg(test)]
fn snowflake(at: UtcMillis, n: u64) -> u64 {
    ((u64::try_from(at.as_millis()).unwrap() - DISCORD_EPOCH_MS) << 22) | n
}

fn market() -> String {
    format!("0x{}", "cc".repeat(32))
}

#[cfg(test)]
async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(PATIENCE, future).await.unwrap()
}

// --- Fakes ----------------------------------------------------------------------------------------

/// Records what the engine is told and accepts it all.
#[derive(Default)]
struct FakeEngine {
    activated: Mutex<Vec<ConfigRevision>>,
    floods: Mutex<Vec<AlertId>>,
    /// Whether activations answer pending, as an engine busy past its 2 s wait does.
    pending: Mutex<bool>,
    /// Whether activations fail, as a stopped engine's do.
    down: Mutex<bool>,
}

impl FakeEngine {
    fn activated(&self) -> usize {
        self.activated
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    fn floods(&self) -> Vec<AlertId> {
        self.floods
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl EngineControl for FakeEngine {
    fn activate(
        &self,
        _tenant: TenantId,
        saved: ConfigRevision,
    ) -> BoxFuture<'_, Result<Activation, EngineUnavailable>> {
        self.activated
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(saved);
        let pending = *self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        let down = *self.down.lock().unwrap_or_else(PoisonError::into_inner);
        Box::pin(async move {
            if down {
                return Err(EngineUnavailable::Stopped);
            }
            Ok(if pending {
                Activation::Pending { active: None }
            } else {
                Activation::Active(saved)
            })
        })
    }

    fn test_rule(
        &self,
        _tenant: TenantId,
        _rule: RuleId,
    ) -> BoxFuture<'_, Result<RuleTest, EngineUnavailable>> {
        Box::pin(async { Ok(RuleTest::UnknownRule) })
    }

    fn acknowledge_flood(
        &self,
        _tenant: TenantId,
        alert: AlertId,
    ) -> BoxFuture<'_, Result<(), EngineUnavailable>> {
        self.floods
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(alert);
        Box::pin(async { Ok(()) })
    }
}

fn reply(status: u16, body: &Value) -> Reply {
    Reply::Status {
        status,
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        body: body.to_string(),
    }
}

/// What the bot reads to claim `GUILD` and prepare a destination on `CHANNEL`: its guilds, the
/// channel, its user, the guild's roles and its member.
fn setup_replies() -> [Reply; 5] {
    [
        reply(
            200,
            &json!([{"id": GUILD.to_string(), "name": "Desk", "permissions": "0"}]),
        ),
        reply(
            200,
            &json!({"id": CHANNEL.to_string(), "type": 0, "guild_id": GUILD.to_string(), "name": "alerts", "permission_overwrites": []}),
        ),
        reply(
            200,
            &json!({"id": APPLICATION.to_string(), "username": "polyzing", "bot": true}),
        ),
        reply(
            200,
            &json!([
                {"id": GUILD.to_string(), "name": "@everyone", "permissions": POST, "position": 0},
                {"id": BOT_ROLE.to_string(), "name": "PolyZing", "permissions": "0", "position": 1},
            ]),
        ),
        reply(
            200,
            &json!({"roles": [BOT_ROLE.to_string()], "joined_at": "2025-11-24T16:00:00Z"}),
        ),
    ]
}

// --- The harness ----------------------------------------------------------------------------------

struct Harness {
    clock: ManualClock,
    store: SqliteStore,
    fake: FakeDiscord,
    engine: Arc<FakeEngine>,
    bot: Arc<DiscordBot>,
    gateway: Arc<Gateway<SqliteStore>>,
    tenant: TenantId,
    rule: RuleId,
    destination: DestinationId,
    _dir: TempDir,
}

#[cfg(test)]
async fn harness() -> Harness {
    let dir = TempDir::new().unwrap();
    let clock = ManualClock::new(T0);
    let store = SqliteStore::open(&dir.path().join("polyzing.db"), Arc::new(clock.clone()))
        .await
        .unwrap();
    let tenant = store.ensure_default_tenant(T0).await.unwrap();
    let fake = FakeDiscord::spawn().await.unwrap();
    let origin = DiscordOrigin::replacement(&fake.origin()).unwrap();
    let key = MasterKey::generate().unwrap();
    let sender = DiscordSender::new(
        key.secret_cipher().unwrap(),
        origin.clone(),
        Arc::new(clock.clone()),
        Arc::new(store.clone()) as Arc<dyn RuleVersions>,
        None,
    )
    .unwrap();
    let bot = Arc::new(DiscordBot::new(
        Arc::new(sender),
        BotToken::parse(TOKEN).unwrap(),
    ));
    let installs = Arc::new(Installations::new(
        store.clone(),
        Arc::clone(&bot),
        Arc::new(clock.clone()),
        tenant,
    ));
    fake.reply(setup_replies());
    // Follow-up messages go to the interaction's webhook: the application id and the token.
    fake.add_webhook(APPLICATION, INTERACTION_TOKEN);
    within(installs.claim_all()).await.unwrap();
    let kind = DiscordBotChannelKind::new(installs);
    let id = DestinationId::new(T0);
    let config = json!({"guild_id": GUILD.to_string(), "channel_id": CHANNEL.to_string()});
    let prepared = within(kind.prepare(tenant, id, &config, None))
        .await
        .unwrap();
    let new = NewDestination {
        id,
        kind: DestinationKind::DiscordBotChannel,
        class: DestinationClass::Human,
        name: "Desk alerts".parse().unwrap(),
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
    let (destination, _) = store
        .create_destination(tenant, &new, &Limits::default(), AuditActor::System, T0)
        .await
        .unwrap();
    let body: RuleBody = serde_json::from_value(json!({
        "schema": "polyzing.rule/v1",
        "name": "Ops",
        "trigger": {"kind": "system"},
        "routes": [{"destination": destination}],
    }))
    .unwrap();
    let rule = store
        .create_rule(tenant, &body, RuleStatus::Active, &Limits::default(), T0)
        .await
        .unwrap()
        .rule;
    let engine = Arc::new(FakeEngine::default());
    let buttons = Buttons::new(
        store.clone(),
        Arc::clone(&engine) as Arc<dyn EngineControl>,
        key.secret_cipher().unwrap(),
        Arc::new(clock.clone()),
    );
    let gateway = Gateway::new(
        Arc::clone(&bot),
        BotToken::parse(TOKEN).unwrap(),
        origin,
        Arc::new(clock.clone()),
        Authorizer::new(store.clone(), tenant),
        buttons,
    )
    .unwrap();
    Harness {
        clock,
        store,
        fake,
        engine,
        bot,
        gateway: Arc::new(gateway),
        tenant,
        rule,
        destination,
        _dir: dir,
    }
}

/// A press as Discord sends it: in `guild` and `channel` (none for a direct message), by a
/// member with `permissions`, of the button `custom_id`.
fn press_json(
    id: u64,
    guild: Option<u64>,
    channel: u64,
    permissions: &str,
    custom_id: &str,
) -> Value {
    let user = json!({"id": MEMBER.to_string(), "username": "trader", "discriminator": "0", "avatar": null});
    let mut press = json!({
        "id": id.to_string(),
        "application_id": APPLICATION.to_string(),
        "type": 3,
        "token": INTERACTION_TOKEN,
        "version": 1,
        "channel": {"id": channel.to_string(), "type": 0},
        "channel_id": channel.to_string(),
        "data": {"custom_id": custom_id, "component_type": 2},
        "entitlements": [],
        "authorizing_integration_owners": {},
        "attachment_size_limit": 26_214_400,
        "locale": "en-US",
    });
    match guild {
        Some(guild) => {
            press["guild_id"] = guild.to_string().into();
            press["member"] = json!({
                "user": user,
                "roles": [],
                "joined_at": "2025-11-24T16:00:00.000000+00:00",
                "communication_disabled_until": null,
                "nick": null,
                "deaf": false,
                "mute": false,
                "flags": 0,
                "permissions": permissions,
            });
        }
        None => press["user"] = user,
    }
    press
}

#[cfg(test)]
fn interaction(value: Value) -> TwilightInteraction {
    serde_json::from_value(value).unwrap()
}

#[cfg(test)]
impl Harness {
    /// Commits an alert of the harness's rule with `facts`, raised as `origin`.
    async fn alert(&self, facts: Value, origin: AlertOrigin) -> AlertId {
        self.alert_of(self.rule, facts, origin).await
    }

    /// Commits an alert of `rule` with `facts`, raised as `origin`.
    async fn alert_of(&self, rule: RuleId, facts: Value, origin: AlertOrigin) -> AlertId {
        let fact = FactKey::event(EventId::new(self.clock.now()));
        let alert = alert_id(self.tenant, rule, &fact);
        let n = NonZeroU32::MIN;
        let fired = AlertTransition {
            alert_id: alert,
            id: transition_id(alert, n),
            n,
            kind: TransitionKind::Fired,
            at: self.clock.now(),
            rule_id: rule,
            rule_version: RuleVersion::FIRST,
            severity: Severity::Warn,
            facts: facts.as_object().cloned().unwrap_or_default(),
            corrects: None,
        };
        let new = NewAlert {
            tenant: self.tenant,
            content_hash: ContentHash::of_json(&json!({"fact": fact.as_str()})),
            fact_key: fact,
            fact_revision: 0,
            finality: Finality::NotApplicable,
            origin,
            fired,
            event: None,
            deliveries: Vec::new(),
        };
        let batch = Batch {
            items: vec![BatchItem::Alert(new)],
            lane: BatchLane::Facts,
        };
        self.store.commit_batch(batch).await.unwrap();
        alert
    }

    fn custom_id(&self, action: ButtonAction, alert: AlertId) -> String {
        format!("pz1:{}:{alert}:{}", action.as_str(), self.destination)
    }

    /// The `n`th press, now, in `GUILD` and `CHANNEL`, by a member with `permissions`.
    fn press(&self, n: u64, permissions: &str, custom_id: &str) -> TwilightInteraction {
        let id = snowflake(self.clock.now(), n);
        interaction(press_json(id, Some(GUILD), CHANNEL, permissions, custom_id))
    }

    /// Handles `press`, with Discord accepting its initial answer; a follow-up goes to the
    /// interaction's webhook, which the fake accepts.
    async fn handle(&self, press: TwilightInteraction) -> Handled {
        self.fake.reply([Reply::status(204)]);
        within(self.gateway.handle(press)).await
    }

    /// The follow-up messages sent so far.
    fn followups(&self) -> Vec<Received> {
        let path = format!("/api/v10/webhooks/{APPLICATION}/{INTERACTION_TOKEN}");
        self.fake
            .received()
            .into_iter()
            .filter(|request| request.path.starts_with(&path))
            .collect()
    }

    /// The answers to interactions sent so far.
    fn answers(&self) -> Vec<Received> {
        self.fake
            .received()
            .into_iter()
            .filter(|request| request.path.starts_with("/api/v10/interactions/"))
            .collect()
    }

    /// The principal the gateway's authorizer finds for `press`.
    async fn gateway_principal(&self, press: &TwilightInteraction) -> Option<Principal> {
        let press = Interaction::button(press.clone()).unwrap();
        Authorizer::new(self.store.clone(), self.tenant)
            .principal(&press)
            .await
            .unwrap()
    }

    async fn mutes(&self) -> Vec<polyzing_store::rules::StoredMute> {
        self.store
            .mutes(self.tenant, self.clock.now())
            .await
            .unwrap()
    }
}

#[cfg(test)]
fn subjects_of(rule: RuleId, wallet: Option<&str>) -> AlertSubjects<'static> {
    AlertSubjects {
        rule,
        labels: &[],
        wallet: wallet.map(|wallet| wallet.parse().unwrap()),
        market: None,
        tags: &[],
        source: None,
        source_kind: SourceKind::System,
        notional: None,
    }
}

// --- Buttons on messages --------------------------------------------------------------------------

#[tokio::test]
async fn a_bot_alert_carries_the_three_buttons_naming_its_alert_and_destination() {
    let h = harness().await;
    let destination = h
        .store
        .destination(h.tenant, h.destination)
        .await
        .unwrap()
        .unwrap();
    let fact = FactKey::event(EventId::new(T0));
    let alert = alert_id(h.tenant, h.rule, &fact);
    let n = NonZeroU32::MIN;
    let transition = AlertTransition {
        alert_id: alert,
        id: transition_id(alert, n),
        n,
        kind: TransitionKind::Fired,
        at: T0,
        rule_id: h.rule,
        rule_version: RuleVersion::FIRST,
        severity: Severity::Warn,
        facts: polyzing_core::rules::catalog::example_facts(
            polyzing_core::rules::catalog::TriggerKind::System,
        )
        .unwrap(),
        corrects: None,
    };
    let row = ClaimedDelivery {
        tenant: h.tenant,
        id: delivery_id(transition.id, h.destination),
        destination: h.destination,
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
    h.fake
        .reply([reply(200, &json!({"id": MESSAGE.to_string(), "type": 0}))]);
    let sent = within(h.bot.send(SendRequest {
        tenant: h.tenant,
        destination: &destination,
        delivery: &row,
        now: T0,
    }))
    .await;
    assert!(matches!(sent, SendOutcome::Sent(_)), "{sent:?}");

    let posted = h.fake.received().pop().unwrap();
    assert_eq!(posted.path, format!("/api/v10/channels/{CHANNEL}/messages"));
    let body = posted.json();
    let buttons = body["components"][0]["components"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let ids: Vec<&str> = buttons
        .iter()
        .filter_map(|button| button["custom_id"].as_str())
        .collect();
    let dst = h.destination;
    assert_eq!(
        ids,
        [
            format!("pz1:mute:{alert}:{dst}"),
            format!("pz1:snooze:{alert}:{dst}"),
            format!("pz1:ack:{alert}:{dst}"),
        ],
        "{body}"
    );
}

// --- The handler ----------------------------------------------------------------------------------

#[tokio::test]
async fn mute_here_mutes_the_alerts_wallet_on_this_destination_for_an_hour() {
    let h = harness().await;
    let alert = h
        .alert(
            json!({"wallet": WALLET, "market": market()}),
            AlertOrigin::Rule,
        )
        .await;
    let press = h.press(1, MANAGE_GUILD, &h.custom_id(ButtonAction::MuteHere, alert));

    assert_eq!(
        h.handle(press).await,
        Handled::Answered(Ok(Done::MutedWallet(Applied::Active)))
    );

    let mutes = h.mutes().await;
    assert_eq!(mutes.len(), 1);
    let mute = &mutes[0].body;
    assert_eq!(mute.subject, MuteSubject::Wallet(WALLET.parse().unwrap()));
    assert_eq!(mute.target, MuteTarget::Destination(h.destination));
    assert_eq!(mute.spare_at, Severity::Critical);
    assert_eq!(
        mute.expires_at,
        Some(T0.saturating_add(Duration::from_secs(3_600)))
    );
    assert_eq!(h.engine.activated(), 1);

    // Scoped to this destination: another Human destination still delivers.
    let set = MuteSet::new(
        mutes
            .iter()
            .map(|mute| (mute.id, mute.body.clone()))
            .collect(),
    );
    let subjects = subjects_of(h.rule, Some(WALLET));
    let elsewhere = DestinationId::new(T0.saturating_add(Duration::from_secs(1)));
    assert!(
        set.covering(
            &subjects,
            h.destination,
            DestinationClass::Human,
            Severity::Warn,
            T0
        )
        .is_some()
    );
    assert!(
        set.covering(
            &subjects,
            elsewhere,
            DestinationClass::Human,
            Severity::Warn,
            T0
        )
        .is_none()
    );

    let answers = h.answers();
    assert_eq!(answers.len(), 1);
    let answer = &answers[0];
    let id = snowflake(T0, 1);
    assert_eq!(
        answer.path,
        format!("/api/v10/interactions/{id}/{INTERACTION_TOKEN}/callback")
    );
    // Deferred, ephemeral, before anything was saved; the outcome follows up.
    let body = answer.json();
    assert_eq!(body["type"], 5, "{body}");
    assert_eq!(body["data"]["flags"], 64, "ephemeral: {body}");
    let followups = h.followups();
    assert_eq!(followups.len(), 1);
    let received = h.fake.received();
    let at = |path: &str| received.iter().position(|request| request.path == path);
    assert!(
        at(&answer.path) < at(&followups[0].path),
        "the deferral goes first"
    );
    let body = followups[0].json();
    assert_eq!(body["flags"], 64, "ephemeral: {body}");
    assert_eq!(
        body["content"],
        Done::MutedWallet(Applied::Active).message()
    );
    assert_eq!(body["allowed_mentions"], json!({"parse": []}), "{body}");
}

#[tokio::test]
async fn a_press_discord_will_not_let_us_acknowledge_changes_nothing() {
    let h = harness().await;
    let alert = h.alert(json!({"wallet": WALLET}), AlertOrigin::Rule).await;
    let custom_id = h.custom_id(ButtonAction::MuteHere, alert);
    // Too late (10062 Unknown interaction) and already acknowledged (40060).
    let refusals = [
        reply(
            404,
            &json!({"message": "Unknown interaction", "code": 10_062}),
        ),
        reply(
            400,
            &json!({"message": "Interaction has already been acknowledged.", "code": 40_060}),
        ),
    ];
    for (n, refusal) in (1..).zip(refusals) {
        h.fake.reply([refusal]);
        let press = h.press(n, MANAGE_GUILD, &custom_id);
        assert_eq!(
            within(h.gateway.handle(press)).await,
            Handled::Unacknowledged
        );
    }
    assert!(h.mutes().await.is_empty());
    assert_eq!(h.engine.activated(), 0);
    assert!(h.followups().is_empty());
}

#[tokio::test]
async fn a_mute_the_engine_has_not_activated_yet_says_so() {
    let h = harness().await;
    *h.engine
        .pending
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = true;
    let alert = h.alert(json!({"wallet": WALLET}), AlertOrigin::Rule).await;
    let press = h.press(1, MANAGE_GUILD, &h.custom_id(ButtonAction::MuteHere, alert));
    let pending = Done::MutedWallet(Applied::Pending);
    assert_eq!(h.handle(press).await, Handled::Answered(Ok(pending)));
    assert_ne!(
        pending.message(),
        Done::MutedWallet(Applied::Active).message()
    );
    assert_eq!(h.followups()[0].json()["content"], pending.message());
    assert_eq!(h.mutes().await.len(), 1, "saved");

    // An engine that does not take it at all: saved, and pending, not active.
    *h.engine.down.lock().unwrap_or_else(PoisonError::into_inner) = true;
    let press = h.press(
        2,
        MANAGE_GUILD,
        &h.custom_id(ButtonAction::SnoozeRule, alert),
    );
    assert_eq!(
        h.handle(press).await,
        Handled::Answered(Ok(Done::Snoozed(Applied::Pending)))
    );
    assert_eq!(h.mutes().await.len(), 2, "saved");
}

#[tokio::test]
async fn discord_not_a_fast_local_clock_decides_whether_a_press_is_late() {
    let h = harness().await;
    let alert = h.alert(json!({"wallet": WALLET}), AlertOrigin::Rule).await;
    let custom_id = h.custom_id(ButtonAction::MuteHere, alert);
    // Discord made these presses at T0; the host's clock runs 4 s ahead of it.
    h.clock.advance(Duration::from_secs(4));

    let fresh = press_json(
        snowflake(T0, 1),
        Some(GUILD),
        CHANNEL,
        MANAGE_GUILD,
        &custom_id,
    );
    assert_eq!(
        h.handle(interaction(fresh)).await,
        Handled::Answered(Ok(Done::MutedWallet(Applied::Active)))
    );
    assert_eq!(h.mutes().await.len(), 1);
    assert_eq!(h.engine.activated(), 1);

    // When Discord does say it is too late, nothing is written.
    h.fake.reply([reply(
        404,
        &json!({"message": "Unknown interaction", "code": 10_062}),
    )]);
    let late = press_json(
        snowflake(T0, 2),
        Some(GUILD),
        CHANNEL,
        MANAGE_GUILD,
        &custom_id,
    );
    assert_eq!(
        within(h.gateway.handle(interaction(late))).await,
        Handled::Unacknowledged
    );
    assert_eq!(h.mutes().await.len(), 1);
    assert_eq!(h.engine.activated(), 1);
}

#[tokio::test]
async fn a_refusal_discord_will_not_take_is_unacknowledged() {
    let h = harness().await;
    h.fake.reply([reply(
        404,
        &json!({"message": "Unknown interaction", "code": 10_062}),
    )]);
    let press = h.press(1, MANAGE_GUILD, "pz1:mute");
    assert_eq!(
        within(h.gateway.handle(press)).await,
        Handled::Unacknowledged
    );
    assert_eq!(h.answers().len(), 1);
}

#[tokio::test]
async fn a_mute_spares_from_the_tenants_default_quiet_bypass() {
    let h = harness().await;
    let schedule: polyzing_core::schedule::QuietSchedule = serde_json::from_value(json!({
        "tz": "UTC",
        "days": [{"day": "mon", "ranges": [{"start": "22:00", "end": "07:00"}]}],
        "behaviour": "skip",
        "bypass_at": "error",
    }))
    .unwrap();
    let new = polyzing_store::rules::NewSchedule {
        name: "Nights".parse().unwrap(),
        schedule,
    };
    let (id, _) = h.store.create_schedule(h.tenant, &new, T0).await.unwrap();
    let patch = polyzing_store::rules::TenantSettingsPatch {
        default_quiet_schedule: Some(Some(id)),
        ..polyzing_store::rules::TenantSettingsPatch::default()
    };
    h.store
        .update_tenant_settings(h.tenant, &patch, T0)
        .await
        .unwrap();
    let alert = h.alert(json!({"wallet": WALLET}), AlertOrigin::Rule).await;
    for (n, action) in [(1, ButtonAction::MuteHere), (2, ButtonAction::SnoozeRule)] {
        let press = h.press(n, MANAGE_GUILD, &h.custom_id(action, alert));
        assert!(
            matches!(h.handle(press).await, Handled::Answered(Ok(_))),
            "{action:?}"
        );
    }
    let mutes = h.mutes().await;
    assert_eq!(mutes.len(), 2);
    assert!(
        mutes
            .iter()
            .all(|mute| mute.body.spare_at == Severity::Error),
        "{mutes:?}"
    );
}

#[tokio::test]
async fn mute_here_falls_back_to_the_market_and_refuses_an_alert_naming_neither() {
    let h = harness().await;
    let on_market = h
        .alert(json!({"market": market()}), AlertOrigin::Rule)
        .await;
    let neither = h
        .alert(json!({"kind": "app.deploy"}), AlertOrigin::Rule)
        .await;
    let test = h.alert(json!({"wallet": WALLET}), AlertOrigin::Test).await;

    let press = h.press(
        1,
        MANAGE_GUILD,
        &h.custom_id(ButtonAction::MuteHere, on_market),
    );
    assert_eq!(
        h.handle(press).await,
        Handled::Answered(Ok(Done::MutedMarket(Applied::Active)))
    );
    let mutes = h.mutes().await;
    assert_eq!(mutes.len(), 1);
    assert_eq!(
        mutes[0].body.subject,
        MuteSubject::Market(market().parse().unwrap())
    );

    for (n, alert) in [(2, neither), (3, test)] {
        let press = h.press(n, MANAGE_GUILD, &h.custom_id(ButtonAction::MuteHere, alert));
        assert_eq!(
            h.handle(press).await,
            Handled::Answered(Err(Refusal::NothingToMute))
        );
    }
    assert_eq!(h.mutes().await.len(), 1);
    let last = h.followups().pop().unwrap().json();
    assert_eq!(last["content"], Refusal::NothingToMute.message());
    assert_eq!(last["flags"], 64);
}

#[tokio::test]
async fn snooze_mutes_the_rule_on_human_destinations_and_leaves_webhooks_delivering() {
    let h = harness().await;
    let alert = h.alert(json!({"wallet": WALLET}), AlertOrigin::Rule).await;
    let press = h.press(
        1,
        ADMINISTRATOR,
        &h.custom_id(ButtonAction::SnoozeRule, alert),
    );

    assert_eq!(
        h.handle(press).await,
        Handled::Answered(Ok(Done::Snoozed(Applied::Active)))
    );

    let mutes = h.mutes().await;
    assert_eq!(mutes.len(), 1);
    assert_eq!(mutes[0].body.subject, MuteSubject::Rule(h.rule));
    assert_eq!(mutes[0].body.target, MuteTarget::Human);
    assert_eq!(
        mutes[0].body.expires_at,
        Some(T0.saturating_add(Duration::from_secs(3_600)))
    );
    let set = MuteSet::new(
        mutes
            .iter()
            .map(|mute| (mute.id, mute.body.clone()))
            .collect(),
    );
    let subjects = subjects_of(h.rule, None);
    let webhook = DestinationId::new(T0.saturating_add(Duration::from_secs(1)));
    assert!(
        set.covering(
            &subjects,
            h.destination,
            DestinationClass::Human,
            Severity::Warn,
            T0
        )
        .is_some()
    );
    assert!(
        set.covering(
            &subjects,
            webhook,
            DestinationClass::Machine,
            Severity::Warn,
            T0
        )
        .is_none(),
        "the webhook route keeps delivering"
    );
    let an_hour_later = T0.saturating_add(Duration::from_secs(3_600));
    assert!(
        set.covering(
            &subjects,
            h.destination,
            DestinationClass::Human,
            Severity::Warn,
            an_hour_later
        )
        .is_none()
    );
}

#[tokio::test]
async fn acknowledge_marks_only_system_alerts_and_flood_trips_and_tells_the_engine_of_a_trip() {
    let h = harness().await;
    // An alert of an ordinary rule is not acknowledged, as the API refuses it.
    let ordinary = h.alert(json!({"wallet": WALLET}), AlertOrigin::Rule).await;
    let press = h.press(
        9,
        MANAGE_GUILD,
        &h.custom_id(ButtonAction::Acknowledge, ordinary),
    );
    assert_eq!(
        h.handle(press).await,
        Handled::Answered(Err(Refusal::NotAcknowledgeable))
    );
    let stored = h.store.alert(h.tenant, ordinary).await.unwrap().unwrap();
    assert_eq!(stored.summary.acknowledged_at, None);
    assert_eq!(
        h.followups().pop().unwrap().json()["content"],
        "Only system alerts and flood trips are acknowledged."
    );

    let system = h.store.ensure_system_rule(h.tenant, T0).await.unwrap();
    let alert = h
        .alert_of(
            system,
            json!({"kind": "system.source_down"}),
            AlertOrigin::Rule,
        )
        .await;
    let press = h.press(
        1,
        MANAGE_GUILD,
        &h.custom_id(ButtonAction::Acknowledge, alert),
    );

    assert_eq!(
        h.handle(press).await,
        Handled::Answered(Ok(Done::Acknowledged))
    );
    let stored = h.store.alert(h.tenant, alert).await.unwrap().unwrap();
    assert_eq!(stored.summary.acknowledged_at, Some(T0));
    assert!(h.engine.floods().is_empty());
    assert!(h.mutes().await.is_empty());

    let flood = h
        .alert(
            json!({}),
            AlertOrigin::FloodTrip {
                destination: h.destination,
                until_acknowledged: true,
            },
        )
        .await;
    let press = h.press(
        2,
        MANAGE_GUILD,
        &h.custom_id(ButtonAction::Acknowledge, flood),
    );
    assert_eq!(
        h.handle(press).await,
        Handled::Answered(Ok(Done::Acknowledged))
    );
    assert_eq!(h.engine.floods(), [flood]);
}

#[tokio::test]
async fn a_member_without_manage_guild_gets_an_ephemeral_refusal_and_nothing_changes() {
    let h = harness().await;
    let alert = h.alert(json!({"wallet": WALLET}), AlertOrigin::Rule).await;
    for (n, action) in [
        (1, ButtonAction::MuteHere),
        (2, ButtonAction::SnoozeRule),
        (3, ButtonAction::Acknowledge),
    ] {
        let press = h.press(n, SEND_MESSAGES, &h.custom_id(action, alert));
        assert_eq!(
            h.handle(press).await,
            Handled::Answered(Err(Refusal::NotAllowed)),
            "{action:?}"
        );
    }
    // A malformed button from a member who may not act is refused for the member, not the button.
    let press = h.press(4, SEND_MESSAGES, "pz1:ack:nonsense");
    assert_eq!(
        h.handle(press).await,
        Handled::Answered(Err(Refusal::NotAllowed))
    );

    assert!(h.mutes().await.is_empty());
    let stored = h.store.alert(h.tenant, alert).await.unwrap().unwrap();
    assert_eq!(stored.summary.acknowledged_at, None);
    assert_eq!(h.engine.activated(), 0);
    let answers = h.answers();
    assert_eq!(answers.len(), 4);
    for answer in answers {
        let body = answer.json();
        assert_eq!(body["data"]["flags"], 64, "{body}");
        assert_eq!(body["data"]["content"], Refusal::NotAllowed.message());
    }
}

#[test]
fn manage_guild_or_administrator_grants_and_nothing_else_does() {
    let granted = Authority::Granted(Grant::ManageGuild);
    assert_eq!(authority(Some(Permissions::MANAGE_GUILD)), granted);
    assert_eq!(authority(Some(Permissions::ADMINISTRATOR)), granted);
    assert_eq!(
        authority(Some(Permissions::MANAGE_GUILD | Permissions::SEND_MESSAGES)),
        granted
    );
    assert_eq!(
        authority(Some(
            Permissions::MANAGE_CHANNELS | Permissions::MANAGE_ROLES
        )),
        Authority::Refused
    );
    assert_eq!(authority(Some(Permissions::empty())), Authority::Refused);
    assert_eq!(authority(None), Authority::Refused);
}

#[tokio::test]
async fn a_guild_the_tenant_does_not_own_and_a_direct_message_are_ignored() {
    let h = harness().await;
    let alert = h.alert(json!({"wallet": WALLET}), AlertOrigin::Rule).await;
    let custom_id = h.custom_id(ButtonAction::MuteHere, alert);
    let before = h.fake.received().len();

    let foreign = interaction(press_json(
        snowflake(T0, 1),
        Some(OTHER_GUILD),
        OTHER_CHANNEL,
        MANAGE_GUILD,
        &custom_id,
    ));
    assert_eq!(
        within(h.gateway.handle(foreign)).await,
        Handled::Ignored(Ignored::NotOwned)
    );
    let direct = interaction(press_json(
        snowflake(T0, 2),
        None,
        OTHER_CHANNEL,
        MANAGE_GUILD,
        &custom_id,
    ));
    assert_eq!(
        within(h.gateway.handle(direct)).await,
        Handled::Ignored(Ignored::NotOwned)
    );

    assert_eq!(h.fake.received().len(), before, "nothing answered");
    assert!(h.mutes().await.is_empty());
}

#[tokio::test]
async fn a_button_of_a_disabled_or_deleted_destination_does_nothing() {
    let h = harness().await;
    let alert = h.alert(json!({"wallet": WALLET}), AlertOrigin::Rule).await;
    let off = DestinationStatusChange {
        status: DestinationStatus::Disabled,
        reason: None,
    };
    h.store
        .set_destination_status(h.tenant, h.destination, &off, AuditActor::System, T0)
        .await
        .unwrap();
    let press = h.press(1, MANAGE_GUILD, &h.custom_id(ButtonAction::MuteHere, alert));
    assert_eq!(
        h.handle(press).await,
        Handled::Answered(Err(Refusal::DestinationOff))
    );

    h.store
        .delete_destination(h.tenant, h.destination, AuditActor::System, T0)
        .await
        .unwrap();
    for (n, action) in [
        (2, ButtonAction::MuteHere),
        (3, ButtonAction::SnoozeRule),
        (4, ButtonAction::Acknowledge),
    ] {
        let press = h.press(n, MANAGE_GUILD, &h.custom_id(action, alert));
        assert_eq!(
            h.handle(press).await,
            Handled::Answered(Err(Refusal::DestinationGone)),
            "{action:?}"
        );
    }
    assert!(h.mutes().await.is_empty());
    let stored = h.store.alert(h.tenant, alert).await.unwrap().unwrap();
    assert_eq!(stored.summary.acknowledged_at, None);
}

#[tokio::test]
async fn a_press_from_another_channel_or_of_an_unknown_alert_is_refused() {
    let h = harness().await;
    let alert = h.alert(json!({"wallet": WALLET}), AlertOrigin::Rule).await;
    let custom_id = h.custom_id(ButtonAction::MuteHere, alert);
    let elsewhere = interaction(press_json(
        snowflake(T0, 1),
        Some(GUILD),
        OTHER_CHANNEL,
        MANAGE_GUILD,
        &custom_id,
    ));
    assert_eq!(
        h.handle(elsewhere).await,
        Handled::Answered(Err(Refusal::OtherChannel))
    );

    let unknown = alert_id(h.tenant, h.rule, &FactKey::event(EventId::new(T0)));
    let press = h.press(
        2,
        MANAGE_GUILD,
        &h.custom_id(ButtonAction::Acknowledge, unknown),
    );
    assert_eq!(
        h.handle(press).await,
        Handled::Answered(Err(Refusal::AlertGone))
    );
    assert!(h.mutes().await.is_empty());
}

#[tokio::test]
async fn an_expired_duplicate_or_malformed_press_does_nothing() {
    let h = harness().await;
    let alert = h.alert(json!({"wallet": WALLET}), AlertOrigin::Rule).await;
    let custom_id = h.custom_id(ButtonAction::MuteHere, alert);

    // Pressed now, delivered twice: once acted on.
    let press = press_json(
        snowflake(T0, 1),
        Some(GUILD),
        CHANNEL,
        MANAGE_GUILD,
        &custom_id,
    );
    assert_eq!(
        h.handle(interaction(press.clone())).await,
        Handled::Answered(Ok(Done::MutedWallet(Applied::Active)))
    );
    assert_eq!(
        h.handle(interaction(press)).await,
        Handled::Ignored(Ignored::Duplicate)
    );
    assert_eq!(h.mutes().await.len(), 1);

    // Delivered past the dedup window, as a replay after an outage is: dropped, and logged.
    let capture = Capture(Arc::new(tokio::sync::watch::Sender::new(Vec::new())));
    let logging = tracing::subscriber::set_default(capture.clone());
    let old = press_json(
        snowflake(T0, 2),
        Some(GUILD),
        CHANNEL,
        MANAGE_GUILD,
        &custom_id,
    );
    h.clock.advance(SEEN_FOR + Duration::from_secs(1));
    assert_eq!(
        h.handle(interaction(old)).await,
        Handled::Ignored(Ignored::Expired)
    );
    drop(logging);
    assert!(
        capture
            .0
            .borrow()
            .iter()
            .any(|line| line.contains("WARN") && line.contains("replay")),
        "{:?}",
        capture.0.borrow()
    );

    for (n, malformed) in [
        (3, String::new()),
        (4, "pz1:mute".to_owned()),
        (5, format!("pz1:delete:{alert}:{}", h.destination)),
        (6, format!("pz9:mute:{alert}:{}", h.destination)),
    ] {
        let press = h.press(n, MANAGE_GUILD, &malformed);
        assert_eq!(
            h.handle(press).await,
            Handled::Answered(Err(Refusal::Malformed)),
            "{malformed:?}"
        );
    }
    assert_eq!(h.mutes().await.len(), 1);
    assert_eq!(h.answers().len(), 5, "one success and four refusals");
}

#[tokio::test]
async fn a_slash_command_is_left_alone() {
    let h = harness().await;
    let mut command = press_json(snowflake(T0, 1), Some(GUILD), CHANNEL, MANAGE_GUILD, "x");
    command["type"] = 2.into();
    command["data"] = json!({"id": "1500000000000000001", "name": "rules", "type": 1});
    assert_eq!(
        within(h.gateway.handle(interaction(command))).await,
        Handled::Ignored(Ignored::NotAButton)
    );
}

// --- The gateway ----------------------------------------------------------------------------------

#[tokio::test]
async fn the_gateway_identifies_resumes_after_a_disconnect_and_closes_on_stop() {
    let h = harness().await;
    let gateway = FakeGateway::spawn().await.unwrap();
    let system = h.store.ensure_system_rule(h.tenant, T0).await.unwrap();
    let alert = h.alert_of(system, json!({}), AlertOrigin::Rule).await;
    h.fake.reply([reply(200, &gateway.gateway_bot())]);
    let (stop, signal) = stop_signal();
    let running = tokio::spawn(Arc::clone(&h.gateway).run(signal));

    let seen = within(
        gateway.wait_until(|seen| seen.iter().any(|seen| matches!(seen, Seen::Identified(_)))),
    )
    .await;
    let Some(Seen::Connected(query)) = seen.first() else {
        unreachable!("{seen:?}");
    };
    assert!(
        query.contains("v=10") && query.contains("encoding=json"),
        "{query}"
    );
    assert!(query.contains("compress=zlib-stream"), "{query}");
    assert!(
        seen.contains(&Seen::Identified(0)),
        "no intents at all: {seen:?}"
    );

    // A press on the live connection is answered.
    h.fake.reply([Reply::status(204)]);
    let custom_id = h.custom_id(ButtonAction::Acknowledge, alert);
    let first = press_json(
        snowflake(T0, 1),
        Some(GUILD),
        CHANNEL,
        MANAGE_GUILD,
        &custom_id,
    );
    let before = h.fake.received().len();
    assert!(gateway.dispatch("INTERACTION_CREATE", first));
    // The deferral and the follow-up.
    within(h.fake.wait_for(before + 2)).await;
    assert_eq!(h.answers().len(), 1);

    // The connection drops; the shard resumes its session, without identifying again.
    assert!(gateway.drop_connection());
    let resumed =
        within(gateway.wait_until(|seen| seen.iter().any(|seen| matches!(seen, Seen::Resumed(_)))))
            .await;
    assert!(
        resumed.contains(&Seen::Resumed(SESSION_ID.to_owned())),
        "{resumed:?}"
    );
    let identified = resumed
        .iter()
        .filter(|seen| matches!(seen, Seen::Identified(_)))
        .count();
    assert_eq!(identified, 1, "{resumed:?}");

    h.fake.reply([Reply::status(204)]);
    let second = press_json(
        snowflake(T0, 2),
        Some(GUILD),
        CHANNEL,
        MANAGE_GUILD,
        &custom_id,
    );
    let before = h.fake.received().len();
    assert!(gateway.dispatch("INTERACTION_CREATE", second));
    // The deferral and the follow-up.
    within(h.fake.wait_for(before + 2)).await;
    assert_eq!(h.answers().len(), 2);
    let acknowledged = h.store.alert(h.tenant, alert).await.unwrap().unwrap();
    assert_eq!(acknowledged.summary.acknowledged_at, Some(T0));

    // Stopping closes the shard with 1000 and ends the task.
    stop.stop();
    within(running).await.unwrap();
    let closed =
        within(gateway.wait_until(|seen| seen.iter().any(|seen| matches!(seen, Seen::Closed(_)))))
            .await;
    assert!(closed.contains(&Seen::Closed(1000)), "{closed:?}");
    let located: Vec<String> = h
        .fake
        .received()
        .iter()
        .filter(|request| request.path == "/api/v10/gateway/bot")
        .map(|request| request.method.clone())
        .collect();
    assert_eq!(located, ["GET"]);
}

#[tokio::test]
async fn a_gateway_discord_cannot_locate_waits_and_stops_cleanly() {
    let h = harness().await;
    h.fake
        .reply([reply(503, &json!({"message": "unavailable"}))]);
    let before = h.fake.received().len();
    let (stop, signal) = stop_signal();
    let running = tokio::spawn(Arc::clone(&h.gateway).run(signal));
    within(h.fake.wait_for(before + 1)).await;
    stop.stop();
    within(running).await.unwrap();
}

#[tokio::test]
async fn no_debug_or_error_shows_the_bot_or_interaction_token() {
    let h = harness().await;
    let press = Interaction::button(h.press(1, MANAGE_GUILD, "pz1:ack:x:y")).unwrap();
    for shown in [format!("{:?}", h.gateway), format!("{press:?}")] {
        assert!(!shown.contains(TOKEN_PART), "{shown}");
        assert!(!shown.contains("Zz9fake"), "{shown}");
        assert!(!shown.contains(INTERACTION_TOKEN), "{shown}");
    }
    // An answer Discord refuses is logged by its status, never its path.
    h.fake.reply([reply(
        401,
        &json!({"message": "401: Unauthorized", "code": 0}),
    )]);
    let alert = h.alert(json!({"wallet": WALLET}), AlertOrigin::Rule).await;
    let handled = within(h.gateway.handle(h.press(
        2,
        MANAGE_GUILD,
        &h.custom_id(ButtonAction::Acknowledge, alert),
    )))
    .await;
    assert_eq!(handled, Handled::Unacknowledged);
}

// --- Logs -----------------------------------------------------------------------------------------

/// Every event and span logged on this thread, with every field, at every level.
#[derive(Clone)]
struct Capture(Arc<tokio::sync::watch::Sender<Vec<String>>>);

struct Fields(String);

impl tracing::field::Visit for Fields {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.push_str(&format!(" {}={value:?}", field.name()));
    }
}

impl tracing::Subscriber for Capture {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        let mut fields = Fields(String::new());
        span.record(&mut fields);
        self.0
            .send_modify(|lines| lines.push(format!("SPAN{}", fields.0)));
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, values: &tracing::span::Record<'_>) {
        let mut fields = Fields(String::new());
        values.record(&mut fields);
        self.0
            .send_modify(|lines| lines.push(format!("RECORD{}", fields.0)));
    }

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut fields = Fields(String::new());
        event.record(&mut fields);
        let level = event.metadata().level();
        self.0
            .send_modify(|lines| lines.push(format!("{level}{}", fields.0)));
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

#[tokio::test]
async fn an_interaction_the_gateway_cannot_read_never_logs_its_token() {
    let capture = Capture(Arc::new(tokio::sync::watch::Sender::new(Vec::new())));
    let _logging = tracing::subscriber::set_default(capture.clone());
    let h = harness().await;
    let gateway = FakeGateway::spawn().await.unwrap();
    h.fake.reply([reply(200, &gateway.gateway_bot())]);
    let (stop, signal) = stop_signal();
    let running = tokio::spawn(Arc::clone(&h.gateway).run(signal));
    within(gateway.wait_until(|seen| seen.iter().any(|seen| matches!(seen, Seen::Identified(_)))))
        .await;

    // twilight-model 0.18 requires attachment_size_limit, so this event cannot be read.
    let mut unreadable = press_json(
        snowflake(T0, 1),
        Some(GUILD),
        CHANNEL,
        MANAGE_GUILD,
        "pz1:ack:x:y",
    );
    unreadable
        .as_object_mut()
        .unwrap()
        .remove("attachment_size_limit");
    assert!(gateway.dispatch("INTERACTION_CREATE", unreadable));
    let mut lines = capture.0.subscribe();
    within(lines.wait_for(|lines| lines.iter().any(|line| line.contains("a read failed"))))
        .await
        .unwrap();
    stop.stop();
    within(running).await.unwrap();

    let logged = capture.0.borrow().clone();
    let failed: Vec<&String> = logged
        .iter()
        .filter(|line| line.contains("a read failed"))
        .collect();
    assert!(
        failed.iter().all(|line| line.contains("deserializing")),
        "{failed:?}"
    );
    for line in &logged {
        assert!(!line.contains(INTERACTION_TOKEN), "{line}");
        assert!(!line.contains(TOKEN_PART), "{line}");
        assert!(!line.contains("trader"), "no member data: {line}");
    }
}

// --- Bounds ---------------------------------------------------------------------------------------

#[tokio::test]
async fn presses_past_the_in_flight_cap_are_dropped_and_logged() {
    let capture = Capture(Arc::new(tokio::sync::watch::Sender::new(Vec::new())));
    let _logging = tracing::subscriber::set_default(capture.clone());
    let h = harness().await;
    let gateway = FakeGateway::spawn().await.unwrap();
    h.fake.reply([reply(200, &gateway.gateway_bot())]);
    let (stop, signal) = stop_signal();
    let running = tokio::spawn(Arc::clone(&h.gateway).run(signal));
    within(gateway.wait_until(|seen| seen.iter().any(|seen| matches!(seen, Seen::Identified(_)))))
        .await;

    // Discord keeps every answer back, so each press stays in flight.
    h.fake.hold();
    let before = h.fake.received().len();
    let over = 8;
    for n in 1..=u64::try_from(MAX_PRESSES_IN_FLIGHT + over).unwrap() {
        let press = press_json(
            snowflake(T0, n),
            Some(GUILD),
            CHANNEL,
            MANAGE_GUILD,
            "pz1:x",
        );
        assert!(gateway.dispatch("INTERACTION_CREATE", press));
    }
    let mut lines = capture.0.subscribe();
    within(lines.wait_for(|lines| {
        lines
            .iter()
            .filter(|line| line.contains("too many button presses at once"))
            .count()
            >= over
    }))
    .await
    .unwrap();
    within(h.fake.wait_for(before + MAX_PRESSES_IN_FLIGHT)).await;
    assert_eq!(h.fake.received().len(), before + MAX_PRESSES_IN_FLIGHT);
    assert_eq!(h.fake.load().max, MAX_PRESSES_IN_FLIGHT);

    h.fake.release();
    stop.stop();
    within(running).await.unwrap();
}

#[tokio::test]
async fn a_stop_abandons_a_press_still_in_hand_after_the_drain_wait() {
    let h = harness().await;
    let gateway = FakeGateway::spawn().await.unwrap();
    h.fake.reply([reply(200, &gateway.gateway_bot())]);
    let (stop, signal) = stop_signal();
    let mut running = tokio::spawn(Arc::clone(&h.gateway).run(signal));
    within(gateway.wait_until(|seen| seen.iter().any(|seen| matches!(seen, Seen::Identified(_)))))
        .await;

    // Discord holds the deferral, so the press is still in hand at stop.
    h.fake.hold();
    let alert = h.alert(json!({"wallet": WALLET}), AlertOrigin::Rule).await;
    let before = h.fake.received().len();
    let press = press_json(
        snowflake(T0, 1),
        Some(GUILD),
        CHANNEL,
        MANAGE_GUILD,
        &h.custom_id(ButtonAction::MuteHere, alert),
    );
    assert!(gateway.dispatch("INTERACTION_CREATE", press));
    within(h.fake.wait_for(before + 1)).await;
    stop.stop();
    assert!(
        tokio::time::timeout(Duration::from_millis(300), &mut running)
            .await
            .is_err(),
        "waits for the press in hand"
    );

    // Past the drain wait it is abandoned and the task ends, the deferral still unanswered,
    // well before the bot client's own timeout would end the press.
    let step = Duration::from_secs(1);
    let mut waited = Duration::ZERO;
    while waited <= DRAIN_WAIT + step {
        h.clock.advance(step);
        waited += step;
        if let Ok(done) = tokio::time::timeout(Duration::from_millis(100), &mut running).await {
            done.unwrap();
            break;
        }
    }
    assert!(running.is_finished(), "the drain wait did not end the task");
    assert!(
        waited >= DRAIN_WAIT,
        "ended after {waited:?}, before the drain wait"
    );
    assert!(
        h.mutes().await.is_empty(),
        "nothing done without the deferral"
    );
    h.fake.release();
}

// --- U19b: the per-guild button allowlist -------------------------------------------------------

/// Roles of `GUILD`, never real ones.
const ALLOWED_ROLE: u64 = 1_200_000_000_000_000_011;
const OTHER_ROLE: u64 = 1_200_000_000_000_000_012;
/// A guild of another tenant.
const THEIR_GUILD: u64 = 1_100_000_000_000_000_003;

fn allowed_role(id: u64) -> ButtonAllow {
    ButtonAllow::Role(DiscordRoleId::new(id))
}

fn allowed_user(id: u64) -> ButtonAllow {
    ButtonAllow::User(DiscordUserId::new(id))
}

#[cfg(test)]
impl Harness {
    /// The `n`th press, now, in `GUILD` and `CHANNEL`, by a member with `permissions`
    /// holding `roles`.
    fn press_with_roles(
        &self,
        n: u64,
        permissions: &str,
        roles: &[u64],
        custom_id: &str,
    ) -> TwilightInteraction {
        let id = snowflake(self.clock.now(), n);
        let mut press = press_json(id, Some(GUILD), CHANNEL, permissions, custom_id);
        press["member"]["roles"] = roles.iter().map(ToString::to_string).collect();
        interaction(press)
    }

    async fn allow(&self, guild: u64, allow: ButtonAllow) {
        let added = self
            .store
            .allow_button(self.tenant, DiscordGuildId::new(guild), allow, T0)
            .await
            .unwrap();
        assert_eq!(added, AllowOutcome::Added);
    }

    /// The bot's setup helpers over this harness's store.
    fn setup(&self) -> BotSetup<SqliteStore> {
        let installs = Installations::new(
            self.store.clone(),
            Arc::clone(&self.bot),
            Arc::new(self.clock.clone()),
            self.tenant,
        );
        BotSetup::new(Arc::new(installs)).unwrap()
    }
}

#[test]
fn the_allowlist_grants_its_user_or_a_role_the_member_holds_and_nothing_else() {
    let user = DiscordUserId::new(MEMBER);
    let role = DiscordRoleId::new(ALLOWED_ROLE);
    let other = DiscordRoleId::new(OTHER_ROLE);
    let list = [allowed_role(ALLOWED_ROLE), allowed_user(MEMBER)];
    assert_eq!(
        allowed(&list, user, &[]),
        Authority::Granted(Grant::AllowedUser)
    );
    let someone = DiscordUserId::new(MEMBER + 1);
    assert_eq!(
        allowed(&list, someone, &[other, role]),
        Authority::Granted(Grant::AllowedRole(role))
    );
    assert_eq!(allowed(&list, someone, &[other]), Authority::Refused);
    assert_eq!(allowed(&[], user, &[role]), Authority::Refused);
    // A user id that happens to equal a role id is not that role, nor the reverse.
    let as_role = [allowed_role(MEMBER)];
    assert_eq!(allowed(&as_role, user, &[]), Authority::Refused);
    let as_user = [allowed_user(ALLOWED_ROLE)];
    assert_eq!(allowed(&as_user, someone, &[role]), Authority::Refused);
}

#[tokio::test]
async fn a_member_holding_an_allowed_role_presses_without_manage_server() {
    let h = harness().await;
    h.allow(GUILD, allowed_role(ALLOWED_ROLE)).await;
    let alert = h.alert(json!({"wallet": WALLET}), AlertOrigin::Rule).await;
    let custom_id = h.custom_id(ButtonAction::MuteHere, alert);

    let press = h.press_with_roles(1, SEND_MESSAGES, &[OTHER_ROLE, ALLOWED_ROLE], &custom_id);
    let principal = h
        .gateway_principal(&press)
        .await
        .expect("a member of the tenant's guild");
    assert_eq!(
        principal.authority,
        Authority::Granted(Grant::AllowedRole(DiscordRoleId::new(ALLOWED_ROLE)))
    );
    assert_eq!(
        h.handle(press).await,
        Handled::Answered(Ok(Done::MutedWallet(Applied::Active)))
    );
    assert_eq!(h.mutes().await.len(), 1);
    // The refusal of a member without the role stays ephemeral and changes nothing.
    let press = h.press_with_roles(2, SEND_MESSAGES, &[OTHER_ROLE], &custom_id);
    assert_eq!(
        h.handle(press).await,
        Handled::Answered(Err(Refusal::NotAllowed))
    );
    assert_eq!(h.mutes().await.len(), 1);
    let refusal = h.answers().pop().unwrap().json();
    assert_eq!(refusal["data"]["flags"], 64, "{refusal}");
}

#[tokio::test]
async fn an_allowed_user_presses_without_manage_server_or_a_role() {
    let h = harness().await;
    h.allow(GUILD, allowed_user(MEMBER)).await;
    let alert = h.alert(json!({"wallet": WALLET}), AlertOrigin::Rule).await;
    let press = h.press_with_roles(
        1,
        SEND_MESSAGES,
        &[],
        &h.custom_id(ButtonAction::SnoozeRule, alert),
    );
    let principal = h.gateway_principal(&press).await.unwrap();
    assert_eq!(principal.authority, Authority::Granted(Grant::AllowedUser));
    assert_eq!(
        h.handle(press).await,
        Handled::Answered(Ok(Done::Snoozed(Applied::Active)))
    );
}

#[tokio::test]
async fn an_allowlist_counts_only_in_its_own_guild_and_tenant() {
    let h = harness().await;
    // The same tenant's other guild allows the role and the user; another tenant's guild too.
    h.store
        .claim_guilds(h.tenant, &[DiscordGuildId::new(OTHER_GUILD)], T0)
        .await
        .unwrap();
    h.allow(OTHER_GUILD, allowed_role(ALLOWED_ROLE)).await;
    h.allow(OTHER_GUILD, allowed_user(MEMBER)).await;
    let other = h
        .store
        .create_tenant(&TenantSlug::new("other").unwrap(), T0)
        .await
        .unwrap();
    let theirs = DiscordGuildId::new(THEIR_GUILD);
    h.store.claim_guilds(other, &[theirs], T0).await.unwrap();
    for allow in [allowed_role(ALLOWED_ROLE), allowed_user(MEMBER)] {
        let added = h
            .store
            .allow_button(other, theirs, allow, T0)
            .await
            .unwrap();
        assert_eq!(added, AllowOutcome::Added);
    }

    let alert = h.alert(json!({"wallet": WALLET}), AlertOrigin::Rule).await;
    let custom_id = h.custom_id(ButtonAction::MuteHere, alert);
    let press = h.press_with_roles(1, SEND_MESSAGES, &[ALLOWED_ROLE], &custom_id);
    assert_eq!(
        h.gateway_principal(&press).await.unwrap().authority,
        Authority::Refused
    );
    assert_eq!(
        h.handle(press).await,
        Handled::Answered(Err(Refusal::NotAllowed))
    );
    assert!(h.mutes().await.is_empty());
}

#[tokio::test]
async fn manage_server_still_grants_with_an_empty_allowlist() {
    let h = harness().await;
    let guild = DiscordGuildId::new(GUILD);
    assert!(
        h.store
            .button_allowlist(h.tenant, guild)
            .await
            .unwrap()
            .is_empty()
    );
    let alert = h.alert(json!({"wallet": WALLET}), AlertOrigin::Rule).await;
    let custom_id = h.custom_id(ButtonAction::MuteHere, alert);
    for (n, permissions) in [(1, MANAGE_GUILD), (2, ADMINISTRATOR)] {
        let press = h.press_with_roles(n, permissions, &[], &custom_id);
        assert_eq!(
            h.gateway_principal(&press).await.unwrap().authority,
            Authority::Granted(Grant::ManageGuild),
            "{permissions}"
        );
    }
    let press = h.press_with_roles(3, MANAGE_GUILD, &[], &custom_id);
    assert_eq!(
        h.handle(press).await,
        Handled::Answered(Ok(Done::MutedWallet(Applied::Active)))
    );
}

#[test]
fn the_refusal_names_every_way_to_be_allowed() {
    let text = Refusal::NotAllowed.message();
    assert!(text.contains("Manage Server"), "{text}");
    assert!(text.contains("allowed"), "{text}");
}

#[tokio::test]
async fn the_setup_helpers_edit_only_the_tenants_own_guilds_allowlists() {
    let h = harness().await;
    let setup = h.setup();
    let guild = DiscordGuildId::new(GUILD);
    let role = allowed_role(ALLOWED_ROLE);
    let user = allowed_user(MEMBER);
    assert_eq!(
        setup.button_allowlist(h.tenant, guild).await,
        Ok(Vec::new())
    );
    assert_eq!(setup.allow_buttons(h.tenant, guild, user).await, Ok(()));
    assert_eq!(setup.allow_buttons(h.tenant, guild, role).await, Ok(()));
    assert_eq!(
        setup.allow_buttons(h.tenant, guild, role).await,
        Ok(()),
        "adding again changes nothing"
    );
    assert_eq!(
        setup.button_allowlist(h.tenant, guild).await,
        Ok(vec![role, user])
    );
    assert_eq!(
        setup.disallow_buttons(h.tenant, guild, role).await,
        Ok(true)
    );
    assert_eq!(
        setup.disallow_buttons(h.tenant, guild, role).await,
        Ok(false)
    );
    assert_eq!(
        setup.button_allowlist(h.tenant, guild).await,
        Ok(vec![user])
    );

    // A guild the tenant does not own answers alike whoever owns it, and nothing is written.
    let other = h
        .store
        .create_tenant(&TenantSlug::new("other").unwrap(), T0)
        .await
        .unwrap();
    let theirs = DiscordGuildId::new(THEIR_GUILD);
    h.store.claim_guilds(other, &[theirs], T0).await.unwrap();
    for foreign in [theirs, DiscordGuildId::new(OTHER_GUILD)] {
        assert_eq!(
            setup.button_allowlist(h.tenant, foreign).await,
            Err(DiscordSetupError::NotInstalled)
        );
        assert_eq!(
            setup.allow_buttons(h.tenant, foreign, role).await,
            Err(DiscordSetupError::NotInstalled)
        );
        assert_eq!(
            setup.disallow_buttons(h.tenant, foreign, role).await,
            Err(DiscordSetupError::NotInstalled)
        );
    }
    assert!(
        h.store
            .button_allowlist(other, theirs)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn a_full_allowlist_is_refused_through_the_setup_helpers() {
    let h = harness().await;
    let setup = h.setup();
    let guild = DiscordGuildId::new(GUILD);
    let cap = u64::try_from(MAX_BUTTON_ALLOWS).unwrap();
    for id in 1..=cap {
        assert_eq!(
            setup.allow_buttons(h.tenant, guild, allowed_user(id)).await,
            Ok(())
        );
    }
    assert_eq!(
        setup
            .allow_buttons(h.tenant, guild, allowed_role(ALLOWED_ROLE))
            .await,
        Err(DiscordSetupError::AllowlistFull)
    );
    assert_eq!(
        setup.allow_buttons(h.tenant, guild, allowed_user(1)).await,
        Ok(()),
        "one on the list already is no addition"
    );
    assert_eq!(
        setup
            .button_allowlist(h.tenant, guild)
            .await
            .map(|list| list.len()),
        Ok(MAX_BUTTON_ALLOWS)
    );
}

/// Holds every read connection of `store` until the returned sender is dropped, so a read waits.
async fn hold_reads(
    store: &SqliteStore,
) -> (
    std::sync::mpsc::Sender<()>,
    Vec<tokio::task::JoinHandle<()>>,
) {
    let (release, released) = std::sync::mpsc::channel::<()>();
    let released = Arc::new(Mutex::new(released));
    let (started, mut holding) = tokio::sync::mpsc::unbounded_channel();
    let mut holds = Vec::new();
    for _ in 0..READ_CONNECTIONS {
        let store = store.clone();
        let released = Arc::clone(&released);
        let started = started.clone();
        holds.push(tokio::spawn(async move {
            let held = store
                .reads()
                .with(move |_tx| {
                    let _ = started.send(());
                    let _ = released
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .recv();
                    Ok(())
                })
                .await;
            // The pool's own read deadline may end a hold first, on the advanced clock.
            assert!(
                matches!(held, Ok(()) | Err(StoreError::TimedOut)),
                "{held:?}"
            );
        }));
    }
    for _ in 0..READ_CONNECTIONS {
        assert_eq!(
            within(holding.recv()).await,
            Some(()),
            "a hold never started"
        );
    }
    (release, holds)
}

#[tokio::test]
async fn an_authorization_lookup_past_its_deadline_is_refused_as_unavailable_without_a_defer() {
    let h = harness().await;
    let alert = h.alert(json!({"wallet": WALLET}), AlertOrigin::Rule).await;
    let press = h.press_with_roles(
        1,
        SEND_MESSAGES,
        &[ALLOWED_ROLE],
        &h.custom_id(ButtonAction::MuteHere, alert),
    );
    let (release, holds) = hold_reads(&h.store).await;
    h.fake.reply([Reply::status(204)]);
    let gateway = Arc::clone(&h.gateway);
    let mut handled = tokio::spawn(async move { gateway.handle(press).await });
    let step = Duration::from_millis(250);
    let mut waited = Duration::ZERO;
    let outcome = loop {
        if let Ok(done) = tokio::time::timeout(Duration::from_millis(50), &mut handled).await {
            break done.unwrap();
        }
        assert!(
            waited <= AUTHORIZE_WAIT + step * 4,
            "the lookup was still waiting after {waited:?}"
        );
        h.clock.advance(step);
        waited += step;
    };
    assert_eq!(outcome, Handled::Answered(Err(Refusal::Unavailable)));
    assert!(waited >= AUTHORIZE_WAIT, "refused after {waited:?}");
    drop(release);
    for hold in holds {
        within(hold).await.unwrap();
    }
    let answers = h.answers();
    assert_eq!(answers.len(), 1, "one answer, and no deferral");
    let body = answers[0].json();
    assert_eq!(body["type"], 4, "a message, not a deferral: {body}");
    assert_eq!(body["data"]["flags"], 64, "{body}");
    assert_eq!(body["data"]["content"], Refusal::Unavailable.message());
    assert!(h.followups().is_empty());
    assert!(h.mutes().await.is_empty());
    assert_eq!(h.engine.activated(), 0);
}

#[tokio::test]
async fn an_allowlist_that_cannot_be_read_refuses_as_unavailable_and_never_opens() {
    let h = harness().await;
    let alert = h.alert(json!({"wallet": WALLET}), AlertOrigin::Rule).await;
    h.allow(GUILD, allowed_role(ALLOWED_ROLE)).await;
    // Ownership still reads; the allowlist no longer does.
    h.store
        .writer()
        .run(WriteLane::Control, |tx, _| {
            tx.execute_batch("DROP TABLE discord_button_allows")
                .map_err(|error| StoreError::Backend(error.into()))
        })
        .await
        .unwrap();
    let custom_id = h.custom_id(ButtonAction::MuteHere, alert);
    for (n, roles) in [(1, vec![ALLOWED_ROLE]), (2, Vec::new())] {
        let press = h.press_with_roles(n, SEND_MESSAGES, &roles, &custom_id);
        assert_eq!(
            h.handle(press).await,
            Handled::Answered(Err(Refusal::Unavailable)),
            "{roles:?}"
        );
    }
    let answers = h.answers();
    assert_eq!(answers.len(), 2);
    for answer in answers {
        let body = answer.json();
        assert_eq!(body["type"], 4, "a message, not a deferral: {body}");
        assert_eq!(body["data"]["flags"], 64, "{body}");
        assert_eq!(body["data"]["content"], Refusal::Unavailable.message());
    }
    assert!(h.mutes().await.is_empty());
    assert_eq!(h.engine.activated(), 0);
    // Manage Server needs no allowlist read.
    let press = h.press_with_roles(3, MANAGE_GUILD, &[], &custom_id);
    assert_eq!(
        h.handle(press).await,
        Handled::Answered(Ok(Done::MutedWallet(Applied::Active)))
    );
}

#[tokio::test]
async fn a_guild_press_without_the_members_own_user_has_no_principal() {
    let h = harness().await;
    h.allow(GUILD, allowed_user(MEMBER)).await;
    let alert = h.alert(json!({"wallet": WALLET}), AlertOrigin::Rule).await;
    let custom_id = h.custom_id(ButtonAction::MuteHere, alert);
    let before = h.fake.received().len();
    for (n, permissions) in [(1, SEND_MESSAGES), (2, MANAGE_GUILD)] {
        let mut press = press_json(
            snowflake(h.clock.now(), n),
            Some(GUILD),
            CHANNEL,
            permissions,
            &custom_id,
        );
        // The member's user is missing; a top-level user is no stand-in inside a guild.
        let user = press["member"]["user"].take();
        press["member"].as_object_mut().unwrap().remove("user");
        press["user"] = user;
        let press = interaction(press);
        assert_eq!(h.gateway_principal(&press).await, None);
        assert_eq!(
            within(h.gateway.handle(press)).await,
            Handled::Ignored(Ignored::NotOwned),
            "{permissions}"
        );
    }
    assert_eq!(h.fake.received().len(), before, "nothing answered");
    assert!(h.mutes().await.is_empty());
}
