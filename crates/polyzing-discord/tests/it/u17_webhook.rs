//! U17: Discord webhook destinations against the fake Discord through the proxy setting.
//!
//! Each test builds its own `DiscordSender` over a `ManualClock`, rule versions the test
//! supplies, and a `FakeDiscord` on loopback that replaces Discord's origin, as
//! `POLYZING_DISCORD_PROXY` does. Destinations are made with the kind's `prepare`, rows by hand.

use std::collections::HashMap;
use std::num::{NonZeroU32, NonZeroU64};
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
use polyzing_core::ids::{
    DestinationId, DigestId, EventId, RuleId, RuleVersion, Seq, StateGeneration, TenantId,
};
use polyzing_core::rules::ast::{MentionId, RuleBody};
use polyzing_core::rules::catalog::{TriggerKind, example_facts};
use polyzing_core::rules::policy::Notify;
use polyzing_core::severity::Severity;
use polyzing_delivery::kinds::{
    ConfigUnreadable, DestinationKindOps, PrepareError, PreparedConfig, VerifyOutcome,
};
use polyzing_delivery::registry::{FailureScope, SendOutcome, SendRequest, Sender};
use polyzing_discord::sender::{DiscordSender, RuleVersions};
use polyzing_discord::webhook::{
    DiscordWebhook, DiscordWebhookKind, TEST_MESSAGE, WebhookUrlError,
};
use polyzing_net::http::DiscordOrigin;
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::outbox::{ClaimedDelivery, DeliveryContent, DeliveryError, DigestMember};
use polyzing_store::rules::{AllowedMentions, StoredDestination, StoredRuleVersion};
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::fake_discord::{FIRST_MESSAGE_ID, FakeDiscord, Received, Reply};
use serde_json::{Value, json};

/// 2025-11-24T16:00:00Z, a Monday.
const T0: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);

/// How long a test waits, in real time, for what it expects.
const PATIENCE: Duration = Duration::from_secs(10);

const WEBHOOK: u64 = 1_234_567_890_123_456_789;
const TOKEN: &str = "Zx9_kQ-3vLm0pR7sT2uW5yA8bC1dE4fG6hJ9kL2mN5pQ8rS1tU4vW7xY0zA3bC6dE9";

fn webhook_url(id: u64, token: &str) -> String {
    format!("https://discord.com/api/webhooks/{id}/{token}")
}

// --- Rule versions -----------------------------------------------------------------------------

/// Rule versions the test sets; a missing one is `None`, and `fail` makes every read fail.
#[derive(Default)]
struct FakeRules {
    versions: Mutex<HashMap<(RuleId, RuleVersion), StoredRuleVersion>>,
    fail: Mutex<bool>,
}

impl RuleVersions for FakeRules {
    fn rule_version(
        &self,
        _tenant: TenantId,
        rule: RuleId,
        version: RuleVersion,
    ) -> BoxFuture<'_, StoreResult<Option<StoredRuleVersion>>> {
        let fail = *self.fail.lock().unwrap_or_else(PoisonError::into_inner);
        let found = self
            .versions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(rule, version))
            .cloned();
        Box::pin(async move {
            if fail {
                Err(StoreError::TimedOut)
            } else {
                Ok(found)
            }
        })
    }
}

// --- The harness -------------------------------------------------------------------------------

struct Harness {
    clock: ManualClock,
    rules: Arc<FakeRules>,
    sender: Arc<DiscordSender>,
    kind: DiscordWebhookKind,
    fake: FakeDiscord,
    tenant: TenantId,
}

#[cfg(test)]
async fn harness() -> Harness {
    let clock = ManualClock::new(T0);
    let master = MasterKey::generate().unwrap();
    let fake = FakeDiscord::spawn().await.unwrap();
    fake.add_webhook(WEBHOOK, TOKEN);
    let rules = Arc::new(FakeRules::default());
    let origin = DiscordOrigin::replacement(&fake.origin()).unwrap();
    let sender = Arc::new(
        DiscordSender::new(
            master.secret_cipher().unwrap(),
            origin,
            Arc::new(clock.clone()),
            Arc::clone(&rules) as Arc<dyn RuleVersions>,
            None,
        )
        .unwrap(),
    );
    let kind = DiscordWebhookKind::new(Arc::clone(&sender));
    Harness {
        clock,
        rules,
        sender,
        kind,
        fake,
        tenant: TenantId::new(T0),
    }
}

#[cfg(test)]
fn ids(ids: &[u64]) -> Vec<MentionId> {
    ids.iter().copied().map(MentionId::new).collect()
}

#[cfg(test)]
impl Harness {
    async fn prepare(
        &self,
        config: &Value,
        current: Option<&StoredDestination>,
    ) -> Result<PreparedConfig, PrepareError> {
        let id = current.map_or_else(
            || DestinationId::new(self.clock.now()),
            |current| current.id,
        );
        self.kind.prepare(self.tenant, id, config, current).await
    }

    /// A Human destination for the fake's webhook that allows mentioning role 111 and user 222.
    async fn create(&self) -> StoredDestination {
        let id = DestinationId::new(self.clock.now());
        let prepared = self
            .kind
            .prepare(
                self.tenant,
                id,
                &json!({"url": webhook_url(WEBHOOK, TOKEN)}),
                None,
            )
            .await
            .unwrap();
        StoredDestination {
            id,
            kind: DestinationKind::DiscordWebhook,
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

    /// Stores version 1 of `rule`, a system rule named `name` routed to `destination` with
    /// `mention`.
    fn rule(&self, rule: RuleId, name: &str, destination: &StoredDestination, mention: Value) {
        let mut route = json!({"destination": destination.id});
        if !mention.is_null() {
            route["mention"] = mention;
        }
        self.rule_routed(rule, name, json!([route]));
    }

    /// Stores version 1 of `rule`, a system rule named `name` with `routes`.
    fn rule_routed(&self, rule: RuleId, name: &str, routes: Value) {
        let body: RuleBody = serde_json::from_value(json!({
            "schema": "polyzing.rule/v1",
            "name": name,
            "trigger": {"kind": "system"},
            "routes": routes,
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
    }

    async fn send(&self, destination: &StoredDestination, row: &ClaimedDelivery) -> SendOutcome {
        let request = SendRequest {
            tenant: self.tenant,
            destination,
            delivery: row,
            now: self.clock.now(),
        };
        tokio::time::timeout(PATIENCE, self.sender.send(request))
            .await
            .unwrap()
    }

    async fn verify(&self, destination: &StoredDestination) -> VerifyOutcome {
        tokio::time::timeout(PATIENCE, self.kind.verify(self.tenant, destination))
            .await
            .unwrap()
    }

    /// A destination with a rule routed to it with `mention`, and a Human row of its firing.
    async fn routed(&self, mention: Value, notify: Notify) -> (StoredDestination, ClaimedDelivery) {
        let destination = self.create().await;
        let transition = firing(self.tenant, RuleId::new(T0), Severity::Warn);
        self.rule(transition.rule_id, "Ops", &destination, mention);
        let row = row_of(
            self.tenant,
            &destination,
            notify,
            DeliveryContent::Transition(transition),
        );
        (destination, row)
    }
}

/// The firing of an alert of `tenant`'s `rule`, with a system event's facts.
#[cfg(test)]
fn firing(tenant: TenantId, rule: RuleId, severity: Severity) -> AlertTransition {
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
        severity,
        facts: example_facts(TriggerKind::System).unwrap(),
        corrects: None,
    }
}

fn human() -> Value {
    json!({"class": "human", "style": "compact", "fields": ["event.kind"]})
}

fn row_of(
    tenant: TenantId,
    destination: &StoredDestination,
    notify: Notify,
    content: DeliveryContent,
) -> ClaimedDelivery {
    let transition = match &content {
        DeliveryContent::Transition(transition) => transition.id,
        DeliveryContent::Digest { members, .. } => members[0].transition.id,
    };
    ClaimedDelivery {
        tenant,
        id: delivery_id(transition, destination.id),
        destination: destination.id,
        destination_generation: destination.config_generation,
        render_spec: human(),
        notify,
        attempts: 0,
        created_at: T0,
        queued_at: T0,
        lease_until: T0.saturating_add(Duration::from_secs(60)),
        event: None,
        content,
    }
}

#[cfg(test)]
fn message_id(id: u64) -> SendOutcome {
    SendOutcome::Sent(Some(id.to_string().parse().unwrap()))
}

fn retry(after: Option<Duration>, error: DeliveryError) -> SendOutcome {
    SendOutcome::Retry { after, error }
}

fn permanent(status: u16, scope: FailureScope) -> SendOutcome {
    SendOutcome::Permanent {
        error: DeliveryError::Http(status),
        scope,
    }
}

fn reply(status: u16, headers: &[(&str, &str)], body: &str) -> Reply {
    Reply::Status {
        status,
        headers: headers
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect(),
        body: body.to_owned(),
    }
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

fn only(received: &[Received]) -> &Received {
    assert_eq!(received.len(), 1, "{received:?}");
    &received[0]
}

// --- Sending -----------------------------------------------------------------------------------

#[tokio::test]
async fn an_alert_goes_through_the_proxy_origin_as_one_embed_and_its_message_id_is_kept() {
    let h = harness().await;
    let (destination, row) = h.routed(Value::Null, Notify::Push).await;

    assert_eq!(
        h.send(&destination, &row).await,
        message_id(FIRST_MESSAGE_ID)
    );

    let received = h.fake.received();
    let request = only(&received);
    assert_eq!(request.method, "POST");
    assert_eq!(
        request.path,
        format!("/api/v10/webhooks/{WEBHOOK}/{TOKEN}?wait=true")
    );
    assert_eq!(request.content_type.as_deref(), Some("application/json"));
    let body = request.json();
    assert_eq!(body["embeds"].as_array().map(Vec::len), Some(1), "{body}");
    assert_eq!(body["embeds"][0]["title"], "Ops", "{body}");
    assert_eq!(body["allowed_mentions"]["parse"], json!([]), "{body}");
    assert!(body.get("content").is_none(), "pings nobody: {body}");
    assert!(body.get("flags").is_none(), "not silent: {body}");
}

#[tokio::test]
async fn only_mention_ids_the_destination_allows_are_sent() {
    let h = harness().await;
    let mention = json!({"roles": ["111", "999"], "users": ["888", "222"]});
    let (destination, row) = h.routed(mention, Notify::Silent).await;

    assert_eq!(
        h.send(&destination, &row).await,
        message_id(FIRST_MESSAGE_ID)
    );

    let body = only(&h.fake.received()).json();
    assert_eq!(body["content"], "<@&111> <@222>", "{body}");
    assert_eq!(body["allowed_mentions"]["roles"], json!(["111"]), "{body}");
    assert_eq!(body["allowed_mentions"]["users"], json!(["222"]), "{body}");
    assert!(
        body.get("flags").is_none(),
        "a message with a mention is never silent: {body}"
    );
}

#[tokio::test]
async fn a_silent_alert_without_a_mention_suppresses_notifications() {
    let h = harness().await;
    let none_allowed = json!({"roles": ["999"]});
    let (destination, row) = h.routed(none_allowed, Notify::Silent).await;

    assert_eq!(
        h.send(&destination, &row).await,
        message_id(FIRST_MESSAGE_ID)
    );

    let body = only(&h.fake.received()).json();
    assert!(body.get("content").is_none(), "{body}");
    assert_eq!(body["flags"], 4096, "{body}");
}

#[tokio::test]
async fn a_digest_is_one_message_pinging_nobody() {
    let h = harness().await;
    let destination = h.create().await;
    let (first, second) = (
        RuleId::new(T0),
        RuleId::new(T0.saturating_add(Duration::from_secs(1))),
    );
    h.rule(first, "First rule", &destination, json!({"roles": ["111"]}));
    h.rule(second, "Second rule", &destination, Value::Null);
    let members: Vec<DigestMember> = [first, second, first]
        .into_iter()
        .enumerate()
        .map(|(n, rule)| {
            let transition = firing(h.tenant, rule, Severity::Info);
            DigestMember {
                delivery: delivery_id(transition.id, destination.id),
                seq: Seq::new(i64::try_from(n).unwrap() + 1).unwrap(),
                fact_key: FactKey::event(EventId::new(T0)),
                transition,
            }
        })
        .collect();
    let content = DeliveryContent::Digest {
        digest: DigestId::from_uuid(EventId::new(T0).as_uuid()),
        members,
    };
    let row = row_of(h.tenant, &destination, Notify::Push, content);

    assert_eq!(
        h.send(&destination, &row).await,
        message_id(FIRST_MESSAGE_ID)
    );

    let body = only(&h.fake.received()).json();
    let description = body["embeds"][0]["description"]
        .as_str()
        .unwrap_or_default();
    assert!(description.contains("First rule"), "{body}");
    assert!(description.contains("Second rule"), "{body}");
    assert!(body.get("content").is_none(), "{body}");
}

#[tokio::test]
async fn a_machine_format_still_renders_a_message_for_people() {
    let h = harness().await;
    let (destination, mut row) = h.routed(Value::Null, Notify::Push).await;
    row.render_spec = json!({"class": "machine", "include_event": false});

    assert_eq!(
        h.send(&destination, &row).await,
        message_id(FIRST_MESSAGE_ID)
    );
    assert_eq!(only(&h.fake.received()).json()["embeds"][0]["title"], "Ops");
}

#[tokio::test]
async fn a_row_that_cannot_render_fails_and_an_unreadable_rule_version_retries() {
    let h = harness().await;
    let (destination, row) = h.routed(Value::Null, Notify::Push).await;
    let render = SendOutcome::Permanent {
        error: DeliveryError::Render,
        scope: FailureScope::Delivery,
    };

    let mut bad_spec = row.clone();
    bad_spec.render_spec = json!({"class": "pager"});
    assert_eq!(h.send(&destination, &bad_spec).await, render);

    let mut unknown_rule = row.clone();
    let DeliveryContent::Transition(transition) = &mut unknown_rule.content else {
        unreachable!()
    };
    transition.rule_version = RuleVersion::new(7).unwrap();
    assert_eq!(h.send(&destination, &unknown_rule).await, render);

    let mut foreign = destination.clone();
    foreign.id = DestinationId::new(T0.saturating_add(Duration::from_secs(9)));
    assert_eq!(
        h.send(&foreign, &row).await,
        render,
        "a config sealed for another destination"
    );

    *h.rules.fail.lock().unwrap_or_else(PoisonError::into_inner) = true;
    assert_eq!(
        h.send(&destination, &row).await,
        retry(None, DeliveryError::Network)
    );
    assert!(h.fake.received().is_empty(), "nothing was sent");
}

// --- Discord's answers -------------------------------------------------------------------------

#[tokio::test]
async fn a_429_retries_at_discords_wait_and_holds_the_webhook_until_then() {
    let h = harness().await;
    let (destination, row) = h.routed(Value::Null, Notify::Push).await;
    h.fake.reply([Reply::with_headers(
        429,
        &[("retry-after", "2"), ("x-ratelimit-reset-after", "2.5")],
    )]);

    let wait = Duration::from_millis(2_500);
    let limited = retry(Some(wait), DeliveryError::Http(429));
    assert_eq!(h.send(&destination, &row).await, limited);
    assert_eq!(h.fake.received().len(), 1);

    h.clock.advance(Duration::from_secs(1));
    assert_eq!(
        h.send(&destination, &row).await,
        retry(Some(Duration::from_millis(1_500)), DeliveryError::Http(429)),
        "held without a request"
    );
    assert_eq!(h.fake.received().len(), 1);

    h.clock.advance(Duration::from_millis(1_500));
    assert_eq!(
        h.send(&destination, &row).await,
        message_id(FIRST_MESSAGE_ID)
    );
    assert_eq!(h.fake.received().len(), 2);
}

#[tokio::test]
async fn a_429_without_a_readable_wait_leaves_it_to_the_actor_and_a_tiny_wait_is_raised() {
    let h = harness().await;
    let (destination, row) = h.routed(Value::Null, Notify::Push).await;
    h.fake.reply([
        Reply::status(429),
        Reply::with_headers(429, &[("retry-after", "soon")]),
        Reply::with_headers(429, &[("x-ratelimit-reset-after", "0.000")]),
    ]);
    let limited = |after| retry(after, DeliveryError::Http(429));

    assert_eq!(h.send(&destination, &row).await, limited(None));
    assert_eq!(h.send(&destination, &row).await, limited(None));
    assert_eq!(
        h.send(&destination, &row).await,
        limited(Some(Duration::from_secs(1)))
    );
}

#[tokio::test]
async fn an_answer_that_empties_the_bucket_holds_the_next_message() {
    let h = harness().await;
    let (destination, row) = h.routed(Value::Null, Notify::Push).await;
    h.fake.reply([reply(
        200,
        &[
            ("x-ratelimit-remaining", "0"),
            ("x-ratelimit-reset-after", "1.5"),
        ],
        r#"{"id": "42", "channel_id": "7"}"#,
    )]);

    assert_eq!(h.send(&destination, &row).await, message_id(42));
    assert_eq!(
        h.send(&destination, &row).await,
        retry(Some(Duration::from_millis(1_500)), DeliveryError::Http(429))
    );
    assert_eq!(h.fake.received().len(), 1);
}

#[tokio::test]
async fn unauthorized_forbidden_and_not_found_disable_the_destination() {
    let h = harness().await;
    let (destination, row) = h.routed(Value::Null, Notify::Push).await;
    h.fake.reply([401, 403, 404].map(Reply::status));
    for status in [401, 403, 404] {
        assert_eq!(
            h.send(&destination, &row).await,
            permanent(status, FailureScope::Destination)
        );
    }

    // As the fake answers by itself: a deleted webhook, then a revoked token.
    h.fake.delete_webhook(WEBHOOK);
    assert_eq!(
        h.send(&destination, &row).await,
        permanent(404, FailureScope::Destination)
    );
    h.fake.add_webhook(WEBHOOK, "another-token");
    assert_eq!(
        h.send(&destination, &row).await,
        permanent(401, FailureScope::Destination)
    );
}

#[tokio::test]
async fn server_errors_retry_and_other_client_errors_fail_the_row_only() {
    let h = harness().await;
    let (destination, row) = h.routed(Value::Null, Notify::Push).await;
    let statuses = [500, 502, 503, 504, 408, 302, 400, 413];
    h.fake.reply(statuses.map(Reply::status));
    for status in [500, 502, 503, 504, 408, 302] {
        assert_eq!(
            h.send(&destination, &row).await,
            retry(None, DeliveryError::Http(status)),
            "{status}"
        );
    }
    for status in [400, 413] {
        assert_eq!(
            h.send(&destination, &row).await,
            permanent(status, FailureScope::Delivery),
            "{status}"
        );
    }
}

#[tokio::test]
async fn a_success_without_a_message_id_is_sent_without_one() {
    let h = harness().await;
    let (destination, row) = h.routed(Value::Null, Notify::Push).await;
    h.fake.reply([
        Reply::status(204),
        reply(200, &[], "not json"),
        reply(200, &[], r#"{"id": "0"}"#),
    ]);
    for _ in 0..3 {
        assert_eq!(h.send(&destination, &row).await, SendOutcome::Sent(None));
    }
}

#[tokio::test]
async fn no_answer_within_ten_seconds_is_a_timeout_retry() {
    let h = harness().await;
    let (destination, row) = h.routed(Value::Null, Notify::Push).await;
    h.fake.reply([Reply::Hang]);
    let request = SendRequest {
        tenant: h.tenant,
        destination: &destination,
        delivery: &row,
        now: h.clock.now(),
    };
    let advance = async {
        h.fake.wait_for(1).await;
        h.clock.advance(Duration::from_millis(9_999));
        tokio::task::yield_now().await;
        h.clock.advance(Duration::from_millis(1));
    };
    let (sent, ()) = tokio::time::timeout(PATIENCE, async {
        tokio::join!(h.sender.send(request), advance)
    })
    .await
    .unwrap();
    assert_eq!(sent, retry(None, DeliveryError::Timeout));
    assert_eq!(h.fake.received().len(), 1, "the client never retries");
}

// --- The destination kind ----------------------------------------------------------------------

#[tokio::test]
async fn a_webhook_url_is_parsed_into_its_id_and_token_for_the_fixed_origin() {
    for url in [
        webhook_url(WEBHOOK, TOKEN),
        format!("https://discordapp.com/api/webhooks/{WEBHOOK}/{TOKEN}"),
        format!("https://ptb.discord.com/api/webhooks/{WEBHOOK}/{TOKEN}"),
        format!("https://canary.discord.com/api/v10/webhooks/{WEBHOOK}/{TOKEN}"),
        format!("  https://DISCORD.com/api/webhooks/{WEBHOOK}/{TOKEN}  "),
    ] {
        let webhook = DiscordWebhook::parse_url(&url).unwrap();
        assert_eq!(webhook.id(), NonZeroU64::new(WEBHOOK).unwrap(), "{url}");
        let shown = format!("{webhook:?}");
        assert!(!shown.contains(TOKEN), "{shown}");
    }
}

#[tokio::test]
async fn a_webhook_url_with_another_host_extra_path_or_bad_id_is_refused() {
    let token = TOKEN;
    let id = WEBHOOK;
    let cases = [
        ("not a url".to_owned(), WebhookUrlError::NotAUrl),
        (
            format!("http://discord.com/api/webhooks/{id}/{token}"),
            WebhookUrlError::Scheme,
        ),
        (
            format!("https://evil.example/api/webhooks/{id}/{token}"),
            WebhookUrlError::Host,
        ),
        (
            format!("https://discord.com.evil.example/api/webhooks/{id}/{token}"),
            WebhookUrlError::Host,
        ),
        (
            format!("https://evil.discord.com/api/webhooks/{id}/{token}"),
            WebhookUrlError::Host,
        ),
        (
            format!("https://discord.com:8443/api/webhooks/{id}/{token}"),
            WebhookUrlError::Host,
        ),
        (
            format!("https://user:pw@discord.com/api/webhooks/{id}/{token}"),
            WebhookUrlError::Host,
        ),
        (
            format!("https://127.0.0.1/api/webhooks/{id}/{token}"),
            WebhookUrlError::Host,
        ),
        (
            format!("https://discord.com/api/webhooks/{id}/{token}/slack"),
            WebhookUrlError::Path,
        ),
        (
            format!("https://discord.com/api/webhooks/{id}/{token}/"),
            WebhookUrlError::Path,
        ),
        (
            format!("https://discord.com/api/webhooks/{id}"),
            WebhookUrlError::Path,
        ),
        (
            format!("https://discord.com/webhooks/{id}/{token}"),
            WebhookUrlError::Path,
        ),
        (
            format!("https://discord.com/x/api/webhooks/{id}/{token}"),
            WebhookUrlError::Path,
        ),
        (
            format!("https://discord.com/api/vX/webhooks/{id}/{token}"),
            WebhookUrlError::Path,
        ),
        (
            format!("https://discord.com/api/webhooks/{id}/{token}?wait=true"),
            WebhookUrlError::Path,
        ),
        (
            format!("https://discord.com/api/webhooks/{id}/{token}#x"),
            WebhookUrlError::Path,
        ),
        (
            format!("https://discord.com/api/webhooks/abc/{token}"),
            WebhookUrlError::Id,
        ),
        (
            format!("https://discord.com/api/webhooks/-1/{token}"),
            WebhookUrlError::Id,
        ),
        (
            format!("https://discord.com/api/webhooks/0/{token}"),
            WebhookUrlError::Id,
        ),
        (
            format!("https://discord.com/api/webhooks/0{id}/{token}"),
            WebhookUrlError::Id,
        ),
        (
            format!("https://discord.com/api/webhooks/18446744073709551616/{token}"),
            WebhookUrlError::Id,
        ),
        (
            format!("https://discord.com/api/webhooks/{id}/tok%2Fen"),
            WebhookUrlError::Token,
        ),
        (
            format!("https://discord.com/api/webhooks/{id}/{}", "a".repeat(129)),
            WebhookUrlError::Token,
        ),
        (
            format!("https://discord.com/api/webhooks/{id}/"),
            WebhookUrlError::Token,
        ),
        (
            format!("https://discord.com/api/webhooks/9/../{id}/{token}"),
            WebhookUrlError::Path,
        ),
        (
            format!("https://discord.com/api/webhooks/{id}/{token}/x/.."),
            WebhookUrlError::Path,
        ),
        (
            format!("https://discord.com/api/./webhooks/{id}/{token}"),
            WebhookUrlError::Path,
        ),
        (
            format!("https://discord.com/api/webhooks/1/x/.\t./{id}"),
            WebhookUrlError::NotAUrl,
        ),
        (
            format!("https://discord.com/api/webhooks/1/x/%2e\n%2e/{id}"),
            WebhookUrlError::NotAUrl,
        ),
        (
            format!("https://discord.com/api/web\rhooks/{id}/{token}"),
            WebhookUrlError::NotAUrl,
        ),
        (
            format!("https://discord.com/api/webhooks/{id}/{token}\u{7f}"),
            WebhookUrlError::NotAUrl,
        ),
        (
            format!("https://discord.com/api/webhooks/9/%2E%2e/{id}/{token}"),
            WebhookUrlError::Path,
        ),
        (
            format!("https://discord.com/api/webhooks/9/.%2e/{id}/{token}"),
            WebhookUrlError::Path,
        ),
        (
            format!("https://discord.com/api\\webhooks\\{id}\\{token}"),
            WebhookUrlError::Path,
        ),
    ];
    let h = harness().await;
    for (url, error) in cases {
        assert_eq!(DiscordWebhook::parse_url(&url).unwrap_err(), error, "{url}");
        assert_eq!(
            pointers(h.prepare(&json!({ "url": url }), None).await),
            ["/url"],
            "{url}"
        );
        let Err(PrepareError::Invalid(problems)) = h.prepare(&json!({ "url": url }), None).await
        else {
            unreachable!()
        };
        assert!(
            !problems[0].detail.contains(token),
            "{}",
            problems[0].detail
        );
    }
}

#[tokio::test]
async fn configs_must_be_objects_with_a_url_and_nothing_else() {
    let h = harness().await;
    let url = webhook_url(WEBHOOK, TOKEN);
    assert_eq!(pointers(h.prepare(&json!([url]), None).await), [""]);
    assert_eq!(pointers(h.prepare(&json!({}), None).await), ["/url"]);
    assert_eq!(
        pointers(h.prepare(&json!({"url": 5}), None).await),
        ["/url"]
    );
    assert_eq!(
        pointers(
            h.prepare(&json!({"url": url, "token": "x", "a/b": 1}), None)
                .await
        ),
        [""]
    );
}

#[tokio::test]
async fn a_url_pasted_as_a_member_name_is_not_echoed() {
    let h = harness().await;
    let mut config = serde_json::Map::new();
    config.insert(webhook_url(WEBHOOK, TOKEN), json!(true));
    let refused = h.prepare(&Value::Object(config), None).await;
    let Err(PrepareError::Invalid(problems)) = refused else {
        unreachable!("not refused: {refused:?}")
    };
    for problem in problems {
        assert!(!problem.pointer.contains(TOKEN), "{}", problem.pointer);
        assert!(!problem.detail.contains(TOKEN), "{}", problem.detail);
    }
}

#[tokio::test]
async fn the_public_config_and_target_show_the_webhook_id_and_never_the_token() {
    let h = harness().await;
    let prepared = h
        .prepare(&json!({"url": webhook_url(WEBHOOK, TOKEN)}), None)
        .await
        .unwrap();
    assert_eq!(prepared.public, json!({"webhook_id": WEBHOOK.to_string()}));
    assert_eq!(
        prepared.target.clone().for_class(DestinationClass::Human),
        WEBHOOK.to_string()
    );
    assert!(prepared.reveal.is_none());
    let destination = h.create().await;
    assert_eq!(
        h.kind.public_config(h.tenant, &destination).unwrap(),
        json!({"webhook_id": WEBHOOK.to_string()})
    );
    let other_tenant = TenantId::new(T0.saturating_add(Duration::from_secs(1)));
    assert_eq!(
        h.kind.public_config(other_tenant, &destination),
        Err(ConfigUnreadable)
    );
    for shown in [
        format!("{prepared:?}"),
        format!("{destination:?}"),
        format!("{:?}", h.sender),
        format!("{:?}", h.kind),
    ] {
        assert!(!shown.contains(TOKEN), "{shown}");
    }
    let sealed = String::from_utf8_lossy(&destination.config_enc).into_owned();
    assert!(!sealed.contains(TOKEN), "sealed");
}

#[tokio::test]
async fn a_change_without_a_url_keeps_the_webhook_and_a_new_url_replaces_it() {
    let h = harness().await;
    let destination = h.create().await;
    let kept = h.prepare(&json!({}), Some(&destination)).await.unwrap();
    assert_eq!(
        kept.target.for_class(destination.class),
        WEBHOOK.to_string()
    );
    let other = 987_654_321_u64;
    let replaced = h
        .prepare(
            &json!({"url": webhook_url(other, "new-token")}),
            Some(&destination),
        )
        .await
        .unwrap();
    assert_eq!(
        replaced.target.for_class(destination.class),
        other.to_string()
    );

    let other_id = DestinationId::new(T0.saturating_add(Duration::from_secs(5)));
    let mismatched = h
        .kind
        .prepare(h.tenant, other_id, &json!({}), Some(&destination))
        .await;
    assert_eq!(pointers(mismatched), [""]);
}

#[tokio::test]
async fn verify_sends_a_test_message_and_reports_discords_answer() {
    let h = harness().await;
    let destination = h.create().await;

    assert_eq!(h.verify(&destination).await, VerifyOutcome::Verified);
    let body = only(&h.fake.received()).json();
    assert_eq!(body["content"], TEST_MESSAGE);
    assert_eq!(body["allowed_mentions"], json!({"parse": []}));

    h.fake.delete_webhook(WEBHOOK);
    let VerifyOutcome::Failed { detail } = h.verify(&destination).await else {
        unreachable!("a deleted webhook verified");
    };
    assert!(detail.contains("404"), "{detail}");
    assert!(!detail.contains(TOKEN), "{detail}");

    h.fake
        .reply([Reply::with_headers(429, &[("retry-after", "3")])]);
    let VerifyOutcome::Failed { detail } = h.verify(&destination).await else {
        unreachable!("a rate-limited test message verified");
    };
    assert!(detail.contains("3 s"), "{detail}");
}

// --- Review round 1 ----------------------------------------------------------------------------

#[tokio::test]
async fn the_route_is_the_first_whose_minimum_severity_the_alert_meets() {
    let h = harness().await;
    let destination = h.create().await;
    let transition = firing(h.tenant, RuleId::new(T0), Severity::Warn);
    h.rule_routed(
        transition.rule_id,
        "Ops",
        json!([
            {"destination": destination.id, "min_severity": "critical",
             "mention": {"roles": ["111"]}},
            {"destination": destination.id, "min_severity": "warn",
             "mention": {"users": ["222"]}},
        ]),
    );
    let row = row_of(
        h.tenant,
        &destination,
        Notify::Push,
        DeliveryContent::Transition(transition),
    );

    assert_eq!(
        h.send(&destination, &row).await,
        message_id(FIRST_MESSAGE_ID)
    );
    let body = only(&h.fake.received()).json();
    assert_eq!(
        body["content"], "<@222>",
        "the pager route is not used: {body}"
    );
    let roles = body["allowed_mentions"].get("roles");
    assert!(roles.is_none_or(|roles| roles == &json!([])), "{body}");
}

#[tokio::test]
async fn each_mention_id_is_sent_once() {
    let h = harness().await;
    let mention = json!({"roles": ["111", "111", "111"], "users": ["222", "222"]});
    let (destination, row) = h.routed(mention, Notify::Push).await;

    assert_eq!(
        h.send(&destination, &row).await,
        message_id(FIRST_MESSAGE_ID)
    );
    let body = only(&h.fake.received()).json();
    assert_eq!(body["content"], "<@&111> <@222>", "{body}");
    assert_eq!(body["allowed_mentions"]["roles"], json!(["111"]), "{body}");
    assert_eq!(body["allowed_mentions"]["users"], json!(["222"]), "{body}");
}

#[tokio::test]
async fn sends_behind_a_busy_webhook_back_off_at_once_instead_of_queueing() {
    let h = harness().await;
    let (first, row) = h.routed(Value::Null, Notify::Push).await;
    let mut second = h.create().await;
    second.id = DestinationId::new(T0.saturating_add(Duration::from_secs(3)));
    let second_config = h
        .prepare(&json!({"url": webhook_url(WEBHOOK, TOKEN)}), Some(&second))
        .await
        .unwrap();
    second.config_enc = second_config.sealed;
    let DeliveryContent::Transition(transition) = &row.content else {
        unreachable!("a transition row")
    };
    h.rule(transition.rule_id, "Ops", &second, Value::Null);
    let mut second_row = row.clone();
    second_row.destination = second.id;

    h.fake.hold();
    let request = |destination, delivery| SendRequest {
        tenant: h.tenant,
        destination,
        delivery,
        now: h.clock.now(),
    };
    let in_flight = h.sender.send(request(&first, &row));
    let behind = async {
        h.fake.wait_for(1).await;
        // Queued sends would wait for the held request and reach the actor's send limit as
        // timeouts without being sent; each must come back at once instead.
        let waiting = tokio::time::timeout(Duration::from_secs(5), async {
            let mut outcomes = Vec::new();
            for n in 0..6 {
                let (destination, delivery) = if n % 2 == 0 {
                    (&first, &row)
                } else {
                    (&second, &second_row)
                };
                outcomes.push(h.sender.send(request(destination, delivery)).await);
            }
            let verified = h.kind.verify(h.tenant, &first).await;
            (outcomes, verified)
        })
        .await;
        h.fake.release();
        waiting
    };
    let (sent, waiting) = tokio::time::timeout(PATIENCE, async { tokio::join!(in_flight, behind) })
        .await
        .unwrap();
    let (outcomes, verified) = waiting.expect("sends queued behind the busy webhook");
    for outcome in outcomes {
        assert_eq!(
            outcome,
            retry(Some(Duration::from_secs(1)), DeliveryError::Http(429))
        );
    }
    let VerifyOutcome::Failed { detail } = verified else {
        unreachable!("a busy webhook verified")
    };
    assert!(detail.contains("1 s"), "{detail}");
    assert!(
        !detail.contains("rate limit") && !detail.contains("429"),
        "{detail}"
    );
    assert!(matches!(sent, SendOutcome::Sent(Some(_))), "{sent:?}");
    assert_eq!(h.fake.received().len(), 1, "nothing else was sent");
    assert_eq!(h.fake.load().max, 1);

    assert_eq!(
        h.send(&second, &second_row).await,
        message_id(FIRST_MESSAGE_ID + 1),
        "the turn is free again"
    );
}

#[tokio::test]
async fn verify_waits_out_a_held_webhook_instead_of_sending() {
    let h = harness().await;
    let (destination, row) = h.routed(Value::Null, Notify::Push).await;
    h.fake
        .reply([Reply::with_headers(429, &[("retry-after", "4")])]);
    assert_eq!(
        h.send(&destination, &row).await,
        retry(Some(Duration::from_secs(4)), DeliveryError::Http(429))
    );
    let VerifyOutcome::Failed { detail } = h.verify(&destination).await else {
        unreachable!("a held webhook verified")
    };
    assert!(detail.contains("4 s"), "{detail}");
    assert_eq!(h.fake.received().len(), 1, "verify sent nothing");
}

#[tokio::test]
async fn a_429_without_wait_headers_uses_the_json_retry_after() {
    let h = harness().await;
    let (destination, row) = h.routed(Value::Null, Notify::Push).await;
    h.fake.reply([
        reply(
            429,
            &[],
            r#"{"message": "You are being rate limited.", "retry_after": 1.75, "global": false}"#,
        ),
        reply(429, &[("retry-after", "soon")], r#"{"retry_after": 2}"#),
        reply(429, &[], r#"{"retry_after": "3"}"#),
    ]);
    let limited = |after| retry(after, DeliveryError::Http(429));

    assert_eq!(
        h.send(&destination, &row).await,
        limited(Some(Duration::from_millis(1_750)))
    );
    h.clock.advance(Duration::from_secs(2));
    assert_eq!(
        h.send(&destination, &row).await,
        limited(Some(Duration::from_secs(2)))
    );
    h.clock.advance(Duration::from_secs(3));
    assert_eq!(
        h.send(&destination, &row).await,
        limited(None),
        "not a number"
    );
}

#[tokio::test]
async fn a_hold_is_at_most_an_hour() {
    let h = harness().await;
    let (destination, row) = h.routed(Value::Null, Notify::Push).await;
    h.fake.reply([Reply::with_headers(
        429,
        &[("retry-after", "99999999999999999999999")],
    )]);
    let hour = Duration::from_secs(3_600);
    assert_eq!(
        h.send(&destination, &row).await,
        retry(Some(hour), DeliveryError::Http(429))
    );
    h.clock.advance(hour);
    assert_eq!(
        h.send(&destination, &row).await,
        message_id(FIRST_MESSAGE_ID)
    );
}

#[tokio::test]
async fn the_fake_never_shows_a_token_in_debug_output() {
    let h = harness().await;
    let (destination, row) = h.routed(Value::Null, Notify::Push).await;
    assert_eq!(
        h.send(&destination, &row).await,
        message_id(FIRST_MESSAGE_ID)
    );
    for shown in [format!("{:?}", h.fake), format!("{:?}", h.fake.received())] {
        assert!(!shown.contains(TOKEN), "{shown}");
    }
    assert!(format!("{:?}", h.fake.received()).contains(&WEBHOOK.to_string()));
}
