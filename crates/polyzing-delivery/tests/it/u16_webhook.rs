//! U16: webhook destinations against the fake receiver: signatures, retries with one
//! `webhook-id`, egress refusals at validation and at send, rotation and the `ping` body.
//!
//! Each test builds its own `WebhookSender` over a `ManualClock`, a resolver the test points,
//! and a fake receiver on loopback. Destinations are made with `prepare_for`, rows by hand.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::pin::pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use futures_util::future::BoxFuture;
use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::crypto::MasterKey;
use polyzing_core::crypto::standard_webhooks::{VerifyError, WebhookSecret};
use polyzing_core::destination::{DestinationClass, DestinationKind, DestinationStatus};
use polyzing_core::event::alert::{
    AlertTransition, TransitionKind, alert_id, delivery_id, transition_id,
};
use polyzing_core::event::fact::FactKey;
use polyzing_core::event::json::canonical;
use polyzing_core::ids::{DestinationId, DigestId, EventId, RuleId, RuleVersion, TenantId};
use polyzing_core::render::format::MachineFormat;
use polyzing_core::render::json::alert_body;
use polyzing_core::rules::policy::Notify;
use polyzing_core::severity::Severity;
use polyzing_delivery::kinds::{
    ConfigUnreadable, DestinationKindOps, PrepareError, PreparedConfig, VerifyOutcome,
};
use polyzing_delivery::registry::{FailureScope, SendOutcome, SendRequest, Sender};
use polyzing_delivery::webhook::{MIN_RETRY_AFTER, PING_BODY, ROTATION_OVERLAP, WebhookSender};
use polyzing_net::backoff::STAGGER;
use polyzing_net::egress::{EgressPolicy, Lookup};
use polyzing_store::outbox::{ClaimedDelivery, DeliveryContent, DeliveryError};
use polyzing_store::rules::{AllowedMentions, StoredDestination};
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::fake_webhook::{FakeWebhook, Reply, Verdict};
use secrecy::ExposeSecret as _;
use serde_json::{Map, Value, json};
use url::Url;

/// 2025-11-24T16:00:00Z, a Monday.
const T0: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);

/// How long a test waits, in real time, for what it expects.
const PATIENCE: Duration = Duration::from_secs(10);

/// The allowlist that admits the fake receiver.
const LOOPBACK: &str = "127.0.0.1/32";

/// A public address the resolver may hand out; nothing ever connects to it.
const PUBLIC_IP: &str = "93.184.215.14";

// --- The resolver ------------------------------------------------------------------------------

/// A resolver whose answers the test sets; an unknown name does not resolve.
#[derive(Debug, Default)]
struct FakeDns(Mutex<HashMap<String, Vec<IpAddr>>>);

#[cfg(test)]
impl FakeDns {
    /// `host` resolves to `ips` from now on.
    fn point(&self, host: &str, ips: &[&str]) {
        let ips = ips.iter().map(|ip| ip.parse().unwrap()).collect();
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(host.to_owned(), ips);
    }
}

impl Lookup for FakeDns {
    fn lookup(&self, host: &str) -> BoxFuture<'static, io::Result<Vec<IpAddr>>> {
        let answer = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(host)
            .cloned();
        Box::pin(async move { answer.ok_or_else(|| io::Error::from(io::ErrorKind::NotFound)) })
    }
}

// --- The harness -------------------------------------------------------------------------------

struct Harness {
    clock: ManualClock,
    dns: Arc<FakeDns>,
    master: MasterKey,
    webhooks: WebhookSender,
    fake: FakeWebhook,
    tenant: TenantId,
}

/// A webhook kind that allows `allowlist`, over `master`'s cipher, `clock` and `dns`.
#[cfg(test)]
fn sender(
    master: &MasterKey,
    clock: &ManualClock,
    dns: &Arc<FakeDns>,
    allowlist: &[&str],
) -> WebhookSender {
    let allowlist = allowlist.iter().map(|net| net.parse().unwrap()).collect();
    let clock: Arc<dyn Clock> = Arc::new(clock.clone());
    let lookup: Arc<dyn Lookup> = Arc::clone(dns) as Arc<dyn Lookup>;
    let policy = EgressPolicy::with_lookup(allowlist, Arc::clone(&clock), lookup);
    WebhookSender::new(master.secret_cipher().unwrap(), policy, clock).unwrap()
}

#[cfg(test)]
async fn harness(allowlist: &[&str]) -> Harness {
    let clock = ManualClock::new(T0);
    let dns = Arc::new(FakeDns::default());
    let master = MasterKey::generate().unwrap();
    let webhooks = sender(&master, &clock, &dns, allowlist);
    let fake = FakeWebhook::spawn(Arc::new(clock.clone())).await.unwrap();
    Harness {
        clock,
        dns,
        master,
        webhooks,
        fake,
        tenant: TenantId::new(T0),
    }
}

#[cfg(test)]
impl Harness {
    /// A new webhook destination of the tenant sending to `url`, and the secret it revealed.
    async fn create(&self, url: &str) -> (StoredDestination, String) {
        let id = DestinationId::new(self.clock.now());
        let prepared = self
            .webhooks
            .prepare(self.tenant, id, &json!({ "url": url }), None)
            .await
            .unwrap();
        let secret = prepared.reveal.as_ref().unwrap().expose_secret().to_owned();
        (stored(id, &prepared), secret)
    }

    /// A destination sending to the fake's `/hook`, trusted by the fake.
    async fn create_trusted(&self) -> (StoredDestination, String) {
        let (destination, secret) = self.create(&self.fake.url("/hook")).await;
        self.fake.trust(&secret).unwrap();
        (destination, secret)
    }

    /// Changes `destination`'s config through the kind's `prepare`.
    async fn change(&self, destination: &StoredDestination, config: Value) -> PreparedConfig {
        DestinationKindOps::prepare(
            &self.webhooks,
            self.tenant,
            destination.id,
            &config,
            Some(destination),
        )
        .await
        .unwrap()
    }

    /// Sends `row` to `destination` now, as an actor would.
    async fn send(&self, destination: &StoredDestination, row: &ClaimedDelivery) -> SendOutcome {
        self.send_with(&self.webhooks, destination, row).await
    }

    async fn send_with(
        &self,
        webhooks: &WebhookSender,
        destination: &StoredDestination,
        row: &ClaimedDelivery,
    ) -> SendOutcome {
        let request = SendRequest {
            tenant: self.tenant,
            destination,
            delivery: row,
            now: self.clock.now(),
        };
        tokio::time::timeout(PATIENCE, webhooks.send(request))
            .await
            .unwrap()
    }

    async fn verify(&self, destination: &StoredDestination) -> VerifyOutcome {
        tokio::time::timeout(PATIENCE, self.webhooks.verify(self.tenant, destination))
            .await
            .unwrap()
    }

    /// `secret` as the receiver would hold it.
    fn secret(text: &str) -> WebhookSecret {
        WebhookSecret::parse(text).unwrap()
    }

    /// The port the fake listens on.
    fn port(&self) -> u16 {
        Url::parse(&self.fake.url("/")).unwrap().port().unwrap()
    }
}

/// The stored destination `id` with `prepared`'s config.
#[cfg(test)]
fn stored(id: DestinationId, prepared: &PreparedConfig) -> StoredDestination {
    StoredDestination {
        id,
        kind: DestinationKind::Webhook,
        class: DestinationClass::Machine,
        name: "Hooks".parse().unwrap(),
        auto_route: false,
        config_enc: prepared.sealed.clone(),
        config_generation: 1,
        status: DestinationStatus::Active,
        status_reason: None,
        mentions: AllowedMentions::default(),
        digest_every: None,
        digest_max_items: None,
        default_format: None,
        quiet_schedule: None,
        created_at: T0,
    }
}

/// `destination` with `prepared`'s config.
fn changed(destination: &StoredDestination, prepared: &PreparedConfig) -> StoredDestination {
    StoredDestination {
        config_enc: prepared.sealed.clone(),
        ..destination.clone()
    }
}

fn machine(include_event: bool) -> Value {
    json!({"class": "machine", "include_event": include_event})
}

fn facts() -> Map<String, Value> {
    let mut facts = Map::new();
    facts.insert("event_kind".to_owned(), "ci.build-failed".into());
    facts.insert("event_title".to_owned(), "Build failed".into());
    facts
}

/// The firing of an alert of `tenant`.
fn firing(tenant: TenantId) -> AlertTransition {
    let rule = RuleId::new(T0);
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
        facts: facts(),
        corrects: None,
    }
}

/// A claimed row of `tenant`'s `transition` for `destination`, in format `spec`, with
/// `event`.
fn row_of(
    tenant: TenantId,
    transition: AlertTransition,
    destination: &StoredDestination,
    spec: Value,
    event: Option<Value>,
) -> ClaimedDelivery {
    ClaimedDelivery {
        tenant,
        id: delivery_id(transition.id, destination.id),
        destination: destination.id,
        destination_generation: destination.config_generation,
        render_spec: spec,
        notify: Notify::Push,
        attempts: 0,
        created_at: T0,
        queued_at: T0,
        lease_until: T0.saturating_add(Duration::from_secs(60)),
        event,
        content: DeliveryContent::Transition(transition),
    }
}

/// A Machine row of a fresh firing of `tenant`'s for `destination`.
fn row_for(tenant: TenantId, destination: &StoredDestination) -> ClaimedDelivery {
    row_of(tenant, firing(tenant), destination, machine(false), None)
}

/// The pointers of an `Invalid` refusal, sorted, or a line saying what came instead.
fn pointers(prepared: Result<PreparedConfig, PrepareError>) -> Vec<String> {
    match prepared {
        Err(PrepareError::Invalid(problems)) => {
            let mut pointers: Vec<String> = problems
                .into_iter()
                .map(|problem| problem.pointer)
                .collect();
            pointers.sort();
            pointers
        }
        other => vec![format!("not refused as invalid: {other:?}")],
    }
}

const fn retry(after: Option<Duration>, error: DeliveryError) -> SendOutcome {
    SendOutcome::Retry { after, error }
}

const RENDER_FAILURE: SendOutcome = SendOutcome::Permanent {
    error: DeliveryError::Render,
    scope: FailureScope::Delivery,
};

// --- Signing -----------------------------------------------------------------------------------

#[tokio::test]
async fn a_delivery_is_signed_and_the_receiver_verifies_it() {
    let h = harness(&[LOOPBACK]).await;
    let (destination, secret) = h.create_trusted().await;
    assert!(secret.starts_with("whsec_"), "a Standard Webhooks secret");
    let row = row_for(h.tenant, &destination);

    assert_eq!(h.send(&destination, &row).await, SendOutcome::Sent(None));

    let received = h.fake.received();
    assert_eq!(received.len(), 1);
    let request = &received[0];
    assert_eq!(request.method, "POST");
    assert_eq!(request.path, "/hook");
    assert_eq!(request.verdict, Verdict::Verified);
    assert_eq!(request.id.as_deref(), Some(row.id.to_string().as_str()));
    assert_eq!(request.timestamp.as_deref(), Some("1764000000"));
    assert_eq!(request.content_type.as_deref(), Some("application/json"));
    assert_eq!(request.signature_count(), 1);
    let DeliveryContent::Transition(transition) = &row.content else {
        unreachable!("a transition row")
    };
    let expected = alert_body(
        transition,
        MachineFormat {
            include_event: false,
        },
        None,
    )
    .unwrap();
    assert_eq!(
        request.body, expected,
        "the canonical polyzing.alert/v1 body"
    );
    // A signature made with another secret, or over other bytes, does not verify.
    let other = WebhookSecret::generate().unwrap();
    assert_eq!(
        request.verify_with(&other, &h.clock),
        Err(VerifyError::NoMatch)
    );
    let mut tampered = request.clone();
    tampered.body.push(b' ');
    assert_eq!(
        tampered.verify_with(&Harness::secret(&secret), &h.clock),
        Err(VerifyError::NoMatch)
    );
}

#[tokio::test]
async fn a_retry_reuses_the_webhook_id_and_the_bytes() {
    let h = harness(&[LOOPBACK]).await;
    let (destination, secret) = h.create_trusted().await;
    let mut row = row_for(h.tenant, &destination);
    h.fake.reply([Reply::status(500)]);

    let first = h.send(&destination, &row).await;
    assert_eq!(first, retry(None, DeliveryError::Http(500)));
    h.clock.advance(Duration::from_secs(5));
    row.attempts = 1;
    assert_eq!(h.send(&destination, &row).await, SendOutcome::Sent(None));

    let received = h.fake.received();
    assert_eq!(received.len(), 2);
    assert_eq!(
        received[0].id, received[1].id,
        "one webhook-id on every try"
    );
    assert_eq!(received[0].id.as_deref(), Some(row.id.to_string().as_str()));
    assert_eq!(
        received[0].body, received[1].body,
        "the same bytes on every try"
    );
    assert_eq!(received[0].timestamp.as_deref(), Some("1764000000"));
    assert_eq!(received[1].timestamp.as_deref(), Some("1764000005"));
    assert!(
        received
            .iter()
            .all(|request| request.verdict == Verdict::Verified)
    );
    assert_eq!(
        received[1].verify_with(&Harness::secret(&secret), &h.clock),
        Ok(())
    );
}

#[tokio::test]
async fn include_event_adds_the_committed_event_and_its_absence_is_a_render_failure() {
    let h = harness(&[LOOPBACK]).await;
    let (destination, _) = h.create_trusted().await;
    let event = json!({"schema": "polyzing.event/v1", "id": "evt_0190f0e4b9a87c3d8e2f1a2b3c4d5e6f", "type": "connector"});
    let with_event = row_of(
        h.tenant,
        firing(h.tenant),
        &destination,
        machine(true),
        Some(event.clone()),
    );

    assert_eq!(
        h.send(&destination, &with_event).await,
        SendOutcome::Sent(None)
    );
    let DeliveryContent::Transition(transition) = &with_event.content else {
        unreachable!("a transition row")
    };
    let plain = alert_body(
        transition,
        MachineFormat {
            include_event: false,
        },
        None,
    )
    .unwrap();
    let mut expected: Value = serde_json::from_slice(&plain).unwrap();
    expected["event"] = event;
    assert_eq!(h.fake.received()[0].body, canonical(&expected));

    let missing = row_of(
        h.tenant,
        firing(h.tenant),
        &destination,
        machine(true),
        None,
    );
    assert_eq!(h.send(&destination, &missing).await, RENDER_FAILURE);
    assert_eq!(
        h.fake.received().len(),
        1,
        "nothing is sent for a render failure"
    );
}

#[tokio::test]
async fn rows_a_webhook_cannot_render_fail_as_render_errors_and_send_nothing() {
    let h = harness(&[LOOPBACK]).await;
    let (destination, _) = h.create_trusted().await;
    let mut digest = row_for(h.tenant, &destination);
    digest.content = DeliveryContent::Digest {
        digest: DigestId::from_uuid(EventId::new(T0).as_uuid()),
        members: Vec::new(),
    };
    assert_eq!(h.send(&destination, &digest).await, RENDER_FAILURE);
    let unreadable = row_of(
        h.tenant,
        firing(h.tenant),
        &destination,
        json!({"class": "pager"}),
        None,
    );
    assert_eq!(h.send(&destination, &unreadable).await, RENDER_FAILURE);
    assert!(h.fake.received().is_empty());

    // A stored Human render spec does not change the canonical destination's wire format.
    let human = json!({"class": "human", "style": "compact", "fields": []});
    let human_row = row_of(h.tenant, firing(h.tenant), &destination, human, None);
    assert_eq!(
        h.send(&destination, &human_row).await,
        SendOutcome::Sent(None)
    );
    let DeliveryContent::Transition(transition) = &human_row.content else {
        unreachable!("a transition row")
    };
    let expected = alert_body(
        transition,
        MachineFormat {
            include_event: false,
        },
        None,
    )
    .unwrap();
    assert_eq!(h.fake.received()[0].body, expected);
}

// --- Answers -----------------------------------------------------------------------------------

#[tokio::test]
async fn answers_become_send_outcomes() {
    let h = harness(&[LOOPBACK]).await;
    let (destination, _) = h.create_trusted().await;
    let row = row_for(h.tenant, &destination);
    let cases = [
        (Reply::status(200), SendOutcome::Sent(None)),
        (Reply::status(202), SendOutcome::Sent(None)),
        (Reply::status(500), retry(None, DeliveryError::Http(500))),
        (Reply::status(404), retry(None, DeliveryError::Http(404))),
        (Reply::status(410), retry(None, DeliveryError::Http(410))),
        (
            Reply::with_header(429, "retry-after", "30"),
            retry(Some(Duration::from_secs(30)), DeliveryError::Http(429)),
        ),
        (
            Reply::with_header(429, "retry-after", "0"),
            retry(Some(MIN_RETRY_AFTER), DeliveryError::Http(429)),
        ),
        (
            Reply::with_header(429, "retry-after", "Mon, 24 Nov 2025 16:02:00 GMT"),
            retry(Some(Duration::from_secs(120)), DeliveryError::Http(429)),
        ),
        (
            Reply::with_header(429, "retry-after", "Mon, 24 Nov 2025 15:00:00 GMT"),
            retry(Some(MIN_RETRY_AFTER), DeliveryError::Http(429)),
        ),
        (
            Reply::with_header(429, "retry-after", "99999999999999999999999"),
            retry(Some(Duration::MAX), DeliveryError::Http(429)),
        ),
        (
            Reply::with_header(429, "retry-after", "soon"),
            retry(None, DeliveryError::Http(429)),
        ),
        (Reply::status(429), retry(None, DeliveryError::Http(429))),
        // Only a 429 waits for the receiver: any other failure keeps to the retry schedule, so a
        // short Retry-After cannot use up a row's tries.
        (
            Reply::with_header(503, "retry-after", "1"),
            retry(None, DeliveryError::Http(503)),
        ),
    ];
    for (reply, expected) in cases {
        let shown = format!("{reply:?}");
        h.fake.reply([reply]);
        assert_eq!(h.send(&destination, &row).await, expected, "{shown}");
    }

    // A receiver that does not trust the secret answers 401: a failure like any other.
    h.fake
        .trust_only(WebhookSecret::generate().unwrap().expose_secret())
        .unwrap();
    assert_eq!(
        h.send(&destination, &row).await,
        retry(None, DeliveryError::Http(401))
    );
    let last = h.fake.received().pop().unwrap();
    assert_eq!(last.verdict, Verdict::Refused(VerifyError::NoMatch));
}

#[tokio::test]
async fn redirects_are_refused_not_followed_at_send_and_at_verification() {
    let h = harness(&[LOOPBACK]).await;
    let (destination, _) = h.create_trusted().await;
    let row = row_for(h.tenant, &destination);
    let elsewhere = h.fake.url("/elsewhere");
    for status in [301, 302, 303, 307, 308] {
        h.fake
            .reply([Reply::with_header(status, "location", &elsewhere)]);
        assert_eq!(
            h.send(&destination, &row).await,
            retry(None, DeliveryError::Http(status)),
            "{status}"
        );
    }
    h.fake
        .reply([Reply::with_header(302, "location", &elsewhere)]);
    let VerifyOutcome::Failed { detail } = h.verify(&destination).await else {
        unreachable!("a redirect never verifies")
    };
    assert!(detail.contains("redirect"), "{detail}");
    assert!(
        h.fake
            .received()
            .iter()
            .all(|request| request.path == "/hook"),
        "the redirect target was never requested"
    );
}

#[tokio::test]
async fn a_response_body_is_read_no_further_than_64_kib() {
    let h = harness(&[LOOPBACK]).await;
    let (destination, _) = h.create_trusted().await;
    let row = row_for(h.tenant, &destination);
    // Each body stalls after its bytes, its length unknown: a client that read on past
    // 64 KiB, or polled again at exactly 64 KiB, would wait for ever.
    for bytes in [128 * 1024, 64 * 1024 + 1, 64 * 1024] {
        h.fake.reply([Reply::StalledBody { bytes }]);
        assert_eq!(
            h.send(&destination, &row).await,
            SendOutcome::Sent(None),
            "{bytes}"
        );
    }
    assert_eq!(
        h.clock.now(),
        T0,
        "answered without waiting for any deadline"
    );
}

#[tokio::test]
async fn a_receiver_that_never_answers_times_out_after_15_s() {
    let h = harness(&[LOOPBACK]).await;
    let (destination, _) = h.create_trusted().await;
    let row = row_for(h.tenant, &destination);
    h.fake.reply([Reply::Hang]);
    let request = SendRequest {
        tenant: h.tenant,
        destination: &destination,
        delivery: &row,
        now: h.clock.now(),
    };
    let mut send = pin!(h.webhooks.send(request));
    let early = tokio::time::timeout(PATIENCE, async {
        tokio::select! {
            outcome = &mut send => Some(outcome),
            () = h.fake.wait_in_flight(1) => None,
        }
    })
    .await
    .unwrap();
    assert_eq!(early, None, "answered before the receiver held the request");

    h.clock.advance(Duration::from_millis(14_999));
    let waiting = tokio::time::timeout(Duration::from_millis(200), &mut send).await;
    assert!(waiting.is_err(), "gave up before 15 s");
    h.clock.advance(Duration::from_millis(1));
    let outcome = tokio::time::timeout(PATIENCE, &mut send).await.unwrap();
    assert_eq!(outcome, retry(None, DeliveryError::Timeout));
}

#[tokio::test]
async fn a_retry_after_date_counts_from_when_the_answer_came() {
    let h = harness(&[LOOPBACK]).await;
    let (destination, _) = h.create_trusted().await;
    let row = row_for(h.tenant, &destination);
    h.fake.hold();
    h.fake.reply([Reply::with_header(
        429,
        "retry-after",
        "Mon, 24 Nov 2025 16:02:00 GMT",
    )]);
    let request = SendRequest {
        tenant: h.tenant,
        destination: &destination,
        delivery: &row,
        now: h.clock.now(),
    };
    let mut send = pin!(h.webhooks.send(request));
    let early = tokio::time::timeout(PATIENCE, async {
        tokio::select! {
            outcome = &mut send => Some(outcome),
            () = h.fake.wait_in_flight(1) => None,
        }
    })
    .await
    .unwrap();
    assert_eq!(early, None, "answered before the receiver held the answer");
    // The answer comes 10 s after the request: the date is 110 s after that, not 120 s.
    h.clock.advance(Duration::from_secs(10));
    h.fake.release();
    let outcome = tokio::time::timeout(PATIENCE, &mut send).await.unwrap();
    assert_eq!(
        outcome,
        retry(Some(Duration::from_secs(110)), DeliveryError::Http(429))
    );
}

// --- Egress ------------------------------------------------------------------------------------

#[tokio::test]
async fn private_literal_and_plain_http_targets_are_refused_at_validation() {
    let h = harness(&[]).await;
    h.dns.point("public.test", &[PUBLIC_IP]);
    h.dns.point("private.test", &["10.1.2.3"]);
    h.dns.point("metadata.test", &["169.254.169.254"]);
    h.dns.point("mixed.test", &[PUBLIC_IP, "192.168.1.1"]);
    h.dns.point("loop.test", &["127.0.0.1"]);
    h.dns.point("mapped.test", &["::ffff:10.0.0.1"]);
    let refused = [
        "https://10.0.0.1/hook".to_owned(),
        "https://127.0.0.1/hook".to_owned(),
        "https://[::1]/hook".to_owned(),
        "https://[::ffff:127.0.0.1]/hook".to_owned(),
        "https://169.254.169.254/latest/meta-data".to_owned(),
        "https://0x7f000001/hook".to_owned(),
        "https://private.test/hook".to_owned(),
        "https://metadata.test/hook".to_owned(),
        "https://mixed.test/hook".to_owned(),
        "https://loop.test/hook".to_owned(),
        "https://mapped.test/hook".to_owned(),
        "http://public.test/hook".to_owned(),
        "ftp://public.test/hook".to_owned(),
        h.fake.url("/hook"),
    ];
    for url in &refused {
        let id = DestinationId::new(T0);
        let prepared = h
            .webhooks
            .prepare(h.tenant, id, &json!({"url": url}), None)
            .await;
        assert_eq!(pointers(prepared), ["/url"], "{url}");
    }
    let id = DestinationId::new(T0);
    for url in ["https://public.test/hook", "https://93.184.215.14/hook"] {
        let prepared = h
            .webhooks
            .prepare(h.tenant, id, &json!({"url": url}), None)
            .await;
        let target = prepared.unwrap().target;
        assert!(
            !target.contains("hook"),
            "{url}: the target is no URL: {target}"
        );
    }
    // A name that does not resolve now may later: not the config's fault.
    let unresolved = h
        .webhooks
        .prepare(
            h.tenant,
            id,
            &json!({"url": "https://unknown.test/hook"}),
            None,
        )
        .await;
    assert!(
        matches!(unresolved, Err(PrepareError::Unavailable(_))),
        "{unresolved:?}"
    );
    assert!(h.fake.received().is_empty());

    // Inside the allowlist plain http to loopback is admitted, and nothing else changes.
    let allowing = sender(&h.master, &h.clock, &h.dns, &[LOOPBACK]);
    let fake_url = h.fake.url("/hook");
    let admitted = allowing
        .prepare(h.tenant, id, &json!({"url": fake_url}), None)
        .await;
    assert!(admitted.is_ok(), "{admitted:?}");
    let private = allowing
        .prepare(h.tenant, id, &json!({"url": "https://10.0.0.1/hook"}), None)
        .await;
    assert_eq!(pointers(private), ["/url"]);
}

#[tokio::test]
async fn a_host_that_resolves_elsewhere_after_creation_is_refused_at_send() {
    let h = harness(&[LOOPBACK]).await;
    // Plain http by name, admitted while the name resolves into the allowlist.
    h.dns.point("hooks.test", &["127.0.0.1"]);
    let url = format!("http://hooks.test:{}/hook", h.port());
    let (by_name, secret) = h.create(&url).await;
    h.fake.trust(&secret).unwrap();
    h.dns.point("hooks.test", &["10.0.0.7"]);
    let row_by_name = row_for(h.tenant, &by_name);
    assert_eq!(
        h.send(&by_name, &row_by_name).await,
        retry(None, DeliveryError::Egress)
    );
    // Fresh connects to one host are paced on the clock; the ping is the next one.
    h.clock.advance(STAGGER);
    assert!(matches!(
        h.verify(&by_name).await,
        VerifyOutcome::Failed { .. }
    ));

    // https by name, admitted while public, then rebound to a private address.
    h.dns.point("rebind.test", &[PUBLIC_IP]);
    let (rebound, _) = h.create("https://rebind.test/hook").await;
    h.dns.point("rebind.test", &["10.0.0.7"]);
    let row_rebound = row_for(h.tenant, &rebound);
    assert_eq!(
        h.send(&rebound, &row_rebound).await,
        retry(None, DeliveryError::Egress)
    );
    h.clock.advance(STAGGER);
    let VerifyOutcome::Failed { detail } = h.verify(&rebound).await else {
        unreachable!("a private address never verifies")
    };
    assert!(detail.contains("private or reserved"), "{detail}");
    assert!(h.fake.received().is_empty(), "nothing reached any receiver");
}

#[tokio::test]
async fn without_the_allowlist_a_stored_loopback_url_is_refused_at_send() {
    let h = harness(&[LOOPBACK]).await;
    let (destination, _) = h.create_trusted().await;
    let row = row_for(h.tenant, &destination);
    // The same master key in a process started without the allowlist.
    let strict = sender(&h.master, &h.clock, &h.dns, &[]);
    assert_eq!(
        h.send_with(&strict, &destination, &row).await,
        retry(None, DeliveryError::Egress)
    );
    let verified = tokio::time::timeout(PATIENCE, strict.verify(h.tenant, &destination))
        .await
        .unwrap();
    assert!(
        matches!(verified, VerifyOutcome::Failed { .. }),
        "{verified:?}"
    );
    assert!(h.fake.received().is_empty());
    // The allowlisted process still reaches it.
    assert_eq!(h.send(&destination, &row).await, SendOutcome::Sent(None));
}

// --- Verify ------------------------------------------------------------------------------------

#[tokio::test]
async fn the_ping_is_signed_and_its_body_equals_its_example() {
    let h = harness(&[LOOPBACK]).await;
    let (destination, secret) = h.create_trusted().await;
    assert_eq!(h.verify(&destination).await, VerifyOutcome::Verified);
    assert_eq!(h.verify(&destination).await, VerifyOutcome::Verified);

    let example = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/openapi/examples/ping.json"),
    )
    .unwrap();
    assert_eq!(PING_BODY, example.as_slice());
    let received = h.fake.received();
    assert_eq!(received.len(), 2);
    for ping in &received {
        assert_eq!(
            ping.body, example,
            "the ping body equals its example byte for byte"
        );
        assert_eq!(ping.verdict, Verdict::Verified);
        assert_eq!(ping.content_type.as_deref(), Some("application/json"));
        assert!(
            ping.id.as_deref().is_some_and(|id| id.starts_with("ping_")),
            "{ping:?}"
        );
        assert_eq!(
            ping.verify_with(&Harness::secret(&secret), &h.clock),
            Ok(())
        );
    }
    assert_ne!(received[0].id, received[1].id, "each ping has its own id");

    // A receiver that refuses the signature fails verification, naming the status.
    h.fake
        .trust_only(WebhookSecret::generate().unwrap().expose_secret())
        .unwrap();
    let VerifyOutcome::Failed { detail } = h.verify(&destination).await else {
        unreachable!("a refused ping never verifies")
    };
    assert!(detail.contains("401"), "{detail}");
}

// --- Rotation ----------------------------------------------------------------------------------

#[tokio::test]
async fn a_rotation_signs_with_both_secrets_for_24_hours() {
    let h = harness(&[LOOPBACK]).await;
    let (destination, old) = h.create_trusted().await;
    h.fake.trust_only(&old).unwrap();

    let unchanged = h.change(&destination, json!({})).await;
    let rotated = h.change(&destination, json!({"rotate_secret": true})).await;
    let new = rotated.reveal.as_ref().unwrap().expose_secret().to_owned();
    assert_ne!(new, old);
    assert_eq!(
        rotated.target, unchanged.target,
        "the target stays, so queued rows stay sendable"
    );
    assert_eq!(
        rotated.public["previous_secret_expires_at"],
        "2025-11-25T16:00:00.000Z"
    );
    let destination = changed(&destination, &rotated);
    let row = row_for(h.tenant, &destination);

    // A receiver still on the old secret accepts; one on the new secret would too.
    assert_eq!(h.send(&destination, &row).await, SendOutcome::Sent(None));
    let both = h.fake.received().pop().unwrap();
    assert_eq!(both.signature_count(), 2);
    assert_eq!(both.verify_with(&Harness::secret(&old), &h.clock), Ok(()));
    assert_eq!(both.verify_with(&Harness::secret(&new), &h.clock), Ok(()));
    assert_eq!(h.verify(&destination).await, VerifyOutcome::Verified);

    h.clock.advance(ROTATION_OVERLAP - Duration::from_millis(1));
    assert_eq!(h.send(&destination, &row).await, SendOutcome::Sent(None));
    assert_eq!(h.fake.received().pop().unwrap().signature_count(), 2);

    // After 24 h only the new secret signs: the old-secret receiver refuses.
    h.clock.advance(Duration::from_millis(1));
    assert_eq!(
        h.send(&destination, &row).await,
        retry(None, DeliveryError::Http(401))
    );
    let after = h.fake.received().pop().unwrap();
    assert_eq!(after.signature_count(), 1);
    assert_eq!(after.verify_with(&Harness::secret(&new), &h.clock), Ok(()));
    assert_eq!(
        after.verify_with(&Harness::secret(&old), &h.clock),
        Err(VerifyError::NoMatch)
    );
    h.fake.trust(&new).unwrap();
    assert_eq!(h.send(&destination, &row).await, SendOutcome::Sent(None));
    let public = h.webhooks.public_config(h.tenant, &destination).unwrap();
    assert_eq!(public["previous_secret_expires_at"], Value::Null);
}

#[tokio::test]
async fn a_rotation_during_the_overlap_is_refused_and_one_after_it_replaces_its_secret() {
    let h = harness(&[LOOPBACK]).await;
    let (destination, first) = h.create_trusted().await;
    let rotated = h.change(&destination, json!({"rotate_secret": true})).await;
    let second = rotated.reveal.as_ref().unwrap().expose_secret().to_owned();
    let destination = changed(&destination, &rotated);

    // The first rotation promised the old secret 24 h: a second one may not cut that short.
    for wait in [
        Duration::from_secs(3_600),
        ROTATION_OVERLAP - Duration::from_secs(3_601),
    ] {
        h.clock.advance(wait);
        let refused = DestinationKindOps::prepare(
            &h.webhooks,
            h.tenant,
            destination.id,
            &json!({"rotate_secret": true}),
            Some(&destination),
        )
        .await;
        let Err(PrepareError::Invalid(problems)) = &refused else {
            unreachable!("not refused: {refused:?}")
        };
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert_eq!(problems[0].pointer, "/rotate_secret");
        assert!(
            problems[0].detail.contains("2025-11-25T16:00:00.000Z"),
            "{}",
            problems[0].detail
        );
    }
    h.fake.trust(&second).unwrap();
    let row = row_for(h.tenant, &destination);
    assert_eq!(h.send(&destination, &row).await, SendOutcome::Sent(None));
    let request = h.fake.received().pop().unwrap();
    assert_eq!(request.signature_count(), 2, "the refusal changed nothing");

    // Once the overlap is over, a rotation replaces the secret that signs alone by then.
    h.clock.advance(Duration::from_millis(1_000));
    let rotated = h.change(&destination, json!({"rotate_secret": true})).await;
    let third = rotated.reveal.as_ref().unwrap().expose_secret().to_owned();
    assert_eq!(
        rotated.public["previous_secret_expires_at"],
        "2025-11-26T16:00:00.000Z"
    );
    let destination = changed(&destination, &rotated);
    let row = row_for(h.tenant, &destination);
    assert_eq!(h.send(&destination, &row).await, SendOutcome::Sent(None));
    let request = h.fake.received().pop().unwrap();
    assert_eq!(request.signature_count(), 2);
    assert_eq!(
        request.verify_with(&Harness::secret(&third), &h.clock),
        Ok(())
    );
    assert_eq!(
        request.verify_with(&Harness::secret(&second), &h.clock),
        Ok(())
    );
    assert_eq!(
        request.verify_with(&Harness::secret(&first), &h.clock),
        Err(VerifyError::NoMatch)
    );
}

#[tokio::test]
async fn a_stored_destination_of_another_id_is_refused_before_it_is_opened() {
    let h = harness(&[LOOPBACK]).await;
    let (destination, _) = h.create_trusted().await;
    let other = DestinationId::new(T0);
    let config = json!({"rotate_secret": true});
    let mismatched = h
        .webhooks
        .prepare(h.tenant, other, &config, Some(&destination))
        .await;
    assert_eq!(pointers(mismatched), [""]);
    // Refused before opening: a config that would not open gives the same answer.
    let unreadable = StoredDestination {
        config_enc: b"not a sealed config".to_vec(),
        ..destination.clone()
    };
    let refused = h
        .webhooks
        .prepare(h.tenant, other, &config, Some(&unreadable))
        .await;
    assert_eq!(pointers(refused), [""]);
    let matched = h
        .webhooks
        .prepare(h.tenant, destination.id, &config, Some(&destination))
        .await;
    assert!(matched.is_ok(), "{matched:?}");
}

#[tokio::test]
async fn a_change_keeps_the_secrets_and_admits_a_new_url_again() {
    let h = harness(&[LOOPBACK]).await;
    let (destination, secret) = h.create_trusted().await;

    let unchanged = h.change(&destination, json!({})).await;
    assert!(unchanged.reveal.is_none(), "no new secret to show");

    let moved = h
        .change(&destination, json!({"url": h.fake.url("/moved")}))
        .await;
    assert!(moved.reveal.is_none());
    assert_ne!(
        moved.target, unchanged.target,
        "a new target, so a new generation"
    );
    let destination = changed(&destination, &moved);
    let row = row_for(h.tenant, &destination);
    assert_eq!(h.send(&destination, &row).await, SendOutcome::Sent(None));
    let request = h.fake.received().pop().unwrap();
    assert_eq!(request.path, "/moved");
    assert_eq!(
        request.verify_with(&Harness::secret(&secret), &h.clock),
        Ok(())
    );

    // A change during a rotation keeps the previous secret signing.
    let rotated = h.change(&destination, json!({"rotate_secret": true})).await;
    let destination = changed(&destination, &rotated);
    let back = h
        .change(&destination, json!({"url": h.fake.url("/hook")}))
        .await;
    assert_eq!(
        back.public["previous_secret_expires_at"],
        "2025-11-25T16:00:00.000Z"
    );
    assert_eq!(
        back.target, unchanged.target,
        "the same URL, the same target"
    );
    let destination = changed(&destination, &back);
    let again = row_for(h.tenant, &destination);
    assert_eq!(h.send(&destination, &again).await, SendOutcome::Sent(None));
    assert_eq!(h.fake.received().pop().unwrap().signature_count(), 2);

    // A new URL is checked again.
    let private = DestinationKindOps::prepare(
        &h.webhooks,
        h.tenant,
        destination.id,
        &json!({"url": "https://10.0.0.1/hook"}),
        Some(&destination),
    )
    .await;
    assert_eq!(pointers(private), ["/url"]);
}

// --- Configs -----------------------------------------------------------------------------------

#[tokio::test]
async fn configs_with_unknown_or_malformed_members_are_refused() {
    let h = harness(&[]).await;
    h.dns.point("public.test", &[PUBLIC_IP]);
    let ok = "https://public.test/hook";
    let long = format!("https://public.test/{}", "a".repeat(2_100));
    let cases: [(Value, &[&str]); 13] = [
        (json!(ok), &[""]),
        (json!([ok]), &[""]),
        (json!({}), &["/url"]),
        (json!({"url": null}), &["/url"]),
        (json!({"url": 5}), &["/url"]),
        (json!({"url": ""}), &["/url"]),
        (json!({"url": "not a url"}), &["/url"]),
        (
            json!({"url": "https://user:pw@public.test/hook"}),
            &["/url"],
        ),
        (json!({"url": long}), &["/url"]),
        (json!({"url": ok, "secret": "whsec_AAAA"}), &["/secret"]),
        (json!({"url": ok, "a/b~c": 1}), &["/a~1b~0c"]),
        (
            json!({"url": ok, "rotate_secret": "yes"}),
            &["/rotate_secret"],
        ),
        (json!({"url": 5, "extra": true}), &["/extra", "/url"]),
    ];
    for (config, expected) in cases {
        let id = DestinationId::new(T0);
        let prepared = h.webhooks.prepare(h.tenant, id, &config, None).await;
        assert_eq!(pointers(prepared), expected, "{config}");
    }
    // The refusal never echoes a secret it was given.
    let id = DestinationId::new(T0);
    let config = json!({"url": "https://user:hunter2@public.test/hook"});
    let refused = h.webhooks.prepare(h.tenant, id, &config, None).await;
    assert!(!format!("{refused:?}").contains("hunter2"), "{refused:?}");
}

#[tokio::test]
async fn a_config_sealed_for_another_row_does_not_open() {
    let h = harness(&[LOOPBACK]).await;
    let (first, _) = h.create_trusted().await;
    let (second, _) = h.create_trusted().await;
    assert!(h.webhooks.public_config(h.tenant, &first).is_ok());

    let copied = StoredDestination {
        config_enc: first.config_enc.clone(),
        ..second.clone()
    };
    assert_eq!(
        h.webhooks.public_config(h.tenant, &copied),
        Err(ConfigUnreadable)
    );
    let other_tenant = TenantId::new(T0);
    assert_eq!(
        h.webhooks.public_config(other_tenant, &first),
        Err(ConfigUnreadable)
    );
    let row = row_for(h.tenant, &copied);
    assert_eq!(h.send(&copied, &row).await, RENDER_FAILURE);
    assert!(matches!(
        h.verify(&copied).await,
        VerifyOutcome::Failed { .. }
    ));
    let rotated = DestinationKindOps::prepare(
        &h.webhooks,
        h.tenant,
        copied.id,
        &json!({"rotate_secret": true}),
        Some(&copied),
    )
    .await;
    assert!(
        matches!(rotated, Err(PrepareError::Unavailable(_))),
        "{rotated:?}"
    );
    assert!(h.fake.received().is_empty());
}

#[tokio::test]
async fn the_kind_ops_create_and_show_a_webhook_under_the_id_its_caller_minted() {
    let h = harness(&[LOOPBACK]).await;
    let id = DestinationId::new(h.clock.now());
    let url = h.fake.url("/hook");
    let created =
        DestinationKindOps::prepare(&h.webhooks, h.tenant, id, &json!({ "url": url }), None)
            .await
            .unwrap();
    let secret = created.reveal.as_ref().unwrap().expose_secret().to_owned();
    let destination = stored(id, &created);
    let origin = url.trim_end_matches("/hook");
    let public = DestinationKindOps::public_config(&h.webhooks, h.tenant, &destination).unwrap();
    assert_eq!(
        public,
        json!({
            "url": format!("{origin}/\u{2026}"),
            "secret": "whsec_********",
            "previous_secret_expires_at": null,
        })
    );
    assert_eq!(public, created.public);

    // Sealed for that tenant and id: the new destination sends, signed with the revealed secret.
    h.fake.trust(&secret).unwrap();
    let row = row_for(h.tenant, &destination);
    assert_eq!(h.send(&destination, &row).await, SendOutcome::Sent(None));
    assert_eq!(h.fake.received()[0].verdict, Verdict::Verified);
    // Another tenant's view of it does not open.
    assert_eq!(
        DestinationKindOps::public_config(&h.webhooks, TenantId::new(T0), &destination),
        Err(ConfigUnreadable)
    );
    // A change names its destination's own id.
    let other = DestinationId::new(h.clock.now());
    let mismatched =
        DestinationKindOps::prepare(&h.webhooks, h.tenant, other, &json!({}), Some(&destination))
            .await;
    assert_eq!(pointers(mismatched), [""]);
}

#[tokio::test]
async fn secrets_never_show_in_debug_output_or_the_public_config() {
    let h = harness(&[LOOPBACK]).await;
    let id = DestinationId::new(T0);
    let url = h.fake.url("/hook");
    let prepared = h
        .webhooks
        .prepare(h.tenant, id, &json!({"url": url}), None)
        .await
        .unwrap();
    let secret = prepared.reveal.as_ref().unwrap().expose_secret().to_owned();
    let destination = stored(id, &prepared);
    let public = h.webhooks.public_config(h.tenant, &destination).unwrap();
    let origin = url.trim_end_matches("/hook");
    assert_eq!(
        public,
        json!({
            "url": format!("{origin}/\u{2026}"),
            "secret": "whsec_********",
            "previous_secret_expires_at": null,
        })
    );
    assert_eq!(prepared.public, public);
    let rotated = h.change(&destination, json!({"rotate_secret": true})).await;
    let new = rotated.reveal.as_ref().unwrap().expose_secret().to_owned();
    for shown in [
        format!("{prepared:?}"),
        format!("{rotated:?}"),
        format!("{:?}", h.webhooks),
        format!("{public}"),
        rotated.public.to_string(),
        String::from_utf8_lossy(&prepared.sealed).into_owned(),
    ] {
        assert!(!shown.contains(&secret), "{shown}");
        assert!(!shown.contains(&new), "{shown}");
        assert!(!shown.contains(&secret["whsec_".len()..]), "{shown}");
    }
}

#[tokio::test]
async fn the_public_url_and_debug_output_hide_what_could_be_a_credential() {
    let h = harness(&[]).await;
    h.dns.point("hooks.example.com", &[PUBLIC_IP]);
    let token = "T0123456789ABCDEFtokentoken";
    let url = |token: &str| {
        format!(
            "https://hooks.example.com:8443/services/{token}/hook/a8Qk4Vn2\
             ?key=s3cr3t-in-query#fragment"
        )
    };
    let (webhooks, tenant) = (&h.webhooks, h.tenant);
    let prepare = move |url: String| async move {
        let config = json!({ "url": url });
        webhooks
            .prepare(tenant, DestinationId::new(T0), &config, None)
            .await
            .unwrap()
    };
    let prepared = prepare(url(token)).await;
    assert_eq!(
        prepared.public["url"],
        "https://hooks.example.com:8443/\u{2026}?\u{2026}"
    );
    let id = DestinationId::new(T0);
    let sealed_for = webhooks
        .prepare(tenant, id, &json!({ "url": url(token) }), None)
        .await
        .unwrap();
    let destination = stored(id, &sealed_for);
    assert_eq!(
        h.webhooks.public_config(h.tenant, &destination).unwrap(),
        prepared.public
    );
    let prepared_debug = format!("{prepared:?}");
    let sender_debug = format!("{:?}", h.webhooks);
    let public = prepared.public.to_string();
    for shown in [
        prepared_debug.as_str(),
        sender_debug.as_str(),
        prepared.target.as_str(),
        sealed_for.target.as_str(),
        public.as_str(),
    ] {
        for hidden in [token, "a8Qk4Vn2", "services", "s3cr3t-in-query", "fragment"] {
            assert!(!shown.contains(hidden), "{hidden} in {shown}");
        }
    }
    // The target still follows the whole URL: the same URL, the same target; another token,
    // another target.
    assert_eq!(prepare(url(token)).await.target, prepared.target);
    assert_ne!(
        prepare(url("another-token-of-some-length")).await.target,
        prepared.target
    );
    // Only the origin shows, with a mark where a path or a query was.
    let short = prepare("https://hooks.example.com/a".to_owned()).await;
    assert_eq!(short.public["url"], "https://hooks.example.com/\u{2026}");
    let query = prepare("https://hooks.example.com/?k=v".to_owned()).await;
    assert_eq!(query.public["url"], "https://hooks.example.com?\u{2026}");
    let ipv6 = prepare("https://[2606:4700::1111]/".to_owned()).await;
    assert_eq!(ipv6.public["url"], "https://[2606:4700::1111]");
}
