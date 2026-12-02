//! U49: webhook body presets `text`, `slack` and `ntfy`, golden per body for an alert and a
//! digest.

#![cfg(test)]

use std::num::NonZeroU32;
use std::sync::Arc;

use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::crypto::MasterKey;
use polyzing_core::destination::{DestinationClass, DestinationKind};
use polyzing_core::entitlements::Limits;
use polyzing_core::event::alert::{
    AlertTransition, TransitionKind, alert_id, delivery_id, transition_id,
};
use polyzing_core::event::envelope::{Finality, SourceKind};
use polyzing_core::event::fact::{ContentHash, FactKey};
use polyzing_core::ids::{DestinationId, DigestId, EventId, Seq, SourceId, TenantId};
use polyzing_core::rules::ast::{RuleBody, RuleStatus};
use polyzing_core::rules::mute::{FactSubjects, MuteSet};
use polyzing_core::rules::policy::{
    DestinationPolicy, DigestCause, Notify, RouteCtx, RouteOutcome, RouteTarget, route_decision,
};
use polyzing_core::schedule::{QuietSchedule, quiet_window};
use polyzing_core::severity::Severity;
use polyzing_delivery::actor::LEASE;
use polyzing_delivery::digest::{Closing, close_window};
use polyzing_delivery::kinds::{DestinationKindOps, PrepareError};
use polyzing_delivery::registry::{FailureScope, SendOutcome, SendRequest, Sender};
use polyzing_delivery::webhook::WebhookSender;
use polyzing_net::egress::EgressPolicy;
use polyzing_store::alerts::{AlertOrigin, NewAlert};
use polyzing_store::auth::{AuditActor, NewSource, SourceName, SourceStore};
use polyzing_store::batch::{Batch, BatchCommitter, BatchItem, BatchLane};
use polyzing_store::outbox::{
    ClaimToken, ClaimedDelivery, DeliveryContent, DeliveryError, DeliveryQueue, DigestMember,
    NewDelivery,
};
use polyzing_store::rules::{
    DestinationPatch, DestinationStore, NewDestination, NewSchedule, RuleStore, ScheduleStore,
    SealedConfig, StoredDestination,
};
use polyzing_store::tenancy::TenantStore;
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::fake_webhook::{FakeWebhook, Verdict};
use polyzing_testkit::tempdir::TempDir;
use secrecy::ExposeSecret as _;
use serde_json::{Value, json};

const NOW: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);
const TITLE: &str = "Build <&>";

struct World {
    sender: WebhookSender,
    receiver: FakeWebhook,
    clock: Arc<ManualClock>,
    tenant: TenantId,
    source: SourceId,
    store: SqliteStore,
    _dir: TempDir,
}

impl World {
    async fn open() -> Self {
        let dir = TempDir::new().unwrap();
        let clock = Arc::new(ManualClock::new(NOW));
        let store = SqliteStore::open(&dir.path().join("presets.db"), clock.clone())
            .await
            .unwrap();
        let tenant = store.ensure_default_tenant(NOW).await.unwrap();
        let source = store
            .create_source(
                tenant,
                &NewSource {
                    name: SourceName::new("Builds").unwrap(),
                },
                &Limits::default(),
                AuditActor::System,
                NOW,
            )
            .await
            .unwrap();
        let receiver = FakeWebhook::spawn(clock.clone()).await.unwrap();
        let policy = EgressPolicy::new(vec!["127.0.0.1/32".parse().unwrap()], clock.clone());
        let sender = WebhookSender::new(
            MasterKey::generate().unwrap().secret_cipher().unwrap(),
            policy,
            clock.clone(),
        )
        .unwrap();
        let sender = sender.with_render_context(store.clone(), None);
        Self {
            sender,
            receiver,
            clock,
            tenant,
            source,
            store,
            _dir: dir,
        }
    }

    async fn destination(&self, preset: &str, class: DestinationClass) -> StoredDestination {
        let id = DestinationId::new(NOW);
        let config = json!({"url": self.receiver.url("/hook"), "body": preset});
        let prepared = self
            .sender
            .prepare(self.tenant, id, &config, None)
            .await
            .unwrap();
        self.receiver
            .trust(prepared.reveal.as_ref().unwrap().expose_secret())
            .unwrap();
        let new = NewDestination {
            id,
            name: preset.parse().unwrap(),
            kind: DestinationKind::Webhook,
            class,
            auto_route: false,
            config: SealedConfig {
                sealed: prepared.sealed,
                target: prepared.target,
            },
            mentions: Default::default(),
            default_format: None,
            quiet_schedule: None,
            digest_every: None,
            digest_max_items: None,
        };
        self.store
            .create_destination(
                self.tenant,
                &new,
                &Limits::default(),
                AuditActor::System,
                NOW,
            )
            .await
            .unwrap();
        self.store
            .destination(self.tenant, id)
            .await
            .unwrap()
            .unwrap()
    }

    fn rule(&self, routes: Value) -> RuleBody {
        serde_json::from_value(json!({
            "schema": "polyzing.rule/v1", "name": TITLE, "severity": "warn",
            "trigger": {"kind": "connector", "sources": {"ids": [self.source]}, "event_kinds": ["app.build"]},
            "routes": routes,
        })).unwrap()
    }

    async fn rows(&self, to: &StoredDestination) -> (ClaimedDelivery, ClaimedDelivery) {
        let saved = self
            .store
            .create_rule(
                self.tenant,
                &self.rule(json!([])),
                RuleStatus::Active,
                &Limits::default(),
                NOW,
            )
            .await
            .unwrap();
        let fact_key = FactKey::event(EventId::new(NOW));
        let alert_id = alert_id(self.tenant, saved.rule, &fact_key);
        let transition = AlertTransition {
            alert_id,
            id: transition_id(alert_id, NonZeroU32::MIN),
            n: NonZeroU32::MIN,
            rule_id: saved.rule,
            rule_version: saved.version,
            at: NOW,
            kind: TransitionKind::Fired,
            severity: Severity::Warn,
            facts: serde_json::from_value(json!({"title": "Build failed <@all>", "url": null}))
                .unwrap(),
            corrects: None,
        };
        let row = ClaimedDelivery {
            id: delivery_id(transition.id, to.id),
            tenant: self.tenant,
            destination: to.id,
            destination_generation: to.config_generation,
            render_spec: json!({"class": "human", "style": "compact", "fields": []}),
            notify: Notify::Push,
            attempts: 0,
            created_at: NOW,
            queued_at: NOW,
            lease_until: NOW,
            event: None,
            content: DeliveryContent::Transition(transition.clone()),
        };
        let digest = ClaimedDelivery {
            content: DeliveryContent::Digest {
                digest: DigestId::from_uuid(EventId::new(NOW).as_uuid()),
                members: vec![DigestMember {
                    delivery: row.id,
                    seq: Seq::ZERO,
                    fact_key,
                    transition,
                }],
            },
            ..row.clone()
        };
        (row, digest)
    }

    async fn send(&self, to: &StoredDestination, row: &ClaimedDelivery) -> SendOutcome {
        self.sender
            .send(SendRequest {
                tenant: self.tenant,
                destination: to,
                delivery: row,
                now: self.clock.now(),
            })
            .await
    }
}

#[tokio::test]
async fn alert_and_digest_goldens_are_signed_over_the_transmitted_bytes() {
    let w = World::open().await;
    for (n, (preset, content_type, alert, digest)) in [
        ("text", "text/plain; charset=utf-8",
         "[warn] Build <&>\nBuild failed <@all>",
         "Digest: 1 alert\n\nBuild <&>\n- Build failed <@all>"),
        ("slack", "application/json",
         r#"{"mrkdwn":false,"text":"[warn] Build &lt;&amp;&gt;\nBuild failed &lt;@all&gt;","unfurl_links":false,"unfurl_media":false}"#,
         r#"{"mrkdwn":false,"text":"Digest: 1 alert\n\nBuild &lt;&amp;&gt;\n- Build failed &lt;@all&gt;","unfurl_links":false,"unfurl_media":false}"#),
        ("ntfy", "text/plain; charset=utf-8",
         "[warn] Build <&>\nBuild failed <@all>",
         "Digest: 1 alert\n\nBuild <&>\n- Build failed <@all>"),
    ].into_iter().enumerate() {
        let to = w.destination(preset, DestinationClass::Human).await;
        let (one, many) = w.rows(&to).await;
        for (i, (row, expected)) in [(&one, alert), (&many, digest)].into_iter().enumerate() {
            assert_eq!(w.send(&to, row).await, SendOutcome::Sent(None), "{preset}");
            let requests = w.receiver.received();
            let got = &requests[2 * n + i];
            assert_eq!(got.verdict, Verdict::Verified, "{preset}");
            assert_eq!(got.content_type.as_deref(), Some(content_type), "{preset}");
            assert_eq!(got.body, expected.as_bytes(), "{preset}");
        }
    }
    w.store.close().await.unwrap();
}

#[tokio::test]
async fn a_canonical_webhook_cannot_digest_and_unknown_presets_are_refused() {
    let w = World::open().await;
    let to = w.destination("canonical", DestinationClass::Machine).await;
    let (_, digest) = w.rows(&to).await;
    assert_eq!(
        w.send(&to, &digest).await,
        SendOutcome::Permanent {
            error: DeliveryError::Render,
            scope: FailureScope::Delivery
        }
    );
    assert!(w.receiver.received().is_empty());
    let rule = w.rule(json!([{"destination": to.id, "delivery": {"mode": "digest"}}]));
    assert!(
        w.store
            .create_rule(w.tenant, &rule, RuleStatus::Active, &Limits::default(), NOW)
            .await
            .is_err()
    );

    for bad in [
        json!("slk"),
        json!(null),
        json!(3),
        json!({"canonical": null}),
    ] {
        let result = w
            .sender
            .prepare(w.tenant, to.id, &json!({"body": bad}), Some(&to))
            .await;
        let Err(PrepareError::Invalid(problems)) = result else {
            unreachable!("expected preset validation errors, got {result:?}")
        };
        assert_eq!(problems[0].pointer, "/body");
        assert!(problems[0].detail.contains("canonical"), "{problems:?}");
    }
    w.store.close().await.unwrap();
}

#[tokio::test]
async fn slack_respects_quiet_hours_and_accepts_digest_routes() {
    let w = World::open().await;
    let to = w.destination("slack", DestinationClass::Human).await;
    let schedule: QuietSchedule = serde_json::from_value(json!({
        "tz": "UTC", "behaviour": "digest",
        "days": [{"day": "mon", "ranges": [{"start": "16:00", "end": "17:00"}]}]
    }))
    .unwrap();
    let (schedule_id, _) = w
        .store
        .create_schedule(
            w.tenant,
            &NewSchedule {
                name: "Build quiet".parse().unwrap(),
                schedule: schedule.clone(),
            },
            NOW,
        )
        .await
        .unwrap();
    let patch = DestinationPatch {
        quiet_schedule: Some(Some(schedule_id)),
        ..Default::default()
    };
    w.store
        .update_destination(w.tenant, to.id, &patch, AuditActor::System, NOW)
        .await
        .unwrap();
    let (one, digest) = w.rows(&to).await;
    let DeliveryContent::Digest { mut members, .. } = digest.content else {
        unreachable!()
    };
    let DigestMember {
        fact_key,
        transition,
        ..
    } = members.pop().unwrap();
    let facts = FactSubjects::of(&transition.facts);
    let ends_at = UtcMillis::from_millis(NOW.as_millis() + 3_600_000);
    let decision = route_decision(&RouteCtx {
        transition: transition.kind,
        severity: transition.severity,
        target: &RouteTarget {
            destination: to.id,
            route: None,
            firing: None,
        },
        destination: Some(&DestinationPolicy {
            class: to.class,
            status: to.status,
            digest_every: None,
            quiet: None,
        }),
        subjects: &facts.subjects(transition.rule_id, &[], SourceKind::Connector),
        mutes: &MuteSet::default(),
        limits: &Limits::default(),
        delivered_today: 0,
        quiet: quiet_window(&schedule, NOW),
        flood_guarded: false,
        now: NOW,
    });
    assert!(matches!(
        decision.outcome,
        RouteOutcome::Digested {
            cause: DigestCause::Quiet,
            ..
        }
    ));
    assert_eq!(decision.digest.unwrap().closes_at, ends_at);
    w.store
        .commit_batch(Batch {
            lane: BatchLane::Facts,
            items: vec![BatchItem::Alert(NewAlert {
                tenant: w.tenant,
                content_hash: ContentHash::of_json(&json!(fact_key.as_str())),
                fact_key,
                fact_revision: 0,
                finality: Finality::NotApplicable,
                origin: AlertOrigin::Rule,
                event: None,
                deliveries: vec![NewDelivery {
                    id: one.id,
                    destination: to.id,
                    transition: transition.id,
                    decision,
                    destination_kind: to.kind,
                    destination_generation: to.config_generation,
                    render_spec: one.render_spec,
                    due_at: NOW,
                }],
                fired: transition,
            })],
        })
        .await
        .unwrap();
    let claim = async |at| {
        w.store
            .claim(
                w.tenant,
                to.id,
                &ClaimToken::new(at),
                at,
                LEASE,
                NonZeroU32::MIN,
            )
            .await
            .unwrap()
    };
    assert!(claim(NOW).await.is_empty());
    assert!(w.store.due_digests(NOW).await.unwrap().is_empty());
    w.clock.advance(ends_at.saturating_duration_since(NOW));
    let due = w.store.due_digests(ends_at).await.unwrap();
    let Closing::Sent(id) = close_window(&w.store, &due[0], ends_at).await.unwrap() else {
        unreachable!("digest did not close")
    };
    let rows = claim(ends_at).await;
    assert_eq!(rows[0].id, id);
    assert_eq!(w.send(&to, &rows[0]).await, SendOutcome::Sent(None));
    let requests = w.receiver.received();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].verdict, Verdict::Verified);
    assert_eq!(
        serde_json::from_slice::<Value>(&requests[0].body).unwrap()["text"],
        "Digest: 1 alert\n\nBuild &lt;&amp;&gt;\n- Build failed &lt;@all&gt;"
    );
    let rule = w.rule(json!([{"destination": to.id, "delivery": {"mode": "digest"}}]));
    w.store
        .create_rule(w.tenant, &rule, RuleStatus::Active, &Limits::default(), NOW)
        .await
        .unwrap();
    w.store.close().await.unwrap();
}
