//! U49: webhook body presets `text`, `slack` and `ntfy`, golden per body for an alert and a
//! digest.

#![cfg(test)]

use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::BoxFuture;
use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::crypto::MasterKey;
use polyzing_core::destination::{DestinationClass, DestinationKind, DestinationStatus};
use polyzing_core::entitlements::Limits;
use polyzing_core::event::alert::{
    AlertTransition, TransitionKind, alert_id, delivery_id, transition_id,
};
use polyzing_core::event::envelope::{Finality, SourceKind};
use polyzing_core::event::fact::{ContentHash, FactKey};
use polyzing_core::ids::{DeliveryId, DestinationId, DigestId, EventId, Seq, SourceId, TenantId};
use polyzing_core::rules::ast::{RuleBody, RuleStatus};
use polyzing_core::rules::mute::{FactSubjects, MuteSet};
use polyzing_core::rules::policy::{
    DestinationPolicy, DigestCause, Notify, RouteCtx, RouteOutcome, RouteTarget, route_decision,
};
use polyzing_core::schedule::{QuietSchedule, quiet_window};
use polyzing_core::seams::stop_signal;
use polyzing_core::severity::Severity;
use polyzing_delivery::actor::{ActorDeps, LEASE, Wakes, run_actors};
use polyzing_delivery::digest::{Closing, close_window};
use polyzing_delivery::kinds::{DestinationKindOps, KindRegistry, PrepareError};
use polyzing_delivery::registry::{FailureScope, SendOutcome, SendRequest, Sender};
use polyzing_delivery::webhook::WebhookSender;
use polyzing_net::egress::EgressPolicy;
use polyzing_store::alerts::{AlertOrigin, NewAlert};
use polyzing_store::auth::{AuditActor, NewSource, SourceName, SourceStore};
use polyzing_store::batch::{Batch, BatchCommitter, BatchItem, BatchLane};
use polyzing_store::error::StoreError;
use polyzing_store::outbox::{
    ClaimToken, ClaimedDelivery, DeliveryContent, DeliveryError, DeliveryQueue, DigestMember,
    NewDelivery, WEBHOOK_FAILURE_LIMIT,
};
use polyzing_store::rules::{
    DestinationPatch, DestinationStore, NewDestination, NewSchedule, RuleStore, ScheduleStore,
    SealedConfig, StoredDestination,
};
use polyzing_store::tenancy::TenantStore;
use polyzing_store_sqlite::read_pool::READ_CONNECTIONS;
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_store_sqlite::writer::WriteLane;
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::fake_webhook::{FakeWebhook, Verdict};
use polyzing_testkit::tempdir::TempDir;
use secrecy::ExposeSecret as _;
use serde_json::{Value, json};
use tokio::sync::{Notify as PollSignal, mpsc, oneshot};

use super::u15b_actor::FakeEngine;

const NOW: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);
const TITLE: &str = "Build <&>";

struct World {
    sender: Arc<WebhookSender>,
    receiver: FakeWebhook,
    clock: Arc<ManualClock>,
    tenant: TenantId,
    source: SourceId,
    store: SqliteStore,
    _dir: TempDir,
}

struct ObservedSender {
    inner: Arc<WebhookSender>,
    polled: Arc<PollSignal>,
}

impl Sender for ObservedSender {
    fn send<'a>(&'a self, request: SendRequest<'a>) -> BoxFuture<'a, SendOutcome> {
        let mut send = self.inner.send(request);
        Box::pin(std::future::poll_fn(move |cx| {
            let result = send.as_mut().poll(cx);
            self.polled.notify_one();
            result
        }))
    }
}

impl World {
    async fn open() -> Self {
        Self::with_lookup_store(None).await
    }

    async fn with_lookup_store(lookup: Option<SqliteStore>) -> Self {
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
        let sender =
            Arc::new(sender.with_render_context(lookup.unwrap_or_else(|| store.clone()), None));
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
async fn changing_a_preset_keeps_the_url_target_and_rerenders_the_same_delivery() {
    let w = World::open().await;
    let to = w.destination("canonical", DestinationClass::Machine).await;
    let url = w.receiver.url("/hook");
    let legacy = ContentHash::of_json(&Value::from(url.as_str())).to_string();
    let unchanged = w
        .sender
        .prepare(w.tenant, to.id, &json!({}), Some(&to))
        .await
        .unwrap();
    assert_eq!(unchanged.target, legacy);
    let to = w.destination("ntfy", DestinationClass::Human).await;

    let (row, _) = w.rows(&to).await;
    for preset in ["text", "slack"] {
        let current = w.store.destination(w.tenant, to.id).await.unwrap().unwrap();
        let prepared = w
            .sender
            .prepare(w.tenant, to.id, &json!({"body": preset}), Some(&current))
            .await
            .unwrap();
        assert_eq!(prepared.target, legacy, "{preset}");
        let patch = DestinationPatch {
            config: Some(SealedConfig {
                sealed: prepared.sealed,
                target: prepared.target,
            }),
            ..DestinationPatch::default()
        };
        let (_, saved) = w
            .store
            .update_destination(w.tenant, to.id, &patch, AuditActor::System, NOW)
            .await
            .unwrap();
        assert_eq!(saved.config_generation, row.destination_generation);
        assert_eq!(w.send(&saved, &row).await, SendOutcome::Sent(None));
    }
    let requests = w.receiver.received();
    assert_eq!(requests.len(), 2);
    let id = row.id.to_string();
    assert!(
        requests
            .iter()
            .all(|r| r.id.as_deref() == Some(id.as_str()) && r.verdict == Verdict::Verified)
    );
    assert_ne!(requests[0].body, requests[1].body);
    w.store.close().await.unwrap();
}

#[tokio::test]
async fn a_failed_version_lookup_retries_but_an_absent_version_fails_to_render() {
    let w = World::open().await;
    let to = w.destination("text", DestinationClass::Human).await;
    let (row, _) = w.rows(&to).await;
    let mut missing = row.clone();
    let DeliveryContent::Transition(transition) = &mut missing.content else {
        unreachable!()
    };
    transition.rule_id = polyzing_core::ids::RuleId::new(NOW);
    assert_eq!(
        w.send(&to, &missing).await,
        SendOutcome::Permanent {
            error: DeliveryError::Render,
            scope: FailureScope::Delivery
        }
    );

    // Make only this fixture's version query fail, then restore it for the same delivery id.
    let change_column = async |sql: &'static str| {
        w.store
            .writer()
            .run(WriteLane::Control, move |tx, _| {
                tx.execute(sql, [])
                    .map_err(|error| StoreError::Backend(error.into()))
            })
            .await
            .unwrap();
    };
    change_column("ALTER TABLE rule_versions RENAME COLUMN body_json TO body_unavailable").await;
    assert_eq!(
        w.send(&to, &row).await,
        SendOutcome::Retry {
            after: None,
            error: DeliveryError::Lookup
        }
    );
    assert!(w.receiver.received().is_empty());
    change_column("ALTER TABLE rule_versions RENAME COLUMN body_unavailable TO body_json").await;
    assert_eq!(w.send(&to, &row).await, SendOutcome::Sent(None));
    assert_eq!(w.receiver.received()[0].verdict, Verdict::Verified);
    w.store.close().await.unwrap();
}

#[tokio::test]
async fn repeated_local_lookup_errors_leave_the_delivery_and_receiver_healthy() {
    exercise_lookup_retries(false).await;
}

#[tokio::test]
async fn a_pending_lookup_at_the_actor_deadline_is_not_a_transport_timeout() {
    exercise_lookup_retries(true).await;
}

async fn exercise_lookup_retries(stalled: bool) {
    let lookup_dir = TempDir::new().unwrap();
    let lookup = if stalled {
        Some(
            SqliteStore::open(
                &lookup_dir.path().join("lookup.db"),
                Arc::new(ManualClock::new(NOW)),
            )
            .await
            .unwrap(),
        )
    } else {
        None
    };
    let w = World::with_lookup_store(lookup.clone()).await;
    let to = w.destination("text", DestinationClass::Human).await;
    let (one, digest) = w.rows(&to).await;
    let DeliveryContent::Digest { mut members, .. } = digest.content else {
        unreachable!()
    };
    let DigestMember {
        fact_key,
        transition,
        ..
    } = members.pop().unwrap();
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
                    decision: polyzing_core::rules::policy::RouteDecision {
                        outcome: RouteOutcome::Pending(Notify::Push),
                        digest: None,
                    },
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
    let sql = async |statement| {
        w.store
            .writer()
            .run(WriteLane::Control, move |tx, _| {
                tx.execute(statement, [])
                    .map_err(|error| StoreError::Backend(error.into()))
            })
            .await
            .unwrap();
    };
    let patience = Duration::from_secs(10);
    let mut held = Vec::new();
    let mut readers = Vec::new();
    if let Some(lookup) = &lookup {
        // Block every renderer read permit without blocking the actor's store.
        let (ready, mut held_count) = mpsc::channel(READ_CONNECTIONS);
        for _ in 0..READ_CONNECTIONS {
            let pool = lookup.reads().clone();
            let (release, wait) = oneshot::channel::<()>();
            held.push(release);
            let ready = ready.clone();
            readers.push(tokio::spawn(async move {
                pool.with(move |_| {
                    let _ = ready.blocking_send(());
                    let _ = wait.blocking_recv();
                    Ok(())
                })
                .await
            }));
        }
        for _ in 0..READ_CONNECTIONS {
            assert_eq!(
                tokio::time::timeout(patience, held_count.recv())
                    .await
                    .unwrap(),
                Some(())
            );
        }
    } else {
        sql("ALTER TABLE rule_versions RENAME COLUMN body_json TO body_unavailable").await;
    }
    let polled = Arc::new(PollSignal::new());
    let sender: Arc<dyn Sender> = Arc::new(ObservedSender {
        inner: w.sender.clone(),
        polled: polled.clone(),
    });
    let (stop, signal) = stop_signal();
    let worker = tokio::spawn(run_actors(
        ActorDeps {
            store: w.store.clone(),
            clock: w.clock.clone(),
            senders: KindRegistry::from_contributions([(DestinationKind::Webhook, sender)])
                .unwrap(),
            engine: Arc::new(FakeEngine::default()),
            wakes: Wakes {
                commits: w.store.writer().high_water(),
                queue: w.store.queue_changes().subscribe(),
            },
        },
        signal,
    ));
    if stalled {
        tokio::time::timeout(patience, polled.notified())
            .await
            .unwrap();
        w.clock.advance(Duration::from_secs(45));
    }
    let retry_due = async |id: DeliveryId| {
        tokio::time::timeout(patience, async {
            loop {
                let (status, due, reason, attempts): (String, Option<i64>, Option<String>, u32) = w
                    .store
                    .reads()
                    .with(move |tx| {
                        tx.query_row(
                            "SELECT status, next_attempt_at, reason, attempts FROM deliveries WHERE id = ?1",
                            [id.as_uuid().as_bytes()],
                            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                        )
                    })
                    .await
                    .unwrap();
                assert!(
                    matches!(status.as_str(), "pending" | "leased" | "retrying"),
                    "{status}"
                );
                if let Some(due) = due
                    && status == "retrying"
                    && due > w.clock.now().as_millis()
                {
                    assert_eq!(reason.as_deref(), Some("lookup"));
                    assert_eq!(attempts, 0);
                    break UtcMillis::from_millis(due);
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap()
    };
    let mut next = NOW;
    let failures = if stalled {
        1
    } else {
        WEBHOOK_FAILURE_LIMIT.failures
    };
    for _ in 0..failures {
        w.clock
            .advance(next.saturating_duration_since(w.clock.now()));
        next = retry_due(one.id).await;
        // Lookup uses the actor's local retry delay, not the receiver's five-second first retry.
        assert_eq!(
            next.saturating_duration_since(w.clock.now()),
            Duration::from_secs(30)
        );
        let streak: i64 = w
            .store
            .reads()
            .with(|tx| {
                tx.query_row("SELECT count(*) FROM delivery_failure_streaks", [], |row| {
                    row.get(0)
                })
            })
            .await
            .unwrap();
        assert_eq!(streak, 0, "no HTTP request reached the destination");
        assert_eq!(
            w.store
                .destination(w.tenant, to.id)
                .await
                .unwrap()
                .unwrap()
                .status,
            DestinationStatus::Active
        );
        assert!(next <= NOW.saturating_add(Duration::from_secs(600)));
    }
    assert!(w.receiver.received().is_empty());
    if let Some(lookup) = lookup {
        stop.stop();
        tokio::time::timeout(patience, worker)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        drop(held);
        for reader in readers {
            reader.await.unwrap().unwrap();
        }
        lookup.close().await.unwrap();
        w.store.close().await.unwrap();
        return;
    }
    sql("ALTER TABLE rule_versions RENAME COLUMN body_unavailable TO body_json").await;
    w.clock
        .advance(next.saturating_duration_since(w.clock.now()));
    let requests = tokio::time::timeout(patience, w.receiver.wait_for(1))
        .await
        .unwrap();
    assert_eq!(requests[0].verdict, Verdict::Verified);
    assert_eq!(requests[0].id.as_deref(), Some(one.id.to_string().as_str()));
    stop.stop();
    tokio::time::timeout(patience, worker)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let id = one.id;
    let saved: (String, u32) = w
        .store
        .reads()
        .with(move |tx| {
            tx.query_row(
                "SELECT status, attempts FROM deliveries WHERE id = ?1",
                [id.as_uuid().as_bytes()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
        })
        .await
        .unwrap();
    assert_eq!((saved.0.as_str(), saved.1), ("sent", 1));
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
