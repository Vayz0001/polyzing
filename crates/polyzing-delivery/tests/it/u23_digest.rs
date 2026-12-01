//! U23: the digest closer: window close, re-checks, corrections before and after close.

#![cfg(test)]

use std::future::Future;
use std::num::{NonZeroU32, NonZeroUsize};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::destination::{DestinationClass, DestinationKind};
use polyzing_core::entitlements::Limits;
use polyzing_core::event::alert::{
    AlertTransition, TransitionKind, alert_id, delivery_id, transition_id,
};
use polyzing_core::event::envelope::{Finality, SourceKind};
use polyzing_core::event::fact::{ContentHash, FactKey};
use polyzing_core::ids::{
    AlertId, DeliveryId, DestinationId, DigestId, EventId, RuleId, RuleVersion, ScheduleId,
    SourceId, TenantId,
};
use polyzing_core::render::format::{HumanAlert, digest_layout};
use polyzing_core::rules::ast::{MuteBody, MuteSubject, MuteTarget};
use polyzing_core::rules::catalog::TriggerKind;
use polyzing_core::rules::policy::{
    DigestCause, DigestWindow, Notify, RouteDecision, RouteOutcome,
};
use polyzing_core::schedule::QuietSchedule;
use polyzing_core::seams::{StopTrigger, stop_signal};
use polyzing_core::severity::Severity;
use polyzing_delivery::actor::{DeliveryFatal, LEASE, Wakes};
use polyzing_delivery::digest as closer;
use polyzing_delivery::digest::{CloserDeps, Closing, Decision, close_window, decide, run_closer};
use polyzing_store::alerts::{AlertOrigin, AlertStore, NewAlert, NewTransition};
use polyzing_store::auth::AuditActor;
use polyzing_store::batch::{Batch, BatchCommitter, BatchItem, BatchLane};
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::outbox::{
    ClaimToken, ClaimedDelivery, DeliveryContent, DeliveryQueue, DeliveryStatus, DigestClose,
    DigestMember, DueDigest, NewDelivery,
};
use polyzing_store::rules::{
    AllowedMentions, DestinationPatch, DestinationStore, MuteStore, NewDestination, NewSchedule,
    ScheduleStore, SealedConfig, StoredDestination, StoredMute, StoredRuleVersion, StoredSchedule,
    TenantSettings,
};
use polyzing_store::tenancy::TenantStore;
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::tempdir::TempDir;
use serde_json::{Map, Value, json};
use tokio::task::JoinHandle;

/// Monday 2025-11-24 16:00:00 UTC.
const T0: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);

const PATIENCE: Duration = Duration::from_secs(10);

const fn at(seconds: i64) -> UtcMillis {
    UtcMillis::from_millis(T0.as_millis() + seconds * 1_000)
}

/// A committed transition and its delivery row.
#[derive(Clone, Debug)]
struct Row {
    alert: AlertId,
    fact: FactKey,
    rule: RuleId,
    delivery: DeliveryId,
}

struct Harness {
    store: SqliteStore,
    clock: ManualClock,
    tenant: TenantId,
    _dir: TempDir,
}

fn digested(window: DigestWindow, cause: DigestCause) -> RouteDecision {
    RouteDecision {
        outcome: RouteOutcome::Digested {
            digest: window.id,
            cause,
        },
        digest: Some(window),
    }
}

const PENDING: RouteDecision = RouteDecision {
    outcome: RouteOutcome::Pending(Notify::Push),
    digest: None,
};

fn human_spec() -> Value {
    json!({"class": "human", "style": "compact", "fields": []})
}

impl Harness {
    async fn open() -> Self {
        let dir = TempDir::new().unwrap();
        let clock = ManualClock::new(T0);
        let store = SqliteStore::open(&dir.path().join("polyzing.db"), Arc::new(clock.clone()))
            .await
            .unwrap();
        let tenant = store.ensure_default_tenant(T0).await.unwrap();
        Self {
            store,
            clock,
            tenant,
            _dir: dir,
        }
    }

    fn advance_to(&self, to: UtcMillis) {
        self.clock
            .advance(to.saturating_duration_since(self.clock.now()));
    }

    /// A Human Discord webhook destination.
    async fn discord(&self, name: &str) -> DestinationId {
        let new = NewDestination {
            id: DestinationId::new(self.clock.now()),
            kind: DestinationKind::DiscordWebhook,
            class: DestinationClass::Human,
            name: name.parse().unwrap(),
            auto_route: false,
            config: SealedConfig {
                sealed: b"sealed".to_vec(),
                target: format!("https://{name}.example/"),
            },
            mentions: AllowedMentions::default(),
            digest_every: None,
            digest_max_items: None,
            default_format: None,
            quiet_schedule: None,
        };
        let limits = Limits::default();
        let (id, _) = self
            .store
            .create_destination(
                self.tenant,
                &new,
                &limits,
                AuditActor::System,
                self.clock.now(),
            )
            .await
            .unwrap();
        id
    }

    async fn patch(&self, destination: DestinationId, patch: DestinationPatch) {
        self.store
            .update_destination(
                self.tenant,
                destination,
                &patch,
                AuditActor::System,
                self.clock.now(),
            )
            .await
            .unwrap();
    }

    async fn generation(&self, destination: DestinationId) -> u64 {
        let stored = self.store.destination(self.tenant, destination).await;
        stored.unwrap().unwrap().config_generation
    }

    fn transition(
        &self,
        row: &Row,
        n: u32,
        kind: TransitionKind,
        severity: Severity,
        facts: Map<String, Value>,
    ) -> AlertTransition {
        let n = NonZeroU32::new(n).unwrap();
        let alert = alert_id(self.tenant, row.rule, &row.fact);
        AlertTransition {
            alert_id: alert,
            id: transition_id(alert, n),
            n,
            kind,
            at: self.clock.now(),
            rule_id: row.rule,
            rule_version: RuleVersion::FIRST,
            severity,
            facts,
            corrects: None,
        }
    }

    async fn delivery(
        &self,
        transition: &AlertTransition,
        to: DestinationId,
        decision: RouteDecision,
    ) -> NewDelivery {
        NewDelivery {
            id: delivery_id(transition.id, to),
            transition: transition.id,
            destination: to,
            destination_kind: DestinationKind::DiscordWebhook,
            destination_generation: self.generation(to).await,
            decision,
            render_spec: human_spec(),
            due_at: self.clock.now(),
        }
    }

    async fn commit(&self, item: BatchItem) {
        let batch = Batch {
            items: vec![item],
            lane: BatchLane::Facts,
        };
        self.store.commit_batch(batch).await.unwrap();
    }

    /// A new alert of `rule` at `severity` whose firing `decision` routes to `to`.
    async fn fire_with(
        &self,
        to: DestinationId,
        rule: RuleId,
        severity: Severity,
        facts: Map<String, Value>,
        decision: RouteDecision,
    ) -> Row {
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
            severity,
            facts,
            corrects: None,
        };
        let delivery = self.delivery(&fired, to, decision).await;
        let row = Row {
            alert,
            fact: fact.clone(),
            rule,
            delivery: delivery.id,
        };
        self.commit(BatchItem::Alert(NewAlert {
            tenant: self.tenant,
            content_hash: ContentHash::of_json(&json!({"fact": fact.as_str()})),
            fact_key: fact,
            fact_revision: 0,
            finality: Finality::NotApplicable,
            origin: AlertOrigin::Rule,
            fired,
            event: None,
            deliveries: vec![delivery],
        }))
        .await;
        row
    }

    /// A route-digested alert of a new rule at `warn` in `window`.
    async fn fire(&self, to: DestinationId, window: DigestWindow) -> Row {
        let rule = RuleId::new(self.clock.now());
        let decision = digested(window, DigestCause::Route);
        self.fire_with(to, rule, Severity::Warn, Map::new(), decision)
            .await
    }

    /// Transition `n` of `row`'s alert, of `kind`, routed by `decision` to `to`.
    async fn correct(
        &self,
        row: &Row,
        n: u32,
        kind: TransitionKind,
        to: DestinationId,
        decision: RouteDecision,
    ) -> Row {
        let (corrected, item) = self.correction(row, n, kind, to, decision).await;
        self.commit(item).await;
        corrected
    }

    /// [`Harness::correct`], not yet committed.
    async fn correction(
        &self,
        row: &Row,
        n: u32,
        kind: TransitionKind,
        to: DestinationId,
        decision: RouteDecision,
    ) -> (Row, BatchItem) {
        let title = format!("{kind:?} {n}");
        let next = self.transition(row, n, kind, Severity::Warn, titled(&title));
        let delivery = self.delivery(&next, to, decision).await;
        let corrected = Row {
            delivery: delivery.id,
            ..row.clone()
        };
        let item = BatchItem::Transition(NewTransition {
            tenant: self.tenant,
            fact_revision: u16::try_from(n - 1).unwrap(),
            content_hash: ContentHash::of_json(&json!({"n": n})),
            finality: Finality::NotApplicable,
            transition: next,
            event: None,
            deliveries: vec![delivery],
        });
        (corrected, item)
    }

    fn due(&self, to: DestinationId, window: DigestWindow) -> DueDigest {
        DueDigest {
            tenant: self.tenant,
            destination: to,
            digest: window.id,
            closes_at: window.closes_at,
        }
    }

    async fn members(&self, window: DigestWindow) -> Vec<DeliveryId> {
        let members = self.store.digest_members(self.tenant, window.id).await;
        members
            .unwrap()
            .into_iter()
            .map(|member| member.delivery)
            .collect()
    }

    async fn status(&self, row: &Row) -> DeliveryStatus {
        let detail = self
            .store
            .alert(self.tenant, row.alert)
            .await
            .unwrap()
            .unwrap();
        detail
            .deliveries
            .into_iter()
            .find(|record| record.id == row.delivery)
            .unwrap()
            .status
    }

    /// The rows `to` has to send now, released again unsent.
    async fn claim(&self, to: DestinationId) -> Vec<ClaimedDelivery> {
        let now = self.clock.now();
        let token = ClaimToken::new(now);
        let max = NonZeroU32::new(50).unwrap();
        let claimed = self
            .store
            .claim(self.tenant, to, &token, now, LEASE, max)
            .await;
        let claimed = claimed.unwrap();
        for row in &claimed {
            let error = polyzing_store::outbox::DeliveryError::Network;
            self.store
                .retry_at(self.tenant, row.id, &token, now, &error, now)
                .await
                .unwrap();
        }
        claimed
    }

    async fn sent(&self, to: DestinationId, row: DeliveryId) {
        let now = self.clock.now();
        let token = ClaimToken::new(now);
        let max = NonZeroU32::new(50).unwrap();
        let claimed = self
            .store
            .claim(self.tenant, to, &token, now, LEASE, max)
            .await;
        assert!(claimed.unwrap().iter().any(|claimed| claimed.id == row));
        self.store
            .mark_sent(self.tenant, row, &token, now)
            .await
            .unwrap();
        self.store
            .complete(self.tenant, row, &token, None, now)
            .await
            .unwrap();
    }

    async fn schedule(&self, json: Value) -> polyzing_core::ids::ScheduleId {
        let schedule: QuietSchedule = serde_json::from_value(json).unwrap();
        let new = NewSchedule {
            name: "Nights".parse().unwrap(),
            schedule,
        };
        let created = self
            .store
            .create_schedule(self.tenant, &new, self.clock.now());
        created.await.unwrap().0
    }
}

/// The digest row a close made, if it made one.
fn sent_row(closed: Closing) -> Option<DeliveryId> {
    match closed {
        Closing::Sent(row) => Some(row),
        Closing::Empty | Closing::Deferred(_) | Closing::Gone => None,
    }
}

/// The members of the digest rows in `claimed`.
fn digest_members(claimed: &[ClaimedDelivery]) -> Vec<DeliveryId> {
    claimed
        .iter()
        .flat_map(|row| match &row.content {
            DeliveryContent::Digest { members, .. } => {
                members.iter().map(|member| member.delivery).collect()
            }
            DeliveryContent::Transition(_) => Vec::new(),
        })
        .collect()
}

fn every_day(range: Value, behaviour: &str) -> Value {
    let days: Vec<Value> = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
        .iter()
        .map(|day| json!({"day": day, "ranges": [range.clone()]}))
        .collect();
    json!({"tz": "UTC", "days": days, "behaviour": behaviour, "bypass_at": "error"})
}

#[tokio::test]
async fn a_due_window_closes_into_one_digest_row_and_a_second_close_adds_none() {
    let h = Harness::open().await;
    let chat = h.discord("chat").await;
    let window = DigestWindow::closing(chat, at(3_600));
    let first = h.fire(chat, window).await;
    let second = h.fire(chat, window).await;
    h.advance_to(at(3_600));
    let due = h.due(chat, window);
    let row = sent_row(close_window(&h.store, &due, h.clock.now()).await.unwrap()).unwrap();
    assert_eq!(
        close_window(&h.store, &due, h.clock.now()).await.unwrap(),
        Closing::Empty
    );
    let claimed = h.claim(chat).await;
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].id, row);
    assert_eq!(claimed[0].notify, Notify::Push);
    assert_eq!(digest_members(&claimed), [first.delivery, second.delivery]);
    assert!(h.store.due_digests(at(7_200)).await.unwrap().is_empty());
}

#[tokio::test]
async fn a_member_muted_after_it_joined_is_left_out_and_an_emptied_digest_sends_nothing() {
    let h = Harness::open().await;
    let chat = h.discord("chat").await;
    let window = DigestWindow::closing(chat, at(3_600));
    let muted = h.fire(chat, window).await;
    let kept = h.fire(chat, window).await;
    let mute = MuteBody {
        subject: MuteSubject::Rule(muted.rule),
        target: MuteTarget::Human,
        spare_at: Severity::Critical,
        expires_at: None,
    };
    let (mute, _) = h.store.create_mute(h.tenant, &mute, at(10)).await.unwrap();
    h.advance_to(at(3_600));
    let closed = close_window(&h.store, &h.due(chat, window), h.clock.now()).await;
    assert!(matches!(closed, Ok(Closing::Sent(_))), "{closed:?}");
    assert_eq!(h.status(&muted).await, DeliveryStatus::Muted(mute));
    assert_eq!(digest_members(&h.claim(chat).await), [kept.delivery]);

    // A window whose only member is muted closes empty: nothing to send.
    let next = DigestWindow::closing(chat, at(7_200));
    let rule = muted.rule;
    let lonely = h
        .fire_with(
            chat,
            rule,
            Severity::Info,
            Map::new(),
            digested(next, DigestCause::Route),
        )
        .await;
    h.advance_to(at(7_200));
    let closed = close_window(&h.store, &h.due(chat, next), h.clock.now()).await;
    assert_eq!(closed.unwrap(), Closing::Empty);
    assert_eq!(h.status(&lonely).await, DeliveryStatus::Muted(mute));
}

#[tokio::test]
async fn a_wallet_mute_matches_the_members_facts() {
    let h = Harness::open().await;
    let chat = h.discord("chat").await;
    let window = DigestWindow::closing(chat, at(3_600));
    let wallet = "0x1111111111111111111111111111111111111111";
    let mut facts = Map::new();
    facts.insert("wallet".to_owned(), wallet.into());
    let rule = RuleId::new(at(1));
    let decision = digested(window, DigestCause::Route);
    let whale = h
        .fire_with(chat, rule, Severity::Warn, facts, decision)
        .await;
    let other = h.fire(chat, window).await;
    let mute = MuteBody {
        subject: MuteSubject::Wallet(wallet.parse().unwrap()),
        target: MuteTarget::Destination(chat),
        spare_at: Severity::Critical,
        expires_at: None,
    };
    let (mute, _) = h.store.create_mute(h.tenant, &mute, at(10)).await.unwrap();
    h.advance_to(at(3_600));
    close_window(&h.store, &h.due(chat, window), h.clock.now())
        .await
        .unwrap();
    assert_eq!(h.status(&whale).await, DeliveryStatus::Muted(mute));
    assert_eq!(digest_members(&h.claim(chat).await), [other.delivery]);
}

#[tokio::test]
async fn a_source_kind_mute_made_after_members_joined_selects_the_kind_they_fired_from() {
    let h = Harness::open().await;
    let chat = h.discord("chat").await;
    let window = DigestWindow::closing(chat, at(3_600));
    // A connector event's facts name its source; a system event's name none.
    let mut facts = Map::new();
    facts.insert("source".to_owned(), SourceId::new(at(0)).to_string().into());
    let decision = digested(window, DigestCause::Route);
    let rule = RuleId::new(at(1));
    let connector = h
        .fire_with(chat, rule, Severity::Warn, facts, decision)
        .await;
    let system = h.fire(chat, window).await;
    let mute = |kind| MuteBody {
        subject: MuteSubject::SourceKind(kind),
        target: MuteTarget::Human,
        spare_at: Severity::Critical,
        expires_at: None,
    };
    let (muted, _) = h
        .store
        .create_mute(h.tenant, &mute(SourceKind::Connector), at(10))
        .await
        .unwrap();
    // Kinds no member came from select nothing.
    for kind in [
        SourceKind::Chain,
        SourceKind::DataApi,
        SourceKind::Gamma,
        SourceKind::Clob,
    ] {
        h.store
            .create_mute(h.tenant, &mute(kind), at(10))
            .await
            .unwrap();
    }
    h.advance_to(at(3_600));
    let closed = close_window(&h.store, &h.due(chat, window), h.clock.now()).await;
    assert!(matches!(closed, Ok(Closing::Sent(_))), "{closed:?}");
    assert_eq!(h.status(&connector).await, DeliveryStatus::Muted(muted));
    assert_eq!(digest_members(&h.claim(chat).await), [system.delivery]);

    // A system mute made later selects the system event's member of the next window.
    let next = DigestWindow::closing(chat, at(7_200));
    let later = h.fire(chat, next).await;
    let (system_mute, _) = h
        .store
        .create_mute(h.tenant, &mute(SourceKind::System), at(3_700))
        .await
        .unwrap();
    h.advance_to(at(7_200));
    let closed = close_window(&h.store, &h.due(chat, next), h.clock.now()).await;
    assert_eq!(closed.unwrap(), Closing::Empty);
    assert_eq!(h.status(&later).await, DeliveryStatus::Muted(system_mute));
}

#[tokio::test]
async fn quiet_hours_hold_a_window_and_an_extension_holds_it_longer() {
    let h = Harness::open().await;
    let chat = h.discord("chat").await;
    // 16:30 to 18:00 UTC every day; the window closes at 17:00.
    let nights = h
        .schedule(every_day(
            json!({"start": "16:30", "end": "18:00"}),
            "digest",
        ))
        .await;
    let patch = DestinationPatch {
        quiet_schedule: Some(Some(nights)),
        ..DestinationPatch::default()
    };
    h.patch(chat, patch).await;
    let window = DigestWindow::closing(chat, at(3_600));
    let member = h.fire(chat, window).await;
    h.advance_to(at(3_600));
    let due = h.due(chat, window);
    assert_eq!(
        close_window(&h.store, &due, h.clock.now()).await.unwrap(),
        Closing::Deferred(at(7_200))
    );
    assert!(
        h.claim(chat).await.is_empty(),
        "nothing is sent during quiet hours"
    );
    // Quiet hours are extended to 19:00 while the window waits.
    let longer = NewSchedule {
        name: "Nights".parse().unwrap(),
        schedule: serde_json::from_value(every_day(
            json!({"start": "16:30", "end": "19:00"}),
            "digest",
        ))
        .unwrap(),
    };
    h.store
        .update_schedule(h.tenant, nights, &longer, at(3_700))
        .await
        .unwrap();
    h.advance_to(at(7_200));
    assert_eq!(
        close_window(&h.store, &due, h.clock.now()).await.unwrap(),
        Closing::Deferred(at(10_800))
    );
    h.advance_to(at(10_800));
    assert!(matches!(
        close_window(&h.store, &due, h.clock.now()).await.unwrap(),
        Closing::Sent(_)
    ));
    assert_eq!(digest_members(&h.claim(chat).await), [member.delivery]);
}

#[tokio::test]
async fn quiet_skip_leaves_out_members_below_bypass_and_silent_quiets_the_digest() {
    let h = Harness::open().await;
    let chat = h.discord("chat").await;
    let skip = h
        .schedule(every_day(json!({"start": "16:30", "end": "18:00"}), "skip"))
        .await;
    let settings = polyzing_store::rules::TenantSettingsPatch {
        default_quiet_schedule: Some(Some(skip)),
        ..Default::default()
    };
    polyzing_store::rules::TenantSettingsStore::update_tenant_settings(
        &h.store,
        h.tenant,
        &settings,
        at(1),
    )
    .await
    .unwrap();
    let window = DigestWindow::closing(chat, at(3_600));
    let quiet = h.fire(chat, window).await;
    let decision = digested(window, DigestCause::Route);
    let urgent = h
        .fire_with(
            chat,
            RuleId::new(at(2)),
            Severity::Error,
            Map::new(),
            decision,
        )
        .await;
    h.advance_to(at(3_600));
    close_window(&h.store, &h.due(chat, window), h.clock.now())
        .await
        .unwrap();
    assert_eq!(h.status(&quiet).await, DeliveryStatus::QuietSkipped);
    let claimed = h.claim(chat).await;
    assert_eq!(
        digest_members(&claimed),
        [urgent.delivery],
        "error is the bypass"
    );
    assert_eq!(claimed[0].notify, Notify::Push);

    let silent = h
        .schedule(every_day(
            json!({"start": "18:30", "end": "20:00"}),
            "silent",
        ))
        .await;
    let patch = DestinationPatch {
        quiet_schedule: Some(Some(silent)),
        ..DestinationPatch::default()
    };
    h.patch(chat, patch).await;
    let late = DigestWindow::closing(chat, at(3 * 3_600));
    let hushed = h.fire(chat, late).await;
    h.advance_to(at(3 * 3_600));
    h.sent(chat, claimed[0].id).await;
    let closed = close_window(&h.store, &h.due(chat, late), h.clock.now()).await;
    assert!(matches!(closed, Ok(Closing::Sent(_))), "{closed:?}");
    let claimed = h.claim(chat).await;
    assert_eq!(digest_members(&claimed), [hushed.delivery]);
    assert_eq!(
        claimed[0].notify,
        Notify::Silent,
        "quiet silent hushes the digest"
    );
}

#[tokio::test]
async fn a_correction_between_the_read_and_the_close_is_read_again() {
    let h = Harness::open().await;
    let chat = h.discord("chat").await;
    let window = DigestWindow::closing(chat, at(3_600));
    let firing = h.fire(chat, window).await;
    h.advance_to(at(3_600));
    let due = h.due(chat, window);
    let decision = decide(&h.store, &due, h.clock.now()).await.unwrap();
    let stale = match decision {
        Decision::Close(stale) => Some(stale),
        Decision::Defer(_) | Decision::Gone => None,
    }
    .unwrap();
    // The retraction joins the open window after the read, replacing the member's state.
    let retracted = h
        .correct(&firing, 2, TransitionKind::Retracted, chat, PENDING)
        .await;
    assert_eq!(
        h.members(window).await,
        [firing.delivery, retracted.delivery]
    );
    let refused = h
        .store
        .close_digest(h.tenant, window.id, &stale, h.clock.now())
        .await;
    assert!(matches!(refused, Err(StoreError::Conflict)), "{refused:?}");
    // The closer reads the members again and closes with the alert's latest state.
    let closed = close_window(&h.store, &due, h.clock.now()).await.unwrap();
    assert!(matches!(closed, Closing::Sent(_)), "{closed:?}");
    let claimed = h.claim(chat).await;
    let members: Vec<_> = claimed
        .iter()
        .flat_map(|row| match &row.content {
            DeliveryContent::Digest { members, .. } => members.clone(),
            DeliveryContent::Transition(_) => Vec::new(),
        })
        .collect();
    let latest = members.last().unwrap();
    assert_eq!(latest.transition.kind, TransitionKind::Retracted);
    assert_eq!(latest.delivery, retracted.delivery);
}

#[tokio::test]
async fn a_retraction_after_close_joins_the_next_window_and_never_overtakes_the_digest() {
    let h = Harness::open().await;
    let chat = h.discord("chat").await;
    let window = DigestWindow::closing(chat, at(3_600));
    let firing = h.fire(chat, window).await;
    h.advance_to(at(3_600));
    let closed = close_window(&h.store, &h.due(chat, window), h.clock.now()).await;
    let digest = sent_row(closed.unwrap()).unwrap();
    // Route policy digests a correction of a digested firing into the next window.
    h.advance_to(at(3_700));
    let next = DigestWindow::aligned(chat, Duration::from_secs(3_600), at(3_700));
    let decision = digested(next, DigestCause::Correction);
    let retracted = h
        .correct(&firing, 2, TransitionKind::Retracted, chat, decision)
        .await;
    assert_eq!(h.members(next).await, [retracted.delivery]);
    // Only the first digest is claimable before it is sent.
    let claimed = h.claim(chat).await;
    assert_eq!(
        claimed.iter().map(|row| row.id).collect::<Vec<_>>(),
        [digest]
    );
    h.advance_to(next.closes_at);
    let closed = close_window(&h.store, &h.due(chat, next), h.clock.now()).await;
    let second = sent_row(closed.unwrap()).unwrap();
    let claimed = h.claim(chat).await;
    assert_eq!(
        claimed.iter().map(|row| row.id).collect::<Vec<_>>(),
        [digest]
    );
    h.sent(chat, digest).await;
    let claimed = h.claim(chat).await;
    assert_eq!(
        claimed.iter().map(|row| row.id).collect::<Vec<_>>(),
        [second]
    );
    assert_eq!(digest_members(&claimed), [retracted.delivery]);
}

#[tokio::test]
async fn a_window_of_a_destination_turned_machine_sends_nothing_and_a_deleted_one_is_gone() {
    let h = Harness::open().await;
    let chat = h.discord("chat").await;
    let window = DigestWindow::closing(chat, at(3_600));
    let member = h.fire(chat, window).await;
    let patch = DestinationPatch {
        class: Some(DestinationClass::Machine),
        ..DestinationPatch::default()
    };
    h.patch(chat, patch).await;
    h.advance_to(at(3_600));
    let closed = close_window(&h.store, &h.due(chat, window), h.clock.now()).await;
    assert_eq!(closed.unwrap(), Closing::Empty);
    assert!(matches!(
        h.status(&member).await,
        DeliveryStatus::Skipped(_)
    ));

    let other = h.discord("other").await;
    let window = DigestWindow::closing(other, at(7_200));
    let member = h.fire(other, window).await;
    h.store
        .delete_destination(h.tenant, other, AuditActor::System, at(3_700))
        .await
        .unwrap();
    h.advance_to(at(7_200));
    let closed = close_window(&h.store, &h.due(other, window), h.clock.now()).await;
    assert_eq!(closed.unwrap(), Closing::Gone);
    assert!(matches!(
        h.status(&member).await,
        DeliveryStatus::Skipped(_)
    ));
}

/// Facts with a connector event's `title`, which a digest line shows.
fn titled(title: &str) -> Map<String, Value> {
    let mut facts = Map::new();
    facts.insert("title".to_owned(), title.into());
    facts
}

/// The closer running on `h`'s store and clock.
struct Running {
    trigger: StopTrigger,
    task: JoinHandle<Result<(), DeliveryFatal>>,
}

impl Running {
    fn start(h: &Harness) -> Self {
        let (trigger, stop) = stop_signal();
        let deps = CloserDeps {
            store: h.store.clone(),
            clock: Arc::new(h.clock.clone()),
            wakes: Wakes {
                commits: h.store.writer().high_water(),
                queue: h.store.queue_changes().subscribe(),
            },
        };
        let task = tokio::spawn(run_closer(deps, stop));
        Self { trigger, task }
    }

    async fn stop(self) {
        self.trigger.stop();
        let ended = tokio::time::timeout(PATIENCE, self.task).await;
        ended.unwrap().unwrap().unwrap();
    }
}

/// Waits for `to` to have rows to send, and returns them.
async fn claimed_soon(h: &Harness, to: DestinationId) -> Vec<ClaimedDelivery> {
    let claimed = tokio::time::timeout(PATIENCE, async {
        loop {
            let claimed = h.claim(to).await;
            if !claimed.is_empty() {
                return claimed;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
    claimed.unwrap()
}

/// Waits until `window` is no longer open.
async fn closed_soon(h: &Harness, window: DigestWindow) {
    let closed = tokio::time::timeout(PATIENCE, async {
        loop {
            let open = h.store.due_digests(at(1_000_000)).await.unwrap();
            if open.iter().all(|due| due.digest != window.id) {
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
    closed.unwrap();
}

#[tokio::test]
async fn the_closer_closes_windows_as_the_clock_reaches_them() {
    let h = Harness::open().await;
    let chat = h.discord("chat").await;
    let window = DigestWindow::closing(chat, at(3_600));
    let member = h.fire(chat, window).await;
    // A window whose only member is muted closes empty and sends nothing.
    let empty = DigestWindow::closing(chat, at(1_800));
    let muted = h.fire(chat, empty).await;
    let mute = MuteBody {
        subject: MuteSubject::Rule(muted.rule),
        target: MuteTarget::Human,
        spare_at: Severity::Critical,
        expires_at: None,
    };
    let (mute, _) = h.store.create_mute(h.tenant, &mute, at(10)).await.unwrap();
    let closer = Running::start(&h);
    h.clock.wait_for_sleepers(1).await;
    assert!(h.claim(chat).await.is_empty());
    h.advance_to(at(1_800));
    closed_soon(&h, empty).await;
    assert_eq!(h.status(&muted).await, DeliveryStatus::Muted(mute));
    assert!(
        h.claim(chat).await.is_empty(),
        "an emptied window sends nothing"
    );
    h.advance_to(at(3_600));
    let claimed = claimed_soon(&h, chat).await;
    assert_eq!(digest_members(&claimed), [member.delivery]);
    closer.stop().await;
}

#[tokio::test]
async fn a_correction_in_the_open_window_replaces_its_alerts_member() {
    let h = Harness::open().await;
    let chat = h.discord("chat").await;
    let window = DigestWindow::closing(chat, at(3_600));
    let rule = RuleId::new(at(1));
    let decision = digested(window, DigestCause::Route);
    let firing = h
        .fire_with(chat, rule, Severity::Warn, titled("deploy"), decision)
        .await;
    let updated = h
        .correct(&firing, 2, TransitionKind::Updated, chat, PENDING)
        .await;
    let retracted = h
        .correct(&firing, 3, TransitionKind::Retracted, chat, PENDING)
        .await;
    let other = h
        .fire_with(chat, rule, Severity::Warn, titled("other"), decision)
        .await;
    assert_eq!(
        h.members(window).await,
        [
            firing.delivery,
            updated.delivery,
            retracted.delivery,
            other.delivery
        ]
    );
    h.advance_to(at(3_600));
    let closed = close_window(&h.store, &h.due(chat, window), h.clock.now()).await;
    assert!(matches!(closed, Ok(Closing::Sent(_))), "{closed:?}");
    let claimed = h.claim(chat).await;
    assert_eq!(
        digest_members(&claimed),
        [retracted.delivery, other.delivery]
    );
    assert_eq!(h.status(&firing).await, DeliveryStatus::Filtered);
    assert_eq!(h.status(&updated).await, DeliveryStatus::Filtered);
    let members: Vec<DigestMember> = claimed
        .iter()
        .flat_map(|row| match &row.content {
            DeliveryContent::Digest { members, .. } => members.clone(),
            DeliveryContent::Transition(_) => Vec::new(),
        })
        .collect();
    let alerts: Vec<HumanAlert<'_>> = members
        .iter()
        .map(|member| HumanAlert {
            transition: &member.transition,
            trigger: TriggerKind::Connector,
            rule_name: "Deploys",
        })
        .collect();
    let max = NonZeroUsize::new(25).unwrap();
    let layout = digest_layout(&alerts, max, None).unwrap();
    assert_eq!(layout.title, "Digest: 2 alerts");
    let lines: Vec<&String> = layout
        .sections
        .iter()
        .flat_map(|section| &section.lines)
        .collect();
    assert_eq!(lines, ["Retracted: Retracted 3", "other"]);

    // A firing and its retraction alone: one alert, the retraction.
    let next = DigestWindow::closing(chat, at(7_200));
    let decision = digested(next, DigestCause::Route);
    let lone = h
        .fire_with(chat, rule, Severity::Warn, titled("lone"), decision)
        .await;
    let gone = h
        .correct(&lone, 2, TransitionKind::Retracted, chat, PENDING)
        .await;
    h.sent(chat, claimed[0].id).await;
    h.advance_to(at(7_200));
    close_window(&h.store, &h.due(chat, next), h.clock.now())
        .await
        .unwrap();
    let claimed = h.claim(chat).await;
    assert_eq!(digest_members(&claimed), [gone.delivery]);
}

#[tokio::test]
async fn quiet_hours_hold_only_the_alerts_below_bypass() {
    let h = Harness::open().await;
    let chat = h.discord("chat").await;
    // Quiet 16:30 to 23:00 UTC with behaviour digest and bypass_at error.
    let nights = h
        .schedule(every_day(
            json!({"start": "16:30", "end": "23:00"}),
            "digest",
        ))
        .await;
    let patch = DestinationPatch {
        quiet_schedule: Some(Some(nights)),
        ..DestinationPatch::default()
    };
    h.patch(chat, patch).await;
    let window = DigestWindow::closing(chat, at(3_600));
    let decision = digested(window, DigestCause::Route);
    let urgent = h
        .fire_with(
            chat,
            RuleId::new(at(1)),
            Severity::Error,
            titled("urgent"),
            decision,
        )
        .await;
    let calm = h
        .fire_with(
            chat,
            RuleId::new(at(2)),
            Severity::Info,
            titled("calm"),
            decision,
        )
        .await;
    // 17:00: the error goes out on time; the info waits for the end of quiet hours.
    h.advance_to(at(3_600));
    let closed = close_window(&h.store, &h.due(chat, window), h.clock.now()).await;
    assert!(matches!(closed, Ok(Closing::Sent(_))), "{closed:?}");
    let claimed = h.claim(chat).await;
    assert_eq!(digest_members(&claimed), [urgent.delivery]);
    h.sent(chat, claimed[0].id).await;
    let next = DigestWindow::aligned(chat, Duration::from_secs(3_600), at(3_600));
    assert_eq!(h.members(next).await, [calm.delivery]);
    h.advance_to(next.closes_at);
    let held = close_window(&h.store, &h.due(chat, next), h.clock.now()).await;
    assert_eq!(held.unwrap(), Closing::Deferred(at(7 * 3_600)));
    assert!(h.claim(chat).await.is_empty());
    // 23:00: quiet hours end and the info goes out.
    h.advance_to(at(7 * 3_600));
    let closed = close_window(&h.store, &h.due(chat, next), h.clock.now()).await;
    assert!(matches!(closed, Ok(Closing::Sent(_))), "{closed:?}");
    assert_eq!(digest_members(&h.claim(chat).await), [calm.delivery]);
}

#[tokio::test]
async fn a_held_window_goes_out_when_its_quiet_hours_are_shortened() {
    let h = Harness::open().await;
    let chat = h.discord("chat").await;
    let nights = h
        .schedule(every_day(
            json!({"start": "16:30", "end": "23:00"}),
            "digest",
        ))
        .await;
    let patch = DestinationPatch {
        quiet_schedule: Some(Some(nights)),
        ..DestinationPatch::default()
    };
    h.patch(chat, patch).await;
    let window = DigestWindow::closing(chat, at(3_600));
    let member = h.fire(chat, window).await;
    let closer = Running::start(&h);
    h.clock.wait_for_sleepers(1).await;
    h.advance_to(at(3_600));
    h.clock.wait_for_sleepers(1).await;
    assert!(h.claim(chat).await.is_empty(), "held by quiet hours");
    // Quiet hours now end at 18:00 instead of 23:00.
    let shorter = NewSchedule {
        name: "Nights".parse().unwrap(),
        schedule: serde_json::from_value(every_day(
            json!({"start": "16:30", "end": "18:00"}),
            "digest",
        ))
        .unwrap(),
    };
    h.store
        .update_schedule(h.tenant, nights, &shorter, at(3_700))
        .await
        .unwrap();
    h.advance_to(at(7_200));
    let claimed = claimed_soon(&h, chat).await;
    assert_eq!(digest_members(&claimed), [member.delivery]);
    assert_eq!(h.clock.now(), at(7_200), "sent at the new end, not 23:00");
    closer.stop().await;
}

/// The harness's store, committing one prepared item right before the first close: what a
/// commit landing between the closer's read and its close looks like.
struct Interleaved<'a> {
    inner: &'a SqliteStore,
    before_close: Mutex<Option<BatchItem>>,
}

impl closer::DigestStore for Interleaved<'_> {
    fn due_digests(
        &self,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<Vec<DueDigest>>> + Send {
        closer::DigestStore::due_digests(self.inner, now)
    }

    fn digest_members(
        &self,
        tenant: TenantId,
        digest: DigestId,
    ) -> impl Future<Output = StoreResult<Vec<DigestMember>>> + Send {
        closer::DigestStore::digest_members(self.inner, tenant, digest)
    }

    fn close_digest(
        &self,
        tenant: TenantId,
        digest: DigestId,
        decision: &DigestClose,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<Option<DeliveryId>>> + Send {
        let item = self.before_close.lock().unwrap().take();
        async move {
            if let Some(item) = item {
                let batch = Batch {
                    items: vec![item],
                    lane: BatchLane::Facts,
                };
                self.inner.commit_batch(batch).await.unwrap();
            }
            closer::DigestStore::close_digest(self.inner, tenant, digest, decision, now).await
        }
    }

    fn destination(
        &self,
        tenant: TenantId,
        id: DestinationId,
    ) -> impl Future<Output = StoreResult<Option<StoredDestination>>> + Send {
        closer::DigestStore::destination(self.inner, tenant, id)
    }

    fn mutes(
        &self,
        tenant: TenantId,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<Vec<StoredMute>>> + Send {
        closer::DigestStore::mutes(self.inner, tenant, now)
    }

    fn tenant_settings(
        &self,
        tenant: TenantId,
    ) -> impl Future<Output = StoreResult<TenantSettings>> + Send {
        closer::DigestStore::tenant_settings(self.inner, tenant)
    }

    fn schedule(
        &self,
        tenant: TenantId,
        id: ScheduleId,
    ) -> impl Future<Output = StoreResult<Option<StoredSchedule>>> + Send {
        closer::DigestStore::schedule(self.inner, tenant, id)
    }

    fn rule_version(
        &self,
        tenant: TenantId,
        rule: RuleId,
        version: RuleVersion,
    ) -> impl Future<Output = StoreResult<Option<StoredRuleVersion>>> + Send {
        closer::DigestStore::rule_version(self.inner, tenant, rule, version)
    }
}

#[tokio::test]
async fn a_close_refused_by_a_late_correction_reads_again_and_sends_the_correction() {
    let h = Harness::open().await;
    let chat = h.discord("chat").await;
    let window = DigestWindow::closing(chat, at(3_600));
    let firing = h.fire(chat, window).await;
    h.advance_to(at(3_600));
    let (retracted, item) = h
        .correction(&firing, 2, TransitionKind::Retracted, chat, PENDING)
        .await;
    let store = Interleaved {
        inner: &h.store,
        before_close: Mutex::new(Some(item)),
    };
    let closed = close_window(&store, &h.due(chat, window), h.clock.now()).await;
    assert!(matches!(closed, Ok(Closing::Sent(_))), "{closed:?}");
    assert!(
        store.before_close.lock().unwrap().is_none(),
        "the retraction landed mid-close"
    );
    assert_eq!(digest_members(&h.claim(chat).await), [retracted.delivery]);
    assert_eq!(h.status(&firing).await, DeliveryStatus::Filtered);
}
