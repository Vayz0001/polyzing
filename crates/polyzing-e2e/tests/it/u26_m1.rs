//! U26: milestone 1 acceptance in-process through `run_with` and `ManualClock`: one POST reaches
//! both fakes, the stream and the inbox; duplicates and conflicts send nothing; severity tiers and
//! mentions; a rule without routes; a `human` mute; quiet `skip`; the flood guard; a Discord 401;
//! and a saved rule change. The digest at the end of quiet hours is U23's scenario
//! (`u23_quiet`); kill -9 and restart run on the real binary (`polyzing`'s `u26_m1`).

#![cfg(test)]

use std::sync::Arc;
use std::time::Duration;

use polyzing_app::config::core::{BIND, DATA_DIR};
use polyzing_app::config::discord::PROXY as DISCORD_PROXY;
use polyzing_app::config::webhooks::ALLOWED_CIDRS;
use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::time::parse_rfc3339;
use polyzing_e2e::app::{Auth, Client, InProcess, Method, Session};
use polyzing_e2e::quiet::{every_day, expect};
use polyzing_e2e::scenario::{
    PASSWORD, ROLE, Setup, configure, deliveries, discord_url, get, ingest, ingested, payment,
    settled, status_of, tiered_rule, transition_with, wait_for,
};
use polyzing_engine::system::SYSTEM_NOTICE_POLL;
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::fake_discord::{self, FakeDiscord};
use polyzing_testkit::fake_webhook::{self, FakeWebhook, Verdict};
use polyzing_testkit::sse_client::SseClient;
use polyzing_testkit::tempdir::TempDir;
use polyzing_web::api::reader::WAKE_INTERVAL;
use serde_json::{Value, json};
use tokio::time::timeout;

/// The longest a delivery, frame or page that must come may take, in real time.
const PATIENCE: Duration = Duration::from_secs(30);

/// How long a test watches, in real time, for a delivery that must not come.
const QUIET: Duration = Duration::from_secs(2);

/// How long, in real time, a wait that moves the app's clock waits between moves.
const NUDGE: Duration = Duration::from_millis(250);

const DISCORD_WEBHOOK: u64 = 1_200_000_000_000_000_026;
const DISCORD_TOKEN: &str = "m1-token_0123456789";

/// Monday 2026-01-05 at noon UTC.
const NOON: &str = "2026-01-05T12:00:00Z";

fn at(text: &str) -> UtcMillis {
    parse_rfc3339(text).unwrap()
}

/// A Discord webhook, a signed webhook receiver and a data directory, on one manual clock.
struct World {
    dir: TempDir,
    clock: ManualClock,
    discord: FakeDiscord,
    hook: FakeWebhook,
}

impl World {
    async fn new(start: &str) -> Self {
        let clock = ManualClock::new(at(start));
        let discord = FakeDiscord::spawn().await.unwrap();
        discord.add_webhook(DISCORD_WEBHOOK, DISCORD_TOKEN);
        let hook = FakeWebhook::spawn(Arc::new(clock.clone())).await.unwrap();
        Self {
            dir: TempDir::new().unwrap(),
            clock,
            discord,
            hook,
        }
    }

    async fn start(&self) -> InProcess {
        let data = self.dir.path().join("data");
        let env = vec![
            (DATA_DIR, data.to_str().unwrap().to_owned()),
            (BIND, "127.0.0.1:0".to_owned()),
            (ALLOWED_CIDRS, "127.0.0.1/32".to_owned()),
            (DISCORD_PROXY, self.discord.origin()),
        ];
        InProcess::start(env, Arc::new(self.clock.clone()))
            .await
            .unwrap()
    }

    fn advance_to(&self, to: &str) {
        let to = at(to);
        self.clock
            .advance(to.saturating_duration_since(self.clock.now()));
    }

    /// First boot: setup, login and [`configure`].
    async fn set_up(&self, app: &InProcess) -> (Client, Session, Setup) {
        let token_file = self.dir.path().join("data").join("setup-token");
        let token = std::fs::read_to_string(token_file).unwrap();
        let client = Client::new(app.addr()).unwrap();
        client.setup(token.trim_end(), PASSWORD).await.unwrap();
        let session = client.login(PASSWORD).await.unwrap();
        let setup = configure(
            &client,
            &session,
            &self.hook.url("/hook"),
            &discord_url(DISCORD_WEBHOOK, DISCORD_TOKEN),
        )
        .await
        .unwrap();
        self.hook.trust(&setup.secret).unwrap();
        (client, session, setup)
    }

    /// The webhook's requests after waiting for `count`, each verified, as JSON.
    async fn hooked(&self, count: usize) -> Vec<Value> {
        let got = timeout(PATIENCE, self.hook.wait_for(count))
            .await
            .unwrap_or_else(|_| self.hook.received());
        assert_eq!(got.len(), count, "the webhook got {} requests", got.len());
        assert!(
            got.iter()
                .all(|request| request.verdict == Verdict::Verified)
        );
        got.iter().map(hook_body).collect()
    }

    /// Asserts that the webhook has exactly `count` requests and gets no more for a while.
    async fn hook_stays_at(&self, count: usize) {
        assert!(
            timeout(QUIET, self.hook.wait_for(count + 1)).await.is_err(),
            "the webhook got more than {count} requests"
        );
        assert_eq!(self.hook.received().len(), count);
    }

    /// The Discord messages after waiting for `count`, as JSON.
    async fn chat(&self, count: usize) -> Vec<Value> {
        let got = timeout(PATIENCE, self.discord.wait_for(count))
            .await
            .unwrap_or_else(|_| self.discord.received());
        assert_eq!(got.len(), count, "Discord got {got:?}");
        got.iter().map(fake_discord::Received::json).collect()
    }

    /// The payload of `stream`'s next `alert` frame, keepalives skipped. A stream reads at most
    /// once per [`WAKE_INTERVAL`] of the app's clock, so the clock moves on by that while it waits.
    async fn next_alert(&self, stream: &mut SseClient) -> Value {
        let mut found = None;
        for _ in 0..PATIENCE.as_millis() / NUDGE.as_millis() {
            let Ok(frame) = timeout(NUDGE, stream.next_frame()).await else {
                self.clock.advance(WAKE_INTERVAL);
                continue;
            };
            let frame = frame.unwrap().expect("the stream ended");
            if frame.event.as_deref() == Some("alert") {
                found = frame.data;
                break;
            }
        }
        serde_json::from_str(&found.expect("no alert frame in time")).unwrap()
    }

    /// Waits for the webhook to have `count` requests while the app's clock moves on by `step`
    /// every [`NUDGE`], for work the app does on a timer, and returns them as JSON.
    async fn hooked_advancing(&self, count: usize, step: Duration) -> Vec<Value> {
        for _ in 0..PATIENCE.as_millis() / NUDGE.as_millis() {
            if timeout(NUDGE, self.hook.wait_for(count)).await.is_ok() {
                break;
            }
            self.clock.advance(step);
        }
        self.hooked(count).await
    }

    /// Asserts that Discord has exactly `count` messages and gets no more for a while.
    async fn chat_stays_at(&self, count: usize) {
        assert!(
            timeout(QUIET, self.discord.wait_for(count + 1))
                .await
                .is_err(),
            "Discord got more than {count} messages: {:?}",
            self.discord.received()
        );
        assert_eq!(self.discord.received().len(), count);
    }
}

fn hook_body(request: &fake_webhook::Received) -> Value {
    serde_json::from_slice(&request.body).unwrap()
}

fn string(value: &Value, field: &str) -> String {
    assert!(value[field].is_string(), "no {field} in {value}");
    value[field].as_str().unwrap().to_owned()
}

/// A client with no pooled connection, for after the clock moved past the app's idle limit.
fn fresh(app: &InProcess) -> Client {
    Client::new(app.addr()).unwrap()
}

/// Opens `/v1/stream?topics=alerts` with `setup`'s reader key.
async fn stream(app: &InProcess, setup: &Setup) -> SseClient {
    let bearer = format!("Bearer {}", setup.reader);
    let stream = SseClient::connect(
        app.addr(),
        "/v1/stream?topics=alerts",
        &[("Authorization", &bearer)],
    )
    .await
    .unwrap();
    assert_eq!(stream.status(), 200);
    stream
}

/// The inbox page.
async fn inbox(client: &Client, session: &Session) -> String {
    get(client, "/", Auth::Session(session))
        .await
        .unwrap()
        .text()
}

/// Whether the inbox page links `alert`.
fn lists(page: &str, alert: &str) -> bool {
    page.contains(&format!("href=\"/alerts/{alert}\""))
}

/// The role mentions a Discord message pings.
fn pinged(message: &Value) -> Vec<Value> {
    message["allowed_mentions"]["roles"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread")]
async fn one_post_reaches_both_fakes_the_stream_and_the_inbox_and_a_duplicate_sends_nothing() {
    let world = World::new(NOON).await;
    let app = world.start().await;
    let (client, session, setup) = world.set_up(&app).await;
    let mut stream = stream(&app, &setup).await;

    let created = ingested(&client, &setup.key, &payment("pay-1", "250"), 201)
        .await
        .unwrap();
    assert_eq!(created["status"], "created");
    let hooks = world.hooked(1).await;
    let fired = &hooks[0];
    assert_eq!(fired["type"], "alert.fired");
    assert_eq!(fired["rule"]["id"], setup.rule.as_str());
    assert_eq!(fired["facts"]["title"], "pay-1", "{fired:#}");
    let alert = string(fired, "alert_id");
    let chat = world.chat(1).await;
    assert!(chat[0].to_string().contains("pay-1"), "{:#}", chat[0]);
    let framed = world.next_alert(&mut stream).await;
    assert_eq!(framed["alert_id"], alert.as_str(), "{framed:#}");
    assert_eq!(framed["type"], "alert.fired");
    assert!(lists(&inbox(&client, &session).await, &alert));
    let rows = settled(&client, setup.reading(), &alert, 2, PATIENCE)
        .await
        .unwrap();
    assert_eq!(status_of(&rows, &setup.hook), Some("sent"), "{rows:?}");
    assert_eq!(status_of(&rows, &setup.chat), Some("sent"), "{rows:?}");
    assert!(rows.iter().all(|row| row["attempts"] == 1), "{rows:?}");

    // The same event again is a duplicate; the same key with another body is a conflict.
    let duplicate = ingested(&client, &setup.key, &payment("pay-1", "250"), 200)
        .await
        .unwrap();
    assert_eq!(duplicate["status"], "duplicate");
    assert_eq!(duplicate["id"], created["id"]);
    let conflict = ingest(&client, &setup.key, &payment("pay-1", "999"))
        .await
        .unwrap();
    assert_eq!(conflict.status, 409, "{}", conflict.text());
    // One key with two bodies in one batch: the first is created, the second conflicts.
    let batch = json!({"events": [payment("pay-2", "10"), payment("pay-2", "20")]});
    let results = ingested(&client, &setup.key, &batch, 200).await.unwrap();
    let statuses: Vec<&Value> = results["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|result| &result["status"])
        .collect();
    assert_eq!(
        statuses,
        [&json!("created"), &json!("conflict")],
        "{results:#}"
    );

    let hooks = world.hooked(2).await;
    assert_eq!(hooks[1]["facts"]["title"], "pay-2");
    // The first body's amount, as the payload's money format writes it.
    assert_eq!(
        hooks[1]["facts"]["amounts"]["usd"], "10.000000",
        "{:#}",
        hooks[1]
    );
    world.hook_stays_at(2).await;
    world.chat(2).await;
    world.chat_stays_at(2).await;
    let rows = deliveries(&client, setup.reading(), &alert).await.unwrap();
    assert!(rows.iter().all(|row| row["attempts"] == 1), "{rows:?}");
    drop(stream);
    app.stop().await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn severity_tiers_pick_the_level_and_only_critical_mentions_the_role() {
    let world = World::new(NOON).await;
    let app = world.start().await;
    let (client, _, setup) = world.set_up(&app).await;
    let cases = [
        ("pay-small", "250", "warn"),
        ("pay-large", "50000", "error"),
        ("pay-huge", "2000000", "critical"),
    ];
    for (key, usd, _) in cases {
        ingested(&client, &setup.key, &payment(key, usd), 201)
            .await
            .unwrap();
    }
    // Both receivers take several requests at once, so each case finds its own by its title.
    let hooks = world.hooked(cases.len()).await;
    let chat = world.chat(cases.len()).await;
    for (key, _, severity) in cases {
        let titled: Vec<&Value> = hooks
            .iter()
            .filter(|hook| hook["facts"]["title"] == key)
            .collect();
        assert_eq!(titled.len(), 1, "{key}: {hooks:#?}");
        assert_eq!(titled[0]["severity"], severity, "{key}: {:#}", titled[0]);
        let messages: Vec<&Value> = chat
            .iter()
            .filter(|message| message.to_string().contains(key))
            .collect();
        assert_eq!(messages.len(), 1, "{key}: {chat:#?}");
        let message = messages[0];
        let content = message["content"].as_str().unwrap_or_default();
        if severity == "critical" {
            assert!(content.contains(&format!("<@&{ROLE}>")), "{message:#}");
            assert_eq!(pinged(message), [json!(ROLE)], "{message:#}");
        } else {
            assert!(!content.contains("<@"), "{key}: {message:#}");
            assert!(pinged(message).is_empty(), "{key}: {message:#}");
        }
    }
    app.stop().await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rule_without_routes_fires_into_the_inbox_and_the_stream_only() {
    let world = World::new(NOON).await;
    let app = world.start().await;
    let (client, session, setup) = world.set_up(&app).await;
    let mut rule = tiered_rule("Audit", &setup.source, &json!([]));
    rule["trigger"]["event_kinds"] = json!(["audit.*"]);
    let rule = expect(&client, &session, (Method::POST, "/v1/rules"), &rule, 201)
        .await
        .unwrap();
    assert_eq!(rule["rule"]["routes"], json!([]), "{rule:#}");
    let mut stream = stream(&app, &setup).await;

    let event = json!({"kind": "audit.login", "title": "audit-1", "dedup_key": "audit-1"});
    ingested(&client, &setup.key, &event, 201).await.unwrap();
    let framed = world.next_alert(&mut stream).await;
    assert_eq!(framed["rule"]["id"], rule["id"], "{framed:#}");
    assert_eq!(framed["facts"]["title"], "audit-1");
    let alert = string(&framed, "alert_id");
    assert!(lists(&inbox(&client, &session).await, &alert));
    assert_eq!(
        deliveries(&client, setup.reading(), &alert).await.unwrap(),
        Vec::<Value>::new()
    );
    world.hook_stays_at(0).await;
    world.chat_stays_at(0).await;
    drop(stream);
    app.stop().await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_human_mute_keeps_the_webhook_mutes_discord_and_spares_critical() {
    let world = World::new(NOON).await;
    let app = world.start().await;
    let (client, session, setup) = world.set_up(&app).await;
    let mute = json!({"subject": {"rule": setup.rule}, "target": "human"});
    let mute = expect(&client, &session, (Method::POST, "/v1/mutes"), &mute, 201)
        .await
        .unwrap();
    assert_eq!(mute["spare_at"], "critical", "{mute:#}");

    ingested(&client, &setup.key, &payment("pay-1", "250"), 201)
        .await
        .unwrap();
    let hooks = world.hooked(1).await;
    let alert = string(&hooks[0], "alert_id");
    let rows = settled(&client, setup.reading(), &alert, 2, PATIENCE)
        .await
        .unwrap();
    assert_eq!(status_of(&rows, &setup.hook), Some("sent"), "{rows:?}");
    assert_eq!(status_of(&rows, &setup.chat), Some("muted"), "{rows:?}");
    let muted = rows
        .iter()
        .find(|row| row["destination_id"] == setup.chat.as_str());
    assert_eq!(muted.unwrap()["reason"], mute["id"], "{rows:?}");
    world.chat_stays_at(0).await;

    // A critical alert is at the mute's spare_at, so it still reaches Discord.
    ingested(&client, &setup.key, &payment("pay-big", "2000000"), 201)
        .await
        .unwrap();
    let hooks = world.hooked(2).await;
    assert_eq!(hooks[1]["severity"], "critical");
    let chat = world.chat(1).await;
    assert!(chat[0].to_string().contains("pay-big"), "{:#}", chat[0]);
    let alert = string(&hooks[1], "alert_id");
    let rows = settled(&client, setup.reading(), &alert, 2, PATIENCE)
        .await
        .unwrap();
    assert!(rows.iter().all(|row| row["status"] == "sent"), "{rows:?}");
    world.chat_stays_at(1).await;
    app.stop().await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn quiet_skip_overnight_drops_discord_but_the_inbox_still_lists_the_alert() {
    let world = World::new("2026-01-05T21:00:00Z").await;
    let app = world.start().await;
    let (client, session, setup) = world.set_up(&app).await;
    let schedule = every_day("Nights", "22:00", "07:00", "skip");
    let schedule = expect(
        &client,
        &session,
        (Method::POST, "/v1/schedules"),
        &schedule,
        201,
    )
    .await
    .unwrap();
    let default = json!({"default_quiet_schedule": schedule["id"]});
    expect(
        &client,
        &session,
        (Method::PATCH, "/v1/tenant"),
        &default,
        200,
    )
    .await
    .unwrap();

    world.advance_to("2026-01-05T23:00:00Z");
    let client = fresh(&app);
    ingested(&client, &setup.key, &payment("night-1", "250"), 201)
        .await
        .unwrap();
    let hooks = world.hooked(1).await;
    let alert = string(&hooks[0], "alert_id");
    let rows = settled(&client, setup.reading(), &alert, 2, PATIENCE)
        .await
        .unwrap();
    assert_eq!(status_of(&rows, &setup.hook), Some("sent"), "{rows:?}");
    assert_eq!(
        status_of(&rows, &setup.chat),
        Some("quiet_skipped"),
        "{rows:?}"
    );
    let session = client.login(PASSWORD).await.unwrap();
    assert!(lists(&inbox(&client, &session).await, &alert));
    world.chat_stays_at(0).await;

    // Skipped is dropped: no digest when quiet hours end.
    world.advance_to("2026-01-06T07:00:00Z");
    world.chat_stays_at(0).await;
    app.stop().await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_flood_guard_digests_discord_while_the_webhook_keeps_delivering() {
    let world = World::new(NOON).await;
    let app = world.start().await;
    let (client, session, setup) = world.set_up(&app).await;
    // 22 alerts within a minute: the first 20 go to Discord at once, then the guard trips.
    let titles: Vec<String> = (1..=22).map(|n| format!("burst-{n:02}")).collect();
    for title in &titles {
        ingested(&client, &setup.key, &payment(title, "250"), 201)
            .await
            .unwrap();
    }
    let hooks = world.hooked(titles.len()).await;
    world.chat(20).await;
    world.chat_stays_at(20).await;
    // Ingest commits one event at a time, so the last two titles are the ones over the limit;
    // the webhook sends up to 4 at once, so its arrival order says nothing.
    let flooded: Vec<&Value> = hooks
        .iter()
        .filter(|hook| {
            titles[20..]
                .iter()
                .any(|title| hook["facts"]["title"] == title.as_str())
        })
        .collect();
    assert_eq!(flooded.len(), 2, "{hooks:?}");
    for hook in flooded {
        let alert = string(hook, "alert_id");
        let rows = settled(&client, setup.reading(), &alert, 2, PATIENCE)
            .await
            .unwrap();
        assert_eq!(status_of(&rows, &setup.hook), Some("sent"), "{rows:?}");
        assert_eq!(status_of(&rows, &setup.chat), Some("digested"), "{rows:?}");
        let digested = rows
            .iter()
            .find(|row| row["destination_id"] == setup.chat.as_str());
        assert_eq!(digested.unwrap()["reason"], "flood", "{rows:?}");
    }
    let trip = transition_with(&client, setup.reading(), ("kind", "system.flood"), PATIENCE)
        .await
        .unwrap();
    let trip = string(&trip, "alert_id");
    let page = inbox(&client, &session).await;
    assert!(page.contains("system-banner"), "{page}");
    assert!(lists(&page, &trip), "{page}");

    // The webhook is exempt: an alert during the hold still goes out at once.
    world.advance_to("2026-01-05T12:05:00Z");
    let client = fresh(&app);
    ingested(&client, &setup.key, &payment("held", "250"), 201)
        .await
        .unwrap();
    world.hooked(titles.len() + 1).await;
    world.chat_stays_at(20).await;

    // The flood window closes after 10 minutes with one digest of the held alerts.
    world.advance_to("2026-01-05T12:10:00Z");
    let chat = world.chat(21).await;
    let digest = &chat[20];
    assert_eq!(
        digest["embeds"][0]["title"], "Digest: 3 alerts",
        "{digest:#}"
    );
    world.chat_stays_at(21).await;
    app.stop().await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_discord_401_disables_it_with_a_banner_and_a_message_to_the_ops_destination() {
    let world = World::new(NOON).await;
    let app = world.start().await;
    let (client, session, setup) = world.set_up(&app).await;
    let ops = json!({"ops_destination": setup.hook});
    expect(&client, &session, (Method::PATCH, "/v1/tenant"), &ops, 200)
        .await
        .unwrap();
    world.discord.reply([fake_discord::Reply::status(401)]);

    ingested(&client, &setup.key, &payment("pay-1", "250"), 201)
        .await
        .unwrap();
    world.chat(1).await;
    let hooks = world.hooked(1).await;
    let alert = string(&hooks[0], "alert_id");
    assert_eq!(hooks[0]["facts"]["title"], "pay-1");
    let rows = settled(&client, setup.reading(), &alert, 2, PATIENCE)
        .await
        .unwrap();
    assert_eq!(status_of(&rows, &setup.chat), Some("failed"), "{rows:?}");
    // The engine raises the disable's durable notice on its next look for due notices.
    let hooks = world.hooked_advancing(2, SYSTEM_NOTICE_POLL).await;
    let notice = &hooks[1];
    assert_eq!(
        notice["facts"]["kind"], "system.destination_disabled",
        "{notice:#}"
    );
    // The clock moved on in steps past the app's idle limit for pooled connections.
    let client = fresh(&app);
    let session = client.login(PASSWORD).await.unwrap();
    let path = format!("/v1/destinations/{}", setup.chat);
    let chat = get(&client, &path, Auth::Session(&session))
        .await
        .unwrap()
        .json();
    assert_eq!(chat["status"], "disabled", "{chat:#}");
    let page = inbox(&client, &session).await;
    assert!(page.contains("system-banner"), "{page}");
    assert!(lists(&page, &string(notice, "alert_id")), "{page}");

    // The disabled destination is skipped from then on.
    ingested(&client, &setup.key, &payment("pay-2", "250"), 201)
        .await
        .unwrap();
    let hooks = world.hooked(3).await;
    let alert = string(&hooks[2], "alert_id");
    let rows = settled(&client, setup.reading(), &alert, 2, PATIENCE)
        .await
        .unwrap();
    assert_eq!(status_of(&rows, &setup.chat), Some("skipped"), "{rows:?}");
    world.chat_stays_at(1).await;
    app.stop().await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_saved_rule_change_applies_to_the_next_event() {
    let world = World::new(NOON).await;
    let app = world.start().await;
    let (client, session, setup) = world.set_up(&app).await;
    ingested(&client, &setup.key, &payment("before", "250"), 201)
        .await
        .unwrap();
    let hooks = world.hooked(1).await;
    assert_eq!(hooks[0]["severity"], "warn");
    assert_eq!(hooks[0]["rule"]["version"], 1);
    world.chat(1).await;

    // Version 2: error by default, and the webhook only.
    let mut rule = tiered_rule(
        "Payments",
        &setup.source,
        &json!([{"destination": setup.hook}]),
    );
    rule["severity"]["default"] = json!("error");
    let path = format!("/v1/rules/{}", setup.rule);
    let saved = expect(&client, &session, (Method::PUT, &path), &rule, 200)
        .await
        .unwrap();
    assert_eq!(saved["version"], 2, "{saved:#}");
    assert_eq!(saved["activation"], "active", "{saved:#}");

    ingested(&client, &setup.key, &payment("after", "250"), 201)
        .await
        .unwrap();
    let hooks = world.hooked(2).await;
    assert_eq!(hooks[1]["facts"]["title"], "after");
    assert_eq!(hooks[1]["severity"], "error", "{:#}", hooks[1]);
    assert_eq!(hooks[1]["rule"]["version"], 2);
    let alert = string(&hooks[1], "alert_id");
    let rows = wait_for(PATIENCE, "one sent row", async || {
        let rows = deliveries(&client, setup.reading(), &alert).await?;
        Ok(if status_of(&rows, &setup.hook) == Some("sent") {
            Ok(rows)
        } else {
            Err(format!("{rows:?}"))
        })
    })
    .await
    .unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    world.chat_stays_at(1).await;
    app.stop().await.unwrap().unwrap();
}
