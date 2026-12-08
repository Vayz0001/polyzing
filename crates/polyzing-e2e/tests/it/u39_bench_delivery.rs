//! U39: COMMIT to send start for Discord and webhooks. #[ignore] benchmarks.
//!
//! An app runs in-process through `run_with` on the host clock, with the M1 scenario's tiered rule
//! routed to a signed webhook and a Discord webhook, both fakes on loopback that answer at once.
//! A second rule routes the same events to three more Discord webhooks. Events are posted one
//! every [`PACE`], so no send waits on Discord's rate limit (the budget excludes those waits) and
//! no Discord destination trips the flood guard. For each delivery row the
//! latency is `last_attempt_at - created_at`: `created_at` is the batch time the engine stamps
//! just before COMMIT, so the commit itself is counted, and `last_attempt_at` is written by
//! `mark_sent` just before the request goes out. Both are read from the API, in whole
//! milliseconds. A row sent more than once is left out and counted.
//!
//! [`World`] and [`percentile`] are shared with `u39_bench_ingest`. Run with `cargo test
//! --release -p polyzing-e2e --test it u39_bench -- --ignored --nocapture --test-threads=1`.

#![cfg(test)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use polyzing_app::config::core::{BIND, DATA_DIR, DATABASE_FILE};
use polyzing_app::config::discord::PROXY as DISCORD_PROXY;
use polyzing_app::config::webhooks::ALLOWED_CIDRS;
use polyzing_core::clock::{Clock, SystemClock};
use polyzing_core::time::parse_rfc3339;
use polyzing_e2e::app::{Client, InProcess, Method, Session};
use polyzing_e2e::quiet::expect;
use polyzing_e2e::scenario::{
    PASSWORD, Setup, configure, deliveries, discord_url, ingested, payment, settled, tiered_rule,
    transitions,
};
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_testkit::fake_discord::FakeDiscord;
use polyzing_testkit::fake_webhook::FakeWebhook;
use polyzing_testkit::tempdir::TempDir;
use serde_json::{Value, json};
use tokio::time::timeout;

/// The longest a delivery or page that must come may take, in real time.
pub(crate) const PATIENCE: Duration = Duration::from_secs(120);
/// Events posted.
const EVENTS: usize = 50;
/// The time between two posts: 17 a minute, under the flood guard's 20 immediate deliveries a
/// minute per Human destination (A §6.5) and Discord's 5 requests per 2 s per webhook.
const PACE: Duration = Duration::from_millis(3_500);
/// Discord webhooks beside the scenario's, each routed by a second rule, so every event gives
/// four Discord samples and one webhook sample.
const MORE_DISCORD: [u64; 3] = [
    1_200_000_000_000_000_040,
    1_200_000_000_000_000_041,
    1_200_000_000_000_000_042,
];
/// The budgets (A §19), at p95.
const DISCORD_P95: Duration = Duration::from_millis(250);
const WEBHOOK_P95: Duration = Duration::from_millis(300);

const DISCORD_WEBHOOK: u64 = 1_200_000_000_000_000_039;
const DISCORD_TOKEN: &str = "u39-token_0123456789";

/// The value at `per_mille` thousandths of `sorted` (nearest rank), or zero when it is empty.
pub(crate) fn percentile(sorted: &[Duration], per_mille: usize) -> Duration {
    let Some(last) = sorted.len().checked_sub(1) else {
        return Duration::ZERO;
    };
    sorted[((last * per_mille + 500) / 1_000).min(last)]
}

/// A Discord webhook, a signed webhook receiver and a data directory, on the host clock.
pub(crate) struct World {
    dir: TempDir,
    pub(crate) discord: FakeDiscord,
    pub(crate) hook: FakeWebhook,
}

impl World {
    pub(crate) async fn new() -> Self {
        let discord = FakeDiscord::spawn().await.unwrap();
        for id in std::iter::once(DISCORD_WEBHOOK).chain(MORE_DISCORD) {
            discord.add_webhook(id, DISCORD_TOKEN);
        }
        let hook = FakeWebhook::spawn(Arc::new(SystemClock)).await.unwrap();
        Self {
            dir: TempDir::new().unwrap(),
            discord,
            hook,
        }
    }

    fn data(&self) -> PathBuf {
        self.dir.path().join("data")
    }

    /// Starts the app on the data directory with `extra` settings beside the fakes'.
    pub(crate) async fn start(&self, extra: &[(&str, &str)]) -> InProcess {
        let mut env = vec![
            (
                DATA_DIR.to_owned(),
                self.data().to_str().unwrap().to_owned(),
            ),
            (BIND.to_owned(), "127.0.0.1:0".to_owned()),
            (ALLOWED_CIDRS.to_owned(), "127.0.0.1/32".to_owned()),
            (DISCORD_PROXY.to_owned(), self.discord.origin()),
        ];
        env.extend(
            extra
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
        );
        InProcess::start(env, Arc::new(SystemClock)).await.unwrap()
    }

    /// First boot: setup, login and `configure`.
    pub(crate) async fn set_up(&self, app: &InProcess) -> (Client, Session, Setup) {
        let token = std::fs::read_to_string(self.data().join("setup-token")).unwrap();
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

    /// The bytes of the WAL beside the database, if any.
    pub(crate) fn wal_bytes(&self) -> u64 {
        let wal = self.data().join(format!("{DATABASE_FILE}-wal"));
        std::fs::metadata(wal).map_or(0, |meta| meta.len())
    }

    /// The bytes of the database file once its WAL is checkpointed into it, for a stopped app:
    /// the store is opened, checkpointed and closed again.
    pub(crate) async fn checkpointed_database_bytes(&self) -> u64 {
        let path = self.data().join(DATABASE_FILE);
        let store = SqliteStore::open(&path, Arc::new(SystemClock))
            .await
            .unwrap();
        store.maintenance().checkpoint().await.unwrap();
        store.close().await.unwrap();
        std::fs::metadata(&path).unwrap().len()
    }
}

/// The time from a delivery row's `created_at` to its `last_attempt_at`.
fn latency(row: &Value) -> Duration {
    let at = |field: &str| parse_rfc3339(row[field].as_str().unwrap()).unwrap();
    at("last_attempt_at").saturating_duration_since(at("created_at"))
}

fn report(name: &str, times: &mut [Duration], budget: Duration) {
    times.sort_unstable();
    println!(
        "commit_to_send {name}: {} rows, p50 {:?}, p95 {:?}, p99 {:?}, max {:?} (budget p95 {budget:?})",
        times.len(),
        percentile(times, 500),
        percentile(times, 950),
        percentile(times, 990),
        times.last().copied().unwrap_or_default(),
    );
}

/// Adds the Discord webhooks of [`MORE_DISCORD`] and a rule routing `setup`'s source to them.
async fn fan_out(client: &Client, session: &Session, setup: &Setup) {
    let mut routes = Vec::new();
    for (n, id) in MORE_DISCORD.into_iter().enumerate() {
        let body = json!({
            "kind": "discord_webhook",
            "name": format!("Chat {n}"),
            "config": {"url": discord_url(id, DISCORD_TOKEN)},
        });
        let created = expect(
            client,
            session,
            (Method::POST, "/v1/destinations"),
            &body,
            201,
        )
        .await
        .unwrap();
        routes.push(json!({"destination": created["id"]}));
    }
    let rule = tiered_rule("Fan-out", &setup.source, &Value::Array(routes));
    expect(client, session, (Method::POST, "/v1/rules"), &rule, 201)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark: about three minutes of real time; run in release with --ignored --nocapture"]
async fn commit_to_send_start_for_discord_and_webhooks() {
    let world = World::new().await;
    let app = world.start(&[]).await;
    let (client, session, setup) = world.set_up(&app).await;
    fan_out(&client, &session, &setup).await;

    for n in 0..EVENTS {
        ingested(
            &client,
            &setup.key,
            &payment(&format!("lat-{n}"), "250"),
            201,
        )
        .await
        .unwrap();
        SystemClock.sleep(PACE).await;
    }
    let chats = EVENTS * (1 + MORE_DISCORD.len());
    let hooked = timeout(PATIENCE, world.hook.wait_for(EVENTS))
        .await
        .unwrap_or_else(|_| world.hook.received());
    let chatted = timeout(PATIENCE, world.discord.wait_for(chats))
        .await
        .unwrap_or_else(|_| world.discord.received());
    assert_eq!(
        (hooked.len(), chatted.len()),
        (EVENTS, chats),
        "requests the webhook and Discord got"
    );

    let mut alerts: Vec<String> = transitions(&client, setup.reading())
        .await
        .unwrap()
        .iter()
        .filter_map(|transition| transition["alert_id"].as_str().map(ToOwned::to_owned))
        .collect();
    alerts.sort_unstable();
    alerts.dedup();
    let (mut discord, mut webhook, mut retried) = (Vec::new(), Vec::new(), 0);
    for alert in &alerts {
        let count = deliveries(&client, setup.reading(), alert)
            .await
            .unwrap()
            .len();
        let rows = settled(&client, setup.reading(), alert, count, PATIENCE)
            .await
            .unwrap();
        for row in &rows {
            assert_eq!(row["status"], "sent", "{row}");
            if row["attempts"] != 1 {
                retried += 1;
            } else if row["destination_id"] == setup.hook.as_str() {
                webhook.push(latency(row));
            } else {
                discord.push(latency(row));
            }
        }
    }
    report("discord", &mut discord, DISCORD_P95);
    report("webhook", &mut webhook, WEBHOOK_P95);
    println!("commit_to_send: {retried} rows sent more than once, left out");
    assert_eq!(discord.len() + webhook.len() + retried, EVENTS + chats);
    app.stop().await.unwrap().unwrap();
}
