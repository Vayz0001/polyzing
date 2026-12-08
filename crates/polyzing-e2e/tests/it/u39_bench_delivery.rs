//! U39: COMMIT to send start for Discord and webhooks. #[ignore] benchmarks.
//!
//! An app runs in-process through `run_with` on the host clock, with the M1 scenario's tiered rule
//! routed to a signed webhook and a Discord webhook, both fakes on loopback that answer at once.
//! A second rule routes the same events to three more Discord webhooks. Events are posted one
//! every [`PACE`], so no send waits on Discord's rate limit (the budget excludes those waits) and
//! no Discord destination trips the flood guard.
//!
//! COMMIT and the start of a send are not observable from outside the app, so each request is
//! given a bracket from times the test takes on the host clock, in whole milliseconds. The fakes
//! record no arrival times, so the test waits on each one's request count and stamps each
//! arrival as it resolves. The ingest post is sent before the alert's COMMIT and its 201 comes
//! after it (A §8.4), and a request is seen after its send started, so the post sent to the
//! request seen bounds COMMIT to send start from above. The 201 to the request seen is also
//! reported, as the time from COMMIT to the test seeing the request bounded from below; it is no
//! bound on COMMIT to send start or to the fake's receipt, since the test sees a request some time
//! after the fake got it. The budget is judged on the upper bound. A request belongs
//! to the last event posted before it, which holds while each comes within [`PACE`]; the test
//! checks each event got exactly its requests and no row was sent twice.
//!
//! [`World`] and [`percentile`] are shared with `u39_bench_ingest`. Run with `cargo test
//! --release -p polyzing-e2e --test it u39_bench -- --ignored --nocapture --test-threads=1`.

#![cfg(test)]

use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use polyzing_app::config::core::{BIND, DATA_DIR, DATABASE_FILE};
use polyzing_app::config::discord::PROXY as DISCORD_PROXY;
use polyzing_app::config::webhooks::ALLOWED_CIDRS;
use polyzing_core::clock::{Clock, SystemClock, UtcMillis};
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

/// The value at `per_mille` thousandths of `sorted`, at the index `per_mille` × (len − 1) / 1000
/// rounded to the nearest whole index (not nearest rank), or zero when it is empty.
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

/// When each of the first `count` requests a fake got arrived, by host clock: `wait_for(k)`
/// resolves once `k` requests are in. Stops early when none comes for [`PATIENCE`].
async fn arrivals<F, Fut, T>(count: usize, wait_for: F) -> Vec<UtcMillis>
where
    F: Fn(usize) -> Fut,
    Fut: Future<Output = Vec<T>>,
{
    let mut times = Vec::with_capacity(count);
    while times.len() < count {
        let Ok(got) = timeout(PATIENCE, wait_for(times.len() + 1)).await else {
            break;
        };
        let now = SystemClock.now();
        times.resize(got.len().min(count), now);
    }
    times
}

/// Two spans for each arrival the test saw, from the posts `(sent, answered)` of the events in
/// order: from the post sent (before COMMIT) to the sighting (after the send started), an upper
/// bound on COMMIT to send start; and from the 201 (after COMMIT) to the sighting, a lower bound
/// on COMMIT to the sighting only. An arrival belongs to the last event posted before it, which holds while
/// every request comes within [`PACE`]. Also counts the arrivals per event.
fn brackets(
    posts: &[(UtcMillis, UtcMillis)],
    arrived: &[UtcMillis],
) -> (Vec<Duration>, Vec<Duration>, Vec<usize>) {
    let (mut lower, mut upper) = (Vec::new(), Vec::new());
    let mut per_event = vec![0; posts.len()];
    for at in arrived {
        let Some(n) = posts.iter().rposition(|(sent, _)| sent <= at) else {
            continue;
        };
        let (sent, answered) = posts[n];
        upper.push(at.saturating_duration_since(sent));
        lower.push(at.saturating_duration_since(answered));
        per_event[n] += 1;
    }
    (lower, upper, per_event)
}

fn report(name: &str, lower: &mut [Duration], upper: &mut [Duration], budget: Duration) {
    lower.sort_unstable();
    upper.sort_unstable();
    println!(
        "commit_to_send {name}: {} requests; upper bound on COMMIT to send start (post sent to request seen) p50 {:?}, p95 {:?}, p99 {:?}, max {:?} (budget p95 {budget:?}); 201 to request seen (a lower bound on COMMIT to the test seeing it, not to send start or receipt) p50 {:?}, p95 {:?}",
        upper.len(),
        percentile(upper, 500),
        percentile(upper, 950),
        percentile(upper, 990),
        upper.last().copied().unwrap_or_default(),
        percentile(lower, 500),
        percentile(lower, 950),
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

    let chats = EVENTS * (1 + MORE_DISCORD.len());
    let posting = async {
        let mut posts = Vec::with_capacity(EVENTS);
        for n in 0..EVENTS {
            let sent = SystemClock.now();
            ingested(
                &client,
                &setup.key,
                &payment(&format!("lat-{n}"), "250"),
                201,
            )
            .await
            .unwrap();
            posts.push((sent, SystemClock.now()));
            SystemClock.sleep(PACE).await;
        }
        posts
    };
    let (posts, hooked, chatted) = tokio::join!(
        posting,
        arrivals(EVENTS, |count| world.hook.wait_for(count)),
        arrivals(chats, |count| world.discord.wait_for(count)),
    );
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
    let mut retried = 0;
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
            }
        }
    }

    let (mut hook_lower, mut hook_upper, hook_per_event) = brackets(&posts, &hooked);
    let (mut chat_lower, mut chat_upper, chat_per_event) = brackets(&posts, &chatted);
    report("discord", &mut chat_lower, &mut chat_upper, DISCORD_P95);
    report("webhook", &mut hook_lower, &mut hook_upper, WEBHOOK_P95);
    println!("commit_to_send: {retried} rows sent more than once");
    assert_eq!(
        retried, 0,
        "a retry would add a request to an event's window"
    );
    assert!(
        hook_per_event.iter().all(|count| *count == 1),
        "webhook requests per event: {hook_per_event:?}"
    );
    assert!(
        chat_per_event
            .iter()
            .all(|count| *count == 1 + MORE_DISCORD.len()),
        "Discord requests per event: {chat_per_event:?}"
    );
    app.stop().await.unwrap().unwrap();
}
