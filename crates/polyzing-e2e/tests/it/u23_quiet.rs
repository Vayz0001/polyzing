//! U23: quiet hours and digests in-process: no immediate send, one digest when quiet ends, the
//! same after a restart inside the window, and a crash between close and send.

#![cfg(test)]

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use polyzing_app::config::core::{BIND, DATA_DIR, DATABASE_FILE};
use polyzing_app::config::discord::PROXY as DISCORD_PROXY;
use polyzing_app::config::webhooks::ALLOWED_CIDRS;
use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::time::parse_rfc3339;
use polyzing_delivery::digest::Closing;
use polyzing_e2e::app::{Auth, Client, InProcess, Method, Session};
use polyzing_e2e::quiet::{Configured, close_due_windows, configure, every_day, post_event};
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::fake_discord::{FakeDiscord, Received};
use polyzing_testkit::fake_webhook::{FakeWebhook, Verdict};
use polyzing_testkit::tempdir::TempDir;
use serde_json::Value;
use tokio::time::timeout;

const PASSWORD: &str = "correct horse battery staple";

/// The longest a delivery that must come may take, in real time.
const PATIENCE: Duration = Duration::from_secs(30);

/// How long a test watches, in real time, for a delivery that must not come.
const QUIET: Duration = Duration::from_secs(2);

const DISCORD_WEBHOOK: u64 = 1_200_000_000_000_000_023;
const DISCORD_TOKEN: &str = "quiet-token_0123456789";

fn at(text: &str) -> UtcMillis {
    parse_rfc3339(text).unwrap()
}

/// A Discord webhook, a signed webhook receiver and a data directory.
struct World {
    dir: TempDir,
    clock: ManualClock,
    discord: FakeDiscord,
    hook: FakeWebhook,
}

impl World {
    /// Monday 2026-01-05, 21:00 UTC: an hour before quiet hours.
    async fn new() -> Self {
        let clock = ManualClock::new(at("2026-01-05T21:00:00Z"));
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

    fn data(&self) -> std::path::PathBuf {
        self.dir.path().join("data")
    }

    async fn start(&self) -> InProcess {
        let env = vec![
            (DATA_DIR, self.data().to_str().unwrap().to_owned()),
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

    /// First boot: setup, login and [`configure`] with nightly digest hours, 22:00 to 07:00.
    async fn set_up(&self, app: &InProcess) -> (Client, Session, Configured) {
        let token = std::fs::read_to_string(self.data().join("setup-token")).unwrap();
        let client = Client::new(app.addr()).unwrap();
        client.setup(token.trim_end(), PASSWORD).await.unwrap();
        let session = client.login(PASSWORD).await.unwrap();
        let discord_url =
            format!("https://discord.com/api/webhooks/{DISCORD_WEBHOOK}/{DISCORD_TOKEN}");
        let schedule = every_day("Nights", "22:00", "07:00", "digest");
        let configured = configure(
            &client,
            &session,
            &self.hook.url("/hook"),
            &discord_url,
            &schedule,
        )
        .await
        .unwrap();
        self.hook.trust(&configured.secret).unwrap();
        (client, session, configured)
    }

    /// The Discord messages so far, after waiting for at least `count`.
    async fn chat(&self, count: usize) -> Vec<Received> {
        timeout(PATIENCE, self.discord.wait_for(count))
            .await
            .unwrap_or_else(|_| self.discord.received())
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

    /// Waits for the webhook to have `count` verified alerts, which quiet hours never hold.
    async fn hooked(&self, count: usize) {
        let got = timeout(PATIENCE, self.hook.wait_for(count))
            .await
            .unwrap_or_else(|_| self.hook.received());
        assert_eq!(got.len(), count, "the Machine route was held");
        assert!(
            got.iter()
                .all(|request| request.verdict == Verdict::Verified)
        );
    }
}

/// A client with no pooled connection: the app cuts connections idle for longer than its limit,
/// which virtual hours passing between calls always exceed.
fn fresh(app: &InProcess) -> Client {
    Client::new(app.addr()).unwrap()
}

/// The title of a Discord message's first embed.
fn title(message: &Received) -> String {
    message.json()["embeds"][0]["title"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// The statuses of the deliveries of the alert the webhook's latest request carried, read in a
/// fresh session: virtual hours pass between calls, past a session's idle limit.
async fn statuses(client: &Client, world: &World) -> Vec<String> {
    let session = client.login(PASSWORD).await.unwrap();
    let last = world.hook.received().pop().unwrap();
    let body: Value = serde_json::from_slice(&last.body).unwrap();
    let alert = body["alert_id"].as_str().unwrap();
    let path = format!("/v1/alerts/{alert}/deliveries");
    let reply = client
        .send(Method::GET, &path, Auth::Session(&session), None)
        .await
        .unwrap();
    let json = reply.json();
    assert!(
        json["deliveries"].is_array(),
        "{}: {}",
        reply.status,
        reply.text()
    );
    let mut statuses: Vec<String> = json["deliveries"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|row| row["status"].as_str().unwrap_or_default().to_owned())
        .collect();
    statuses.sort();
    statuses
}

#[tokio::test(flavor = "multi_thread")]
async fn quiet_hours_send_one_digest_when_they_end_even_after_a_restart() {
    let world = World::new().await;
    let app = world.start().await;
    let (_, _, configured) = world.set_up(&app).await;

    // 23:00: inside quiet hours. The webhook (Machine) gets the alert now; Discord gets nothing.
    world.advance_to("2026-01-05T23:00:00Z");
    post_event(&fresh(&app), &configured.key, "deploy-1")
        .await
        .unwrap();
    world.hooked(1).await;
    world.chat_stays_at(0).await;
    assert_eq!(statuses(&fresh(&app), &world).await, ["digested", "sent"]);

    // A restart inside the window keeps it.
    app.stop().await.unwrap().unwrap();
    let app = world.start().await;
    world.advance_to("2026-01-06T01:00:00Z");
    post_event(&fresh(&app), &configured.key, "deploy-2")
        .await
        .unwrap();
    world.hooked(2).await;
    world.chat_stays_at(0).await;

    // 06:59: still quiet.
    world.advance_to("2026-01-06T06:59:00Z");
    world.chat_stays_at(0).await;

    // 07:00: quiet hours end and exactly one digest goes out with both alerts.
    world.advance_to("2026-01-06T07:00:00Z");
    let chat = world.chat(1).await;
    assert_eq!(chat.len(), 1, "no digest when quiet hours ended");
    assert_eq!(title(&chat[0]), "Digest: 2 alerts", "{:?}", chat[0]);
    world.chat_stays_at(1).await;
    assert_eq!(statuses(&fresh(&app), &world).await, ["digested", "sent"]);

    // After quiet hours an alert goes to Discord at once.
    world.advance_to("2026-01-06T09:00:00Z");
    post_event(&fresh(&app), &configured.key, "deploy-3")
        .await
        .unwrap();
    world.hooked(3).await;
    let chat = world.chat(2).await;
    assert_eq!(chat.len(), 2);
    assert!(
        chat[1].json().to_string().contains("deploy-3"),
        "{:?}",
        chat[1]
    );
    world.chat_stays_at(2).await;
    app.stop().await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_crash_between_window_close_and_send_still_delivers_the_digest_once() {
    let world = World::new().await;
    let app = world.start().await;
    let (_, _, configured) = world.set_up(&app).await;
    world.advance_to("2026-01-05T23:30:00Z");
    post_event(&fresh(&app), &configured.key, "deploy-1")
        .await
        .unwrap();
    world.hooked(1).await;
    world.chat_stays_at(0).await;
    app.stop().await.unwrap().unwrap();

    // While the app is down, quiet hours end and the window closes, but nothing is sent: the
    // close committed its digest row and the process died before any actor claimed it.
    world.advance_to("2026-01-06T07:00:00Z");
    let database = world.data().join(DATABASE_FILE);
    let closed = close_due_windows(Path::new(&database), Arc::new(world.clock.clone()))
        .await
        .unwrap();
    assert!(
        matches!(closed.as_slice(), [Closing::Sent(_)]),
        "{closed:?}"
    );
    world.chat_stays_at(0).await;

    let app = world.start().await;
    let chat = world.chat(1).await;
    assert_eq!(
        chat.len(),
        1,
        "the closed digest was not sent after the restart"
    );
    assert_eq!(title(&chat[0]), "Digest: 1 alert", "{:?}", chat[0]);
    world.chat_stays_at(1).await;
    app.stop().await.unwrap().unwrap();
}
