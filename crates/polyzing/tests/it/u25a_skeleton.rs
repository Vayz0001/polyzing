//! U25a: the walking skeleton (M1a) on the real binary: setup, ingest, signed webhook and Discord
//! embed, duplicates, kill -9 and resend, and the instance lock.

use std::collections::BTreeMap;
use std::error::Error;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use polyzing_app::config::core::{BIND, DATA_DIR, LOG};
use polyzing_app::config::discord::PROXY as DISCORD_PROXY;
use polyzing_app::config::webhooks::ALLOWED_CIDRS;
use polyzing_app::keys::master_key_path;
use polyzing_app::run::LEASES_RELEASED_METRIC;
use polyzing_app::start::StartError;
use polyzing_core::clock::{Clock, SystemClock};
use polyzing_e2e::app::{Auth, Client, HarnessError, InProcess, Method, Session};
use polyzing_e2e::process::{Binary, Serve};
use polyzing_testkit::fake_discord::FakeDiscord;
use polyzing_testkit::fake_webhook::{FakeWebhook, Received, Verdict};
use polyzing_testkit::tempdir::TempDir;
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt as _;
use tokio::time::timeout;

/// The Owner's password in every test.
pub(super) const PASSWORD: &str = "correct horse battery staple";

/// The longest a run may take to listen.
pub(super) const START: Duration = Duration::from_secs(60);

/// The resend after a restart must come within this, well inside the 60 s lease (A §7.2).
const RESEND: Duration = Duration::from_secs(30);

/// How long a test watches for a delivery that must not come.
const QUIET: Duration = Duration::from_secs(2);

/// What a helper failed on, outside the assertions.
pub(super) type TestResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

fn mode(path: &Path) -> TestResult<u32> {
    Ok(std::fs::metadata(path)?.permissions().mode() & 0o777)
}

fn text(path: &Path) -> TestResult<&str> {
    Ok(path.to_str().ok_or("the temp dir's path is not UTF-8")?)
}

pub(super) fn binary(dir: &TempDir, data: &Path) -> TestResult<Binary> {
    Ok(Binary::new(env!("CARGO_BIN_EXE_polyzing"), dir.path())
        .env(DATA_DIR, text(data)?)
        .env(BIND, "127.0.0.1:0")
        .env(LOG, "info")
        .env(ALLOWED_CIDRS, "127.0.0.1/32"))
}

/// The Discord webhook the fake Discord knows.
pub(super) const DISCORD_WEBHOOK: u64 = 1_200_000_000_000_000_042;

/// Its token.
pub(super) const DISCORD_TOKEN: &str = "skeleton-token_0123456789";

/// Sends `body` and checks the status, returning the JSON answer.
pub(super) async fn call(
    client: &Client,
    method: Method,
    path: &str,
    auth: Auth<'_>,
    body: Value,
    status: u16,
) -> TestResult<Value> {
    let reply = client.send(method, path, auth, Some(&body)).await?;
    assert_eq!(reply.status, status, "{path}: {}", reply.text());
    Ok(reply.json())
}

/// The string at `field` of `value`.
pub(super) fn string(value: &Value, field: &str) -> TestResult<String> {
    Ok(value[field]
        .as_str()
        .ok_or_else(|| format!("no {field} in {value}"))?
        .to_owned())
}

/// The Owner's setup through the API: a source, an ingest key, a webhook destination, a Discord
/// webhook destination and a connector rule routed to both. Returns the key and the webhook
/// destination's id.
pub(super) async fn configure(
    client: &Client,
    session: &Session,
    fake: &FakeWebhook,
) -> TestResult<(String, String)> {
    let auth = Auth::Session(session);
    let source = call(
        client,
        Method::POST,
        "/v1/sources",
        auth,
        json!({"name": "skeleton"}),
        201,
    )
    .await?;
    let source = string(&source, "id")?;
    let key = call(
        client,
        Method::POST,
        "/v1/keys",
        auth,
        json!({"scopes": ["events:write"], "source": source}),
        201,
    )
    .await?;
    let key = string(&key, "key")?;
    let hook = call(
        client,
        Method::POST,
        "/v1/destinations",
        auth,
        json!({"kind": "webhook", "name": "Receiver", "config": {"url": fake.url("/hook")}}),
        201,
    )
    .await?;
    fake.trust(&string(&hook, "secret")?)?;
    let discord_url = format!("https://discord.com/api/webhooks/{DISCORD_WEBHOOK}/{DISCORD_TOKEN}");
    let chat = call(
        client,
        Method::POST,
        "/v1/destinations",
        auth,
        json!({"kind": "discord_webhook", "name": "Chat", "config": {"url": discord_url}}),
        201,
    )
    .await?;
    let rule = json!({
        "schema": "polyzing.rule/v1",
        "name": "Deploys",
        "trigger": {"kind": "connector", "sources": {"ids": [source]}, "event_kinds": ["app.*"]},
        "severity": "from_event",
        "routes": [{"destination": hook["id"]}, {"destination": chat["id"]}],
    });
    call(client, Method::POST, "/v1/rules", auth, rule, 201).await?;
    Ok((key, string(&hook, "id")?))
}

/// Posts one event with `dedup_key` and checks the status: 201 new, 200 duplicate.
pub(super) async fn post_event(
    client: &Client,
    key: &str,
    dedup_key: &str,
    status: u16,
) -> TestResult<Value> {
    // The title names the event, as a Machine payload carries the facts and not the event.
    let event = json!({"kind": "app.deploy", "title": dedup_key, "severity": "warn", "dedup_key": dedup_key});
    call(
        client,
        Method::POST,
        "/v1/events",
        Auth::Key(key),
        event,
        status,
    )
    .await
}

/// Waits for the fake to have received `count` requests.
pub(super) async fn received(fake: &FakeWebhook, count: usize, limit: Duration) -> Vec<Received> {
    timeout(limit, fake.wait_for(count))
        .await
        .unwrap_or_else(|_| fake.received())
}

/// The `dedup_key` of the event a webhook body alerts on, which [`post_event`] made its title.
fn dedup_key(request: &Received) -> String {
    serde_json::from_slice::<Value>(&request.body)
        .ok()
        .and_then(|body| body["facts"]["title"].as_str().map(ToOwned::to_owned))
        .unwrap_or_default()
}

/// Waits until every delivery of `alert` is `sent` and returns them.
async fn sent(client: &Client, session: &Session, alert: &str) -> TestResult<Vec<Value>> {
    let deadline = SystemClock.now().saturating_add(RESEND);
    let path = format!("/v1/alerts/{alert}/deliveries");
    loop {
        let reply = client
            .send(Method::GET, &path, Auth::Session(session), None)
            .await?;
        let deliveries = reply.json()["deliveries"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        if !deliveries.is_empty() && deliveries.iter().all(|row| row["status"] == "sent") {
            return Ok(deliveries);
        }
        if SystemClock.now() >= deadline {
            return Err(format!("{alert} was not sent: {}", reply.text()).into());
        }
        SystemClock
            .sleep_until(SystemClock.now().saturating_add(Duration::from_millis(50)))
            .await;
    }
}

/// The alert id in a webhook body.
pub(super) fn alert_id(request: &Received) -> TestResult<String> {
    string(&serde_json::from_slice(&request.body)?, "alert_id")
}

/// The value of an unlabelled counter in a Prometheus text page.
fn counter(page: &str, name: &str) -> Option<u64> {
    page.lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
        .and_then(|value| value.trim().parse().ok())
}

fn assert_no_token(token: &str, runs: &[&Serve]) -> TestResult<()> {
    for run in runs {
        assert!(!run.output()?.contains(token), "the setup token was logged");
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn the_walking_skeleton_delivers_survives_kill_9_and_refuses_a_second_serve() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let fake = FakeWebhook::spawn(Arc::new(SystemClock)).await.unwrap();
    let discord = FakeDiscord::spawn().await.unwrap();
    discord.add_webhook(DISCORD_WEBHOOK, DISCORD_TOKEN);
    let binary = binary(&dir, &data)
        .unwrap()
        .env(DISCORD_PROXY, discord.origin());

    let mut first = binary.serve("first").unwrap();
    let addr = first.listening(START).await.unwrap();
    assert_eq!(mode(&master_key_path(&data)).unwrap(), 0o600);
    assert_eq!(mode(&data.join("keys")).unwrap(), 0o700);
    assert_eq!(mode(&data).unwrap(), 0o700);
    let token_file = data.join("setup-token");
    assert_eq!(mode(&token_file).unwrap(), 0o600);
    let token = std::fs::read_to_string(&token_file)
        .unwrap()
        .trim_end()
        .to_owned();
    assert_eq!(token.len(), 43);
    assert!(
        first.stdout().unwrap().contains("setup-token"),
        "the token file's path is logged"
    );

    let client = Client::new(addr).unwrap();
    client.setup(&token, PASSWORD).await.unwrap();
    assert!(!token_file.exists(), "setup deletes the token file");
    let session = client.login(PASSWORD).await.unwrap();
    let (key, hook_id) = configure(&client, &session, &fake).await.unwrap();

    // One event: one signed alert.fired.
    let created = post_event(&client, &key, "deploy-1", 201).await.unwrap();
    assert_eq!(created["status"], "created");
    let delivered = received(&fake, 1, RESEND).await;
    assert_eq!(delivered.len(), 1, "the first alert was not delivered");
    let first_alert = &delivered[0];
    assert_eq!(first_alert.verdict, Verdict::Verified);
    let body: Value = serde_json::from_slice(&first_alert.body).unwrap();
    assert_eq!(body["type"], "alert.fired");
    assert_eq!(body["schema"], "polyzing.alert/v1");
    assert_eq!(body["facts"]["kind"], "app.deploy", "{body:#}");
    assert_eq!(dedup_key(first_alert), "deploy-1");
    let first_id = alert_id(first_alert).unwrap();
    let chat = timeout(RESEND, discord.wait_for(1)).await.unwrap();
    assert_eq!(chat.len(), 1);
    assert!(
        chat[0]
            .path
            .starts_with(&format!("/api/v10/webhooks/{DISCORD_WEBHOOK}/")),
        "{}",
        chat[0].path
    );
    let message = chat[0].json();
    let embed = &message["embeds"][0];
    assert!(embed.is_object(), "{message:#}");
    assert!(message.to_string().contains("deploy-1"), "{message:#}");
    let rows = sent(&client, &session, &first_id).await.unwrap();
    assert_eq!(rows.len(), 2, "one delivery per destination");
    assert!(rows.iter().all(|row| row["attempts"] == 1), "{rows:?}");

    // The same event again is a duplicate.
    let duplicate = post_event(&client, &key, "deploy-1", 200).await.unwrap();
    assert_eq!(duplicate["status"], "duplicate");
    assert_eq!(duplicate["id"], created["id"]);

    // A key holds at most 8 live streams (A §7.6).
    let reader = call(
        &client,
        Method::POST,
        "/v1/keys",
        Auth::Session(&session),
        json!({"scopes": ["alerts:read"]}),
        201,
    )
    .await
    .unwrap();
    let reader = string(&reader, "key").unwrap();
    let reader = reader.as_str();
    let mut streams = Vec::new();
    for _ in 0..8 {
        let stream = client.open("/v1/stream", Auth::Key(reader)).await.unwrap();
        assert_eq!(stream.status, 200);
        streams.push(stream);
    }
    let ninth = client.open("/v1/stream", Auth::Key(reader)).await.unwrap();
    assert_eq!(ninth.status, 429);
    drop(streams);

    // kill -9 while the receiver holds its answer to the next alert.
    fake.hold();
    post_event(&client, &key, "deploy-2", 201).await.unwrap();
    let held = received(&fake, 2, RESEND).await;
    assert_eq!(held.len(), 2, "the second alert was not sent");
    let held_id = held.last().unwrap().id.clone().unwrap();
    assert_eq!(dedup_key(held.last().unwrap()), "deploy-2");
    assert!(!first.kill().unwrap().success());
    fake.release();

    let killed_at = SystemClock.now();
    let mut second = binary.serve("second").unwrap();
    let addr = second.listening(START).await.unwrap();
    let resent = received(&fake, held.len() + 1, RESEND).await;
    let waited = SystemClock.now().saturating_duration_since(killed_at);
    assert!(
        resent.len() > held.len(),
        "nothing was resent within {RESEND:?}"
    );
    assert!(waited < RESEND, "the resend took {waited:?}");
    let again = &resent[held.len()];
    assert_eq!(
        again.id.as_deref(),
        Some(held_id.as_str()),
        "the resend keeps its webhook-id"
    );
    assert_eq!(again.verdict, Verdict::Verified);
    let client = Client::new(addr).unwrap();
    let metrics = client
        .send(Method::GET, "/metrics", Auth::Anonymous, None)
        .await
        .unwrap();
    assert_eq!(metrics.status, 200, "{}", metrics.text());
    // The held webhook row, and the Discord row when its answer had not been recorded yet.
    let released = counter(&metrics.text(), LEASES_RELEASED_METRIC);
    assert!(
        released.is_some_and(|released| (1..=2).contains(&released)),
        "{}",
        metrics.text()
    );

    // A second serve on the same data directory refuses and sends nothing.
    let mut third = binary.serve("third").unwrap();
    let status = third.exited(START).await.unwrap();
    assert!(!status.success(), "{status}");
    assert!(
        third
            .stderr()
            .unwrap()
            .contains("another polyzing process holds"),
        "{}",
        third.output().unwrap()
    );
    let count = fake.received().len();
    post_event(&client, &key, "deploy-3", 201).await.unwrap();
    let after = received(&fake, count + 1, RESEND).await;
    assert_eq!(after.len(), count + 1);
    assert!(
        timeout(QUIET, fake.wait_for(count + 2)).await.is_err(),
        "something was sent twice"
    );

    let second_id = alert_id(&held[1]).unwrap();
    let session = client.login(PASSWORD).await.unwrap();
    let rows = sent(&client, &session, &second_id).await.unwrap();
    let webhook_row = rows
        .iter()
        .find(|row| row["destination_id"] == hook_id.as_str())
        .unwrap();
    assert_eq!(
        webhook_row["attempts"], 2,
        "sent once before the kill and once after: {rows:?}"
    );
    let rows = sent(&client, &session, &first_id).await.unwrap();
    assert!(
        rows.iter().all(|row| row["attempts"] == 1),
        "the duplicate sent nothing: {rows:?}"
    );

    let mut sends: BTreeMap<String, usize> = BTreeMap::new();
    for request in fake.received() {
        *sends.entry(dedup_key(&request)).or_default() += 1;
    }
    let expected: BTreeMap<String, usize> = [("deploy-1", 1), ("deploy-2", 2), ("deploy-3", 1)]
        .into_iter()
        .map(|(key, count)| (key.to_owned(), count))
        .collect();
    assert_eq!(sends, expected);

    // SIGTERM shuts down cleanly, a live stream included.
    let live = client.open("/v1/stream", Auth::Key(reader)).await.unwrap();
    assert_eq!(live.status, 200);
    second.terminate().unwrap();
    let status = second.exited(Duration::from_secs(15)).await.unwrap();
    assert_eq!(status.code(), Some(0), "{}", second.output().unwrap());
    drop(live);
    assert_no_token(&token, &[&first, &second, &third]).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn sigterm_ends_a_connection_stuck_in_its_request_head() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let mut serve = binary(&dir, &data).unwrap().serve("stuck").unwrap();
    let addr = serve.listening(START).await.unwrap();
    // A request head that never ends, and an idle connection that never sends one.
    let mut stuck = tokio::net::TcpStream::connect(addr).await.unwrap();
    stuck
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Slow: ")
        .await
        .unwrap();
    let _silent = tokio::net::TcpStream::connect(addr).await.unwrap();
    // Both are accepted before the stop.
    let client = Client::new(addr).unwrap();
    let health = client
        .send(Method::GET, "/healthz", Auth::Anonymous, None)
        .await
        .unwrap();
    assert_eq!(health.status, 200);
    let asked = SystemClock.now();
    serve.terminate().unwrap();
    let status = serve.exited(Duration::from_secs(15)).await.unwrap();
    let took = SystemClock.now().saturating_duration_since(asked);
    assert_eq!(status.code(), Some(0), "{}", serve.output().unwrap());
    assert!(took < Duration::from_secs(5), "shutdown took {took:?}");
    assert!(!serve.output().unwrap().contains("took longer"));
    drop(stuck);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_invalid_variable_stops_serve_before_it_touches_the_data_dir() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let mut run = binary(&dir, &data)
        .unwrap()
        .env(BIND, "localhost")
        .serve("bad")
        .unwrap();
    let status = run.exited(START).await.unwrap();
    assert_eq!(status.code(), Some(1));
    assert!(
        run.stderr().unwrap().contains(BIND),
        "{}",
        run.output().unwrap()
    );
    assert!(!data.exists());
}

fn in_process_env(data: &Path) -> TestResult<Vec<(&'static str, String)>> {
    Ok(vec![
        (DATA_DIR, text(data)?.to_owned()),
        (BIND, "127.0.0.1:0".to_owned()),
    ])
}

#[tokio::test(flavor = "multi_thread")]
async fn run_with_holds_the_lock_until_it_has_shut_down() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let first = InProcess::start(in_process_env(&data).unwrap(), Arc::clone(&clock))
        .await
        .unwrap();
    let refused = InProcess::start(in_process_env(&data).unwrap(), Arc::clone(&clock))
        .await
        .unwrap_err();
    assert!(
        matches!(&refused, HarnessError::Start(StartError::Io { what: "the instance lock", source }) if source.kind() == std::io::ErrorKind::WouldBlock),
        "{refused:?}"
    );
    let client = Client::new(first.addr()).unwrap();
    let ready = client
        .send(Method::GET, "/readyz", Auth::Anonymous, None)
        .await
        .unwrap();
    assert_eq!(ready.status, 200, "{}", ready.text());
    first.stop().await.unwrap().unwrap();
    let again = InProcess::start(in_process_env(&data).unwrap(), clock)
        .await
        .unwrap();
    again.stop().await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_setup_token_survives_restarts_until_setup_and_never_after() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let token_file = data.join("setup-token");
    let app = InProcess::start(in_process_env(&data).unwrap(), Arc::clone(&clock))
        .await
        .unwrap();
    let token = std::fs::read_to_string(&token_file).unwrap();
    app.stop().await.unwrap().unwrap();
    let app = InProcess::start(in_process_env(&data).unwrap(), Arc::clone(&clock))
        .await
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(&token_file).unwrap(),
        token,
        "a restart keeps the link valid"
    );
    let client = Client::new(app.addr()).unwrap();
    client.setup(token.trim_end(), PASSWORD).await.unwrap();
    app.stop().await.unwrap().unwrap();
    // A token file put back after setup is removed at the next start.
    std::fs::write(&token_file, &token).unwrap();
    let app = InProcess::start(in_process_env(&data).unwrap(), clock)
        .await
        .unwrap();
    assert!(!token_file.exists());
    app.stop().await.unwrap().unwrap();
}

/// Threads that start children one after another, each at most [`Spawners::MAX_CHILDREN`]
/// times. Dropping it stops and joins them, so a failing test never leaves them running.
struct Spawners {
    spawning: Arc<std::sync::atomic::AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl Spawners {
    const MAX_CHILDREN: u32 = 20_000;

    fn start(count: usize) -> Self {
        // The guard exists before the first thread, so a spawn that panics midway still stops
        // and joins the threads already started.
        let mut spawners = Self {
            spawning: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            threads: Vec::with_capacity(count),
        };
        for _ in 0..count {
            let spawning = Arc::clone(&spawners.spawning);
            spawners.threads.push(std::thread::spawn(move || {
                for _ in 0..Self::MAX_CHILDREN {
                    if !spawning.load(std::sync::atomic::Ordering::Relaxed) {
                        break;
                    }
                    let status = std::process::Command::new("true").status();
                    assert!(status.is_ok_and(|status| status.success()));
                }
            }));
        }
        spawners
    }
}

impl Drop for Spawners {
    fn drop(&mut self) {
        self.spawning
            .store(false, std::sync::atomic::Ordering::Relaxed);
        let panicked = self
            .threads
            .drain(..)
            .map(std::thread::JoinHandle::join)
            .filter(Result::is_err)
            .count();
        // A second panic while the test already unwinds would abort the binary.
        if !std::thread::panicking() {
            assert_eq!(panicked, 0, "a spawner thread panicked");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "stress reproducer for the inherited-descriptor lock bug; run with --ignored"]
async fn a_restart_is_not_refused_while_the_process_starts_children() {
    // A child holds a duplicate of every descriptor from fork until exec closes the lock file's
    // (it is close-on-exec); other tests in this binary start children all the time.
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let spawners = Spawners::start(4);
    let mut refused = None;
    for _ in 0..20 {
        match InProcess::start(in_process_env(&data).unwrap(), Arc::clone(&clock)).await {
            Ok(app) => app.stop().await.unwrap().unwrap(),
            Err(error) => {
                refused = Some(error);
                break;
            }
        }
    }
    drop(spawners);
    assert!(refused.is_none(), "{refused:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_exposed_or_unusable_setup_token_file_is_replaced() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let token_file = data.join("setup-token");
    let app = InProcess::start(in_process_env(&data).unwrap(), Arc::clone(&clock))
        .await
        .unwrap();
    app.stop().await.unwrap().unwrap();
    let exposed = std::fs::read_to_string(&token_file).unwrap();
    std::fs::set_permissions(&token_file, std::fs::Permissions::from_mode(0o644)).unwrap();
    let app = InProcess::start(in_process_env(&data).unwrap(), Arc::clone(&clock))
        .await
        .unwrap();
    assert_eq!(mode(&token_file).unwrap(), 0o600);
    assert_ne!(std::fs::read_to_string(&token_file).unwrap(), exposed);
    app.stop().await.unwrap().unwrap();
    std::fs::write(&token_file, "not a token\n").unwrap();
    let app = InProcess::start(in_process_env(&data).unwrap(), clock)
        .await
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(&token_file)
            .unwrap()
            .trim_end()
            .len(),
        43
    );
    app.stop().await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_admin_password_file_creates_the_owner_without_a_setup_token() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let password_file = dir.path().join("admin-password");
    std::fs::write(&password_file, format!("{PASSWORD}\n")).unwrap();
    let mut env = in_process_env(&data).unwrap();
    env.push((
        "POLYZING_ADMIN_PASSWORD_FILE",
        text(&password_file).unwrap().to_owned(),
    ));
    let app = InProcess::start(env.clone(), Arc::new(SystemClock))
        .await
        .unwrap();
    assert!(!data.join("setup-token").exists());
    let client = Client::new(app.addr()).unwrap();
    client.login(PASSWORD).await.unwrap();
    app.stop().await.unwrap().unwrap();

    let short = dir.path().join("short-password");
    std::fs::write(&short, "too short").unwrap();
    let other = dir.path().join("other");
    let mut env = in_process_env(&other).unwrap();
    env.push((
        "POLYZING_ADMIN_PASSWORD_FILE",
        text(&short).unwrap().to_owned(),
    ));
    let refused = InProcess::start(env, Arc::new(SystemClock))
        .await
        .unwrap_err();
    assert!(
        refused.to_string().contains("POLYZING_ADMIN_PASSWORD_FILE"),
        "{refused}"
    );
    assert!(!refused.to_string().contains("too short"), "{refused}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_password_file_that_is_not_a_regular_file_is_refused_unread() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let fifo = dir.path().join("admin-password");
    let made = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(made.success());
    let mut env = in_process_env(&data).unwrap();
    env.push((
        "POLYZING_ADMIN_PASSWORD_FILE",
        text(&fifo).unwrap().to_owned(),
    ));
    let started = timeout(
        Duration::from_secs(10),
        InProcess::start(env, Arc::new(SystemClock)),
    )
    .await;
    if started.is_err() {
        // Reading the FIFO blocked: a writer lets the blocked read end so the test can.
        drop(std::fs::OpenOptions::new().write(true).open(&fifo));
    }
    let refused = started
        .expect("reading the FIFO blocked startup")
        .unwrap_err();
    assert!(
        refused.to_string().contains("POLYZING_ADMIN_PASSWORD_FILE"),
        "{refused}"
    );
    assert!(refused.to_string().contains("regular file"), "{refused}");
}

#[test]
fn counters_are_read_from_the_metrics_page() {
    let page = "# TYPE a_total counter\na_total 3\nab_total 9\n";
    assert_eq!(counter(page, "a_total"), Some(3));
    assert_eq!(counter(page, "ab_total"), Some(9));
    assert_eq!(counter(page, "b_total"), None);
}
