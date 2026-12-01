//! U25b: `migrate`, `backup`, `admin`, `healthcheck` and `config check` on the real binary,
//! a restored backup, and the systemd unit.

use std::error::Error;
use std::io::Write as _;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Command as Process, Stdio};
use std::sync::Arc;
use std::time::Duration;

use polyzing_app::config::backup::{AT as BACKUP_AT, KEEP as BACKUP_KEEP};
use polyzing_app::config::core::{
    ADMIN_PASSWORD_FILE, BIND, DATA_DIR, LOG, PUBLIC_URL, ROLES, SETUP_TOKEN_FILE,
};
use polyzing_app::config::discord::PROXY as DISCORD_PROXY;
use polyzing_app::config::limits::{
    ANY_RULES, API_BURST, API_RATE, BOOK_TOKENS, DELIVERIES_PER_DAY, DESTINATION_KINDS,
    DESTINATIONS, DETECTORS_PER_TOKEN, MARKETS, MEMBERS, RULES, SOURCES, WALLETS,
};
use polyzing_app::config::webhooks::ALLOWED_CIDRS;
use polyzing_app::keys::{self, master_key_path};
use polyzing_app::start::backups::backups_dir;
use polyzing_core::clock::{Clock as _, SystemClock};
use polyzing_core::ids::Seq;
use polyzing_e2e::app::{Auth, Client, Method, Session};
use polyzing_e2e::process::{Binary, Serve};
use polyzing_store::error::StoreError;
use polyzing_store_sqlite::maintenance::BACKUP_LOCK_FILE;
use polyzing_store_sqlite::migrate::MIGRATIONS;
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_store_sqlite::writer::{WriteLane, Writer};
use polyzing_testkit::fake_webhook::{FakeWebhook, Received, Verdict};
use polyzing_testkit::tempdir::TempDir;
use serde_json::{Value, json};
use tokio::time::timeout;

/// The Owner's password in every test.
const PASSWORD: &str = "correct horse battery staple";

/// The longest a run may take to listen.
const START: Duration = Duration::from_secs(60);

/// The longest a delivery may take.
const DELIVERY: Duration = Duration::from_secs(30);

/// What a helper failed on, outside the assertions.
type TestResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

fn text(path: &Path) -> TestResult<&str> {
    Ok(path.to_str().ok_or("the temp dir's path is not UTF-8")?)
}

/// A finished CLI run.
#[derive(Debug)]
struct Ran {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Ran {
    fn output(&self) -> String {
        format!(
            "exit {:?}\nstdout:\n{}\nstderr:\n{}",
            self.code, self.stdout, self.stderr
        )
    }
}

/// Runs `polyzing <args>` with exactly `env` (and `PATH`), `stdin` written to it when given.
async fn cli(env: &[(&str, &str)], args: &[&str], stdin: Option<&str>) -> TestResult<Ran> {
    let env: Vec<(String, String)> = env
        .iter()
        .map(|&(name, value)| (name.to_owned(), value.to_owned()))
        .collect();
    let args: Vec<String> = args.iter().map(|&arg| arg.to_owned()).collect();
    let stdin = stdin.map(ToOwned::to_owned);
    tokio::task::spawn_blocking(move || {
        let mut command = Process::new(env!("CARGO_BIN_EXE_polyzing"));
        command
            .args(&args)
            .env_clear()
            .envs(env)
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(path) = std::env::var_os("PATH") {
            command.env("PATH", path);
        }
        let mut child = command.spawn()?;
        if let Some(input) = stdin {
            let mut pipe = child.stdin.take().ok_or("no stdin pipe")?;
            // A command that refuses before reading closes its end; that is its answer.
            let _ = pipe.write_all(input.as_bytes());
        }
        let output = child.wait_with_output()?;
        Ok(Ran {
            code: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    })
    .await?
}

fn binary(dir: &TempDir, data: &Path) -> TestResult<Binary> {
    Ok(Binary::new(env!("CARGO_BIN_EXE_polyzing"), dir.path())
        .env(DATA_DIR, text(data)?)
        .env(BIND, "127.0.0.1:0")
        .env(LOG, "info")
        .env(ALLOWED_CIDRS, "127.0.0.1/32"))
}

/// Starts `serve` on `data` and returns it with the address it listens on.
async fn serve(dir: &TempDir, data: &Path, run: &str) -> TestResult<(Serve, SocketAddr)> {
    let mut serve = binary(dir, data)?.serve(run)?;
    let addr = serve.listening(START).await?;
    Ok((serve, addr))
}

/// Stops `serve` with SIGTERM and returns its exit code and output.
async fn stop(mut serve: Serve) -> TestResult<(Option<i32>, String)> {
    serve.terminate()?;
    let status = serve.exited(Duration::from_secs(15)).await?;
    Ok((status.code(), serve.output()?))
}

fn setup_token(data: &Path) -> TestResult<String> {
    Ok(std::fs::read_to_string(data.join(SETUP_TOKEN_FILE))?
        .trim_end()
        .to_owned())
}

/// The files in `data`'s backups directory but its lock file, sorted; none when it does not
/// exist.
fn backups(data: &Path) -> TestResult<Vec<PathBuf>> {
    let Ok(entries) = std::fs::read_dir(backups_dir(data)) else {
        return Ok(Vec::new());
    };
    let mut found = entries
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<Result<Vec<_>, _>>()?;
    found.retain(|path| path.file_name().is_none_or(|name| name != BACKUP_LOCK_FILE));
    found.sort();
    Ok(found)
}

#[tokio::test]
async fn config_check_prints_every_variable_and_no_secret() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let secret_file = dir.path().join("admin-password");
    let secret = "do-not-print-this-password";
    std::fs::write(&secret_file, secret).unwrap();
    let ran = cli(
        &[
            (DATA_DIR, text(&data).unwrap()),
            (ADMIN_PASSWORD_FILE, text(&secret_file).unwrap()),
            (PUBLIC_URL, "https://alerts.example.com/"),
            (RULES, "25"),
            (BACKUP_AT, "04:15"),
        ],
        &["config", "check"],
        None,
    )
    .await
    .unwrap();
    assert_eq!(ran.code, Some(0), "{}", ran.output());
    for line in [
        format!("{DATA_DIR}={}", text(&data).unwrap()),
        format!("{ADMIN_PASSWORD_FILE}={}", text(&secret_file).unwrap()),
        format!("{PUBLIC_URL}=https://alerts.example.com/"),
        format!("{RULES}=25"),
        format!("{DETECTORS_PER_TOKEN}=16"),
        format!("{BACKUP_AT}=04:15"),
        format!("{BACKUP_KEEP}=7"),
        format!("{ALLOWED_CIDRS}="),
        format!("{DISCORD_PROXY}="),
    ] {
        assert!(
            ran.stdout.lines().any(|shown| shown == line),
            "{line} missing:\n{}",
            ran.output()
        );
    }
    for variable in [
        RULES,
        ANY_RULES,
        WALLETS,
        MARKETS,
        BOOK_TOKENS,
        DETECTORS_PER_TOKEN,
        DESTINATIONS,
        DESTINATION_KINDS,
        SOURCES,
        MEMBERS,
        DELIVERIES_PER_DAY,
        API_RATE,
        API_BURST,
    ] {
        assert!(ran.stdout.contains(&format!("{variable}=")), "{variable}");
    }
    assert!(!ran.output().contains(secret), "{}", ran.output());
    assert!(!data.exists(), "config check touches nothing");
}

#[tokio::test]
async fn every_invalid_value_names_its_variable() {
    let cases = [
        (DATA_DIR, ""),
        (BIND, "localhost"),
        (PUBLIC_URL, "https://user:hunter2@alerts.example.com/"),
        (ROLES, "web"),
        (ADMIN_PASSWORD_FILE, ""),
        (LOG, "info,=[="),
        (RULES, "-1"),
        (DETECTORS_PER_TOKEN, "lots"),
        (DESTINATION_KINDS, "fax"),
        (API_RATE, "0"),
        (API_BURST, "1.5"),
        (BACKUP_AT, "25:00"),
        (BACKUP_KEEP, "0"),
        (ALLOWED_CIDRS, "10.0.0.1/8"),
        (DISCORD_PROXY, "ftp://proxy"),
    ];
    for (variable, value) in cases {
        let ran = cli(&[(variable, value)], &["config", "check"], None)
            .await
            .unwrap();
        assert_eq!(ran.code, Some(1), "{variable}={value:?}: {}", ran.output());
        assert!(
            ran.stderr.contains(variable),
            "{variable}: {}",
            ran.output()
        );
        assert!(ran.stdout.is_empty(), "{variable}: {}", ran.output());
        assert!(!ran.output().contains("hunter2"), "{}", ran.output());
    }
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let ran = cli(
        &[(DATA_DIR, text(&data).unwrap()), (BACKUP_KEEP, "none")],
        &["serve"],
        None,
    )
    .await
    .unwrap();
    assert_eq!(ran.code, Some(1), "{}", ran.output());
    assert!(ran.stderr.contains(BACKUP_KEEP), "{}", ran.output());
    assert!(!data.exists(), "serve stopped before touching anything");
}

#[tokio::test(flavor = "multi_thread")]
async fn migrate_check_lists_pending_migrations_and_ignores_stubs() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let env = [(DATA_DIR, text(&data).unwrap())];
    let written: Vec<&str> = MIGRATIONS
        .iter()
        .filter(|migration| !migration.is_stub())
        .map(|migration| migration.name)
        .collect();
    let stubs: Vec<&str> = MIGRATIONS
        .iter()
        .filter(|migration| migration.is_stub())
        .map(|migration| migration.name)
        .collect();
    assert!(!written.is_empty());
    assert!(
        !stubs.is_empty(),
        "this build has zero-byte stubs to ignore"
    );

    let fresh = cli(&env, &["migrate", "--check"], None).await.unwrap();
    assert_eq!(fresh.code, Some(0), "{}", fresh.output());
    for name in &written {
        assert!(fresh.stdout.contains(name), "{name}: {}", fresh.output());
    }
    for name in &stubs {
        assert!(!fresh.stdout.contains(name), "{name}: {}", fresh.output());
    }
    assert!(!data.exists(), "--check creates nothing");

    let nothing = cli(&env, &["migrate"], None).await.unwrap();
    assert_eq!(nothing.code, Some(0), "{}", nothing.output());
    assert!(
        !data.join("polyzing.db").exists(),
        "migrate leaves a first database to serve, which creates its key"
    );

    let (running, _) = serve(&dir, &data, "first").await.unwrap();
    stopped(stop(running).await.unwrap());
    let done = cli(&env, &["migrate", "--check"], None).await.unwrap();
    assert_eq!(done.code, Some(0), "{}", done.output());
    assert!(
        done.stdout.contains("no pending migrations"),
        "{}",
        done.output()
    );
    for name in written.iter().chain(&stubs) {
        assert!(!done.stdout.contains(name), "{name}: {}", done.output());
    }
    let applied = cli(&env, &["migrate"], None).await.unwrap();
    assert_eq!(applied.code, Some(0), "{}", applied.output());
    assert!(
        applied.stdout.contains("no pending migrations"),
        "{}",
        applied.output()
    );
    assert!(
        backups(&data).unwrap().is_empty(),
        "no backup when nothing is pending"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn write_commands_refuse_while_serve_holds_the_lock_and_backup_runs_beside_it() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let (running, addr) = serve(&dir, &data, "locked").await.unwrap();
    let env = [(DATA_DIR, text(&data).unwrap())];
    let locked = "another polyzing process holds";
    let migrate = cli(&env, &["migrate"], None).await.unwrap();
    assert_eq!(migrate.code, Some(1), "{}", migrate.output());
    assert!(migrate.stderr.contains(locked), "{}", migrate.output());
    let password = cli(
        &env,
        &["admin", "set-password"],
        Some(&format!("{PASSWORD}\n")),
    )
    .await
    .unwrap();
    assert_eq!(password.code, Some(1), "{}", password.output());
    assert!(password.stderr.contains(locked), "{}", password.output());

    let backup = cli(&env, &["backup"], None).await.unwrap();
    assert_eq!(backup.code, Some(0), "{}", backup.output());
    let written = backups(&data).unwrap();
    assert_eq!(written.len(), 1, "{written:?}");
    assert!(
        backup.stdout.contains(text(&written[0]).unwrap()),
        "{}",
        backup.output()
    );
    let key = master_key_path(&data);
    assert!(
        backup.stdout.contains(text(&key).unwrap()),
        "the reminder names the key file: {}",
        backup.output()
    );
    assert!(std::fs::metadata(&written[0]).unwrap().len() > 0);

    // The server still serves, and its own setup is untouched by the refused commands.
    let client = Client::new(addr).unwrap();
    client
        .setup(&setup_token(&data).unwrap(), PASSWORD)
        .await
        .unwrap();
    client.login(PASSWORD).await.unwrap();
    stopped(stop(running).await.unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn healthcheck_exits_0_against_a_running_server_and_1_otherwise() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let (running, addr) = serve(&dir, &data, "health").await.unwrap();
    let bound = addr.to_string();
    let healthy = cli(&[(BIND, &bound)], &["healthcheck"], None)
        .await
        .unwrap();
    assert_eq!(healthy.code, Some(0), "{}", healthy.output());
    // A server bound to every address is checked on loopback.
    let any = format!("0.0.0.0:{}", addr.port());
    let healthy = cli(&[(BIND, &any)], &["healthcheck"], None).await.unwrap();
    assert_eq!(healthy.code, Some(0), "{}", healthy.output());
    stopped(stop(running).await.unwrap());
    let gone = cli(&[(BIND, &bound)], &["healthcheck"], None)
        .await
        .unwrap();
    assert_eq!(gone.code, Some(1), "{}", gone.output());

    let unbound = cli(&[(BIND, "127.0.0.1:0")], &["healthcheck"], None)
        .await
        .unwrap();
    assert_eq!(unbound.code, Some(1), "{}", unbound.output());
    let invalid = cli(&[(BIND, "nowhere")], &["healthcheck"], None)
        .await
        .unwrap();
    assert_eq!(invalid.code, Some(1), "{}", invalid.output());
    assert!(invalid.stderr.contains(BIND), "{}", invalid.output());

    // A listener that never answers: the 2 s timeout ends the check.
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let silent_addr = silent.local_addr().unwrap().to_string();
    let started = SystemClock.now();
    let hung = cli(&[(BIND, &silent_addr)], &["healthcheck"], None)
        .await
        .unwrap();
    let took = SystemClock.now().saturating_duration_since(started);
    assert_eq!(hung.code, Some(1), "{}", hung.output());
    assert!(took >= Duration::from_millis(1_500), "{took:?}");
    assert!(took < Duration::from_secs(10), "{took:?}");
    drop(silent);
}

#[tokio::test(flavor = "multi_thread")]
async fn setup_url_prints_the_link_to_its_own_stdout_only() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let (running, addr) = serve(&dir, &data, "setup").await.unwrap();
    let token = setup_token(&data).unwrap();
    let env = [(DATA_DIR, text(&data).unwrap())];
    let ran = cli(&env, &["admin", "setup-url"], None).await.unwrap();
    assert_eq!(ran.code, Some(0), "{}", ran.output());
    assert_eq!(
        ran.stdout,
        format!("http://127.0.0.1:18080/setup?token={token}\n")
    );
    assert!(!ran.stderr.contains(&token), "{}", ran.output());
    let public = cli(
        &[
            (DATA_DIR, text(&data).unwrap()),
            (PUBLIC_URL, "https://alerts.example.com/pz/"),
        ],
        &["admin", "setup-url"],
        None,
    )
    .await
    .unwrap();
    assert_eq!(public.code, Some(0), "{}", public.output());
    assert_eq!(
        public.stdout,
        format!("https://alerts.example.com/pz/setup?token={token}\n")
    );
    assert!(
        !running.output().unwrap().contains(&token),
        "the token reached the server log"
    );

    let link = ran.stdout.trim_end();
    let from_link = link.rsplit_once("token=").unwrap().1;
    let client = Client::new(addr).unwrap();
    client.setup(from_link, PASSWORD).await.unwrap();
    let after = cli(&env, &["admin", "setup-url"], None).await.unwrap();
    assert_eq!(after.code, Some(1), "{}", after.output());
    assert!(after.stdout.is_empty(), "{}", after.output());
    stopped(stop(running).await.unwrap());
    assert!(!running_log_has(&dir, "setup", &token));
}

/// Whether the saved output of `run` holds `needle`.
fn running_log_has(dir: &TempDir, run: &str, needle: &str) -> bool {
    ["out", "err"].iter().any(|ext| {
        std::fs::read_to_string(dir.path().join(format!("{run}.{ext}")))
            .unwrap_or_default()
            .contains(needle)
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn set_password_creates_or_replaces_the_owner_password_from_stdin() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let env = [(DATA_DIR, text(&data).unwrap())];
    for refused in ["", "\n", "short\n", "elevenchars\n"] {
        let ran = cli(&env, &["admin", "set-password"], Some(refused))
            .await
            .unwrap();
        assert_eq!(ran.code, Some(1), "{refused:?}: {}", ran.output());
        assert!(ran.stderr.contains("12"), "{refused:?}: {}", ran.output());
    }
    let created = cli(
        &env,
        &["admin", "set-password"],
        Some(&format!("{PASSWORD}\n")),
    )
    .await
    .unwrap();
    assert_eq!(created.code, Some(0), "{}", created.output());
    assert!(!created.output().contains(PASSWORD));

    let (running, addr) = serve(&dir, &data, "owner").await.unwrap();
    assert!(
        !data.join(SETUP_TOKEN_FILE).exists(),
        "no setup link once the Owner exists"
    );
    let client = Client::new(addr).unwrap();
    client.login(PASSWORD).await.unwrap();
    stopped(stop(running).await.unwrap());

    let replaced = "a different long password";
    let ran = cli(&env, &["admin", "set-password"], Some(replaced))
        .await
        .unwrap();
    assert_eq!(ran.code, Some(0), "{}", ran.output());
    let (running, addr) = serve(&dir, &data, "replaced").await.unwrap();
    let client = Client::new(addr).unwrap();
    client.login(replaced).await.unwrap();
    assert!(
        client.login(PASSWORD).await.is_err(),
        "the old password still works"
    );
    stopped(stop(running).await.unwrap());
}

/// Checks a stopped `serve` exited 0.
fn stopped((code, output): (Option<i32>, String)) {
    assert_eq!(code, Some(0), "{output}");
}

/// The Owner's setup through the API: a source, an ingest key, a webhook destination whose secret
/// `fake` trusts, and a connector rule routed to it. Returns the key.
async fn configure(client: &Client, session: &Session, fake: &FakeWebhook) -> TestResult<String> {
    let auth = Auth::Session(session);
    let created = |reply: polyzing_e2e::app::Reply, what: &str| -> TestResult<Value> {
        if reply.status == 201 {
            Ok(reply.json())
        } else {
            Err(format!("{what}: {} {}", reply.status, reply.text()).into())
        }
    };
    let body = json!({"name": "restore"});
    let source = created(
        client
            .send(Method::POST, "/v1/sources", auth, Some(&body))
            .await?,
        "source",
    )?;
    let body = json!({"scopes": ["events:write"], "source": source["id"]});
    let key = created(
        client
            .send(Method::POST, "/v1/keys", auth, Some(&body))
            .await?,
        "key",
    )?;
    let body = json!({"kind": "webhook", "name": "Receiver", "config": {"url": fake.url("/hook")}});
    let hook = created(
        client
            .send(Method::POST, "/v1/destinations", auth, Some(&body))
            .await?,
        "destination",
    )?;
    fake.trust(hook["secret"].as_str().ok_or("no secret")?)?;
    let rule = json!({
        "schema": "polyzing.rule/v1",
        "name": "Deploys",
        "trigger": {"kind": "connector", "sources": {"ids": [source["id"]]}, "event_kinds": ["app.*"]},
        "severity": "from_event",
        "routes": [{"destination": hook["id"]}],
    });
    created(
        client
            .send(Method::POST, "/v1/rules", auth, Some(&rule))
            .await?,
        "rule",
    )?;
    Ok(key["key"].as_str().ok_or("no key")?.to_owned())
}

/// Posts one event titled `title` with `key` and returns the answer.
async fn post_event(client: &Client, key: &str, title: &str) -> TestResult<Value> {
    let event =
        json!({"kind": "app.deploy", "title": title, "severity": "warn", "dedup_key": title});
    let reply = client
        .send(Method::POST, "/v1/events", Auth::Key(key), Some(&event))
        .await?;
    if reply.status == 201 {
        Ok(reply.json())
    } else {
        Err(format!("event: {} {}", reply.status, reply.text()).into())
    }
}

/// The first request `fake` received after its first `after` whose body mentions `title`,
/// waiting for more until one does, at most [`DELIVERY`] for each.
async fn delivered(fake: &FakeWebhook, after: usize, title: &str) -> TestResult<Received> {
    let mut count = after + 1;
    loop {
        let received = timeout(DELIVERY, fake.wait_for(count)).await?;
        if let Some(found) = received
            .iter()
            .skip(after)
            .find(|request| String::from_utf8_lossy(&request.body).contains(title))
        {
            return Ok(found.clone());
        }
        count = received.len() + 1;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restored_backup_with_its_master_key_decrypts_a_destination_secret_and_serves_the_inbox()
{
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let fake = FakeWebhook::spawn(Arc::new(SystemClock)).await.unwrap();
    let (running, addr) = serve(&dir, &data, "original").await.unwrap();
    let client = Client::new(addr).unwrap();
    client
        .setup(&setup_token(&data).unwrap(), PASSWORD)
        .await
        .unwrap();
    let session = client.login(PASSWORD).await.unwrap();
    let key = configure(&client, &session, &fake).await.unwrap();
    // The receiver holds its answer until after the backup, so the backup catches the first
    // delivery under way and the restored server sends it again (at-least-once).
    fake.hold();
    post_event(&client, &key, "before-backup").await.unwrap();
    let sent = timeout(DELIVERY, fake.wait_for(1)).await.unwrap();
    assert_eq!(sent[0].verdict, Verdict::Verified);
    let body: Value = serde_json::from_slice(&sent[0].body).unwrap();
    let alert_id = body["alert_id"].as_str().unwrap().to_owned();
    let alerts = client
        .send(Method::GET, "/v1/alerts", Auth::Session(&session), None)
        .await
        .unwrap();
    assert_eq!(alerts.status, 200, "{}", alerts.text());
    assert!(alerts.text().contains(&alert_id), "{}", alerts.text());

    let backup = cli(&[(DATA_DIR, text(&data).unwrap())], &["backup"], None)
        .await
        .unwrap();
    assert_eq!(backup.code, Some(0), "{}", backup.output());
    fake.release();
    stopped(stop(running).await.unwrap());
    let written = backups(&data).unwrap();
    assert_eq!(written.len(), 1, "{written:?}");
    // Only what the restored server sends counts from here on.
    let restore_point = fake.received().len();
    assert_eq!(restore_point, 1, "the original server sent once");

    // Restore into a new data directory: the backup as the database, and the master key.
    let restored = dir.path().join("restored");
    let keys = master_key_path(&restored);
    std::fs::create_dir_all(keys.parent().unwrap()).unwrap();
    std::fs::copy(&written[0], restored.join("polyzing.db")).unwrap();
    std::fs::copy(master_key_path(&data), &keys).unwrap();
    let (running, addr) = serve(&dir, &restored, "restored").await.unwrap();
    let client = Client::new(addr).unwrap();
    let session = client.login(PASSWORD).await.unwrap();
    let alerts = client
        .send(Method::GET, "/v1/alerts", Auth::Session(&session), None)
        .await
        .unwrap();
    assert_eq!(alerts.status, 200, "{}", alerts.text());
    assert!(alerts.text().contains(&alert_id), "{}", alerts.text());
    // The key still verifies and the sealed webhook secret still signs.
    post_event(&client, &key, "after-restore").await.unwrap();
    let after = delivered(&fake, restore_point, "after-restore")
        .await
        .unwrap();
    assert_eq!(after.verdict, Verdict::Verified);
    // The delivery under way at the backup is sent again by the restored server.
    let resent = delivered(&fake, restore_point, "before-backup")
        .await
        .unwrap();
    assert_eq!(resent.verdict, Verdict::Verified);
    stopped(stop(running).await.unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn serve_gives_every_tenant_the_configured_limits() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let mut running = binary(&dir, &data)
        .unwrap()
        .env(RULES, "1")
        .serve("limited")
        .unwrap();
    let addr = running.listening(START).await.unwrap();
    let client = Client::new(addr).unwrap();
    client
        .setup(&setup_token(&data).unwrap(), PASSWORD)
        .await
        .unwrap();
    let session = client.login(PASSWORD).await.unwrap();
    let auth = Auth::Session(&session);
    let source = json!({"name": "limited"});
    let source = client
        .send(Method::POST, "/v1/sources", auth, Some(&source))
        .await
        .unwrap();
    assert_eq!(source.status, 201, "{}", source.text());
    let rule = |name: &str| {
        json!({
            "schema": "polyzing.rule/v1",
            "name": name,
            "trigger": {"kind": "connector", "sources": {"ids": [source.json()["id"]]}},
            "severity": "from_event",
            "routes": [],
        })
    };
    let first = client
        .send(Method::POST, "/v1/rules", auth, Some(&rule("first")))
        .await
        .unwrap();
    assert_eq!(first.status, 201, "{}", first.text());
    let second = client
        .send(Method::POST, "/v1/rules", auth, Some(&rule("second")))
        .await
        .unwrap();
    let problem = second.json();
    assert!(
        problem["type"]
            .as_str()
            .is_some_and(|kind| kind.ends_with("/limit-exceeded")),
        "{} {}",
        second.status,
        second.text()
    );
    assert_eq!(problem["kind"], "rules", "{problem}");
    assert_eq!(problem["max"], 1, "{problem}");
    stopped(stop(running).await.unwrap());
}

/// The migration [`forget_system_notices`] undoes, and the SQL that undoes it.
const UNDONE: &str = "0012_system_notices";

/// Makes migration [`UNDONE`] pending again on the database at `database`, as an older build
/// left it: its objects dropped and its record deleted, through the store's writer.
async fn forget_system_notices(database: &Path) -> TestResult<()> {
    let store = SqliteStore::open(database, Arc::new(SystemClock)).await?;
    let undone = store
        .writer()
        .run(WriteLane::Control, |tx, _| {
            tx.execute_batch(
                "DROP TRIGGER system_notices_raised;
                 DROP TABLE system_notices;
                 DELETE FROM schema_migrations WHERE name = '0012_system_notices';",
            )
            .map_err(|error| StoreError::Backend(error.into()))
        })
        .await;
    store.close().await?;
    Ok(undone?)
}

#[tokio::test(flavor = "multi_thread")]
async fn serve_backs_up_before_it_applies_pending_migrations() {
    assert!(
        MIGRATIONS
            .iter()
            .any(|migration| migration.name == UNDONE && !migration.is_stub()),
        "{UNDONE} is a written migration of this build"
    );
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let env = [(DATA_DIR, text(&data).unwrap())];
    let (running, _) = serve(&dir, &data, "first").await.unwrap();
    stopped(stop(running).await.unwrap());
    assert!(
        backups(&data).unwrap().is_empty(),
        "nothing to migrate, no backup"
    );
    forget_system_notices(&data.join("polyzing.db"))
        .await
        .unwrap();
    let check = cli(&env, &["migrate", "--check"], None).await.unwrap();
    assert_eq!(
        check.stdout,
        format!("pending migrations:\n  {UNDONE}\n"),
        "{}",
        check.output()
    );

    let (running, _) = serve(&dir, &data, "upgraded").await.unwrap();
    let written = backups(&data).unwrap();
    assert_eq!(written.len(), 1, "{written:?}");
    assert!(
        running
            .stdout()
            .unwrap()
            .contains(text(&written[0]).unwrap()),
        "the log names the backup: {}",
        running.output().unwrap()
    );
    stopped(stop(running).await.unwrap());
    let check = cli(&env, &["migrate", "--check"], None).await.unwrap();
    assert!(
        check.stdout.contains("no pending migrations"),
        "{}",
        check.output()
    );

    // The backup is the database from before the migration: migrating a copy applies exactly it.
    let restored = dir.path().join("restored");
    std::fs::create_dir(&restored).unwrap();
    let copy = restored.join("polyzing.db");
    std::fs::copy(&written[0], &copy).unwrap();
    // A backup is in rollback mode: --check reads it as it is and writes nothing.
    let before = std::fs::read(&copy).unwrap();
    let check = cli(
        &[(DATA_DIR, text(&restored).unwrap())],
        &["migrate", "--check"],
        None,
    )
    .await
    .unwrap();
    assert_eq!(check.code, Some(0), "{}", check.output());
    assert_eq!(
        check.stdout,
        format!("pending migrations:\n  {UNDONE}\n"),
        "{}",
        check.output()
    );
    assert_eq!(std::fs::read(&copy).unwrap(), before, "--check wrote");
    let mut left: Vec<String> = std::fs::read_dir(&restored)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    left.sort();
    assert_eq!(
        left,
        ["polyzing.db"],
        "no -wal, -shm, -journal or lock file"
    );
    let migrated = cli(&[(DATA_DIR, text(&restored).unwrap())], &["migrate"], None)
        .await
        .unwrap();
    assert_eq!(migrated.code, Some(0), "{}", migrated.output());
    assert!(
        migrated.stdout.contains(&format!("Applied: {UNDONE}")),
        "{}",
        migrated.output()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn serve_recovers_a_first_start_interrupted_before_migrating() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir(&data).unwrap();
    // The first start made the master key and switched the new database to WAL, then stopped.
    keys::load_or_create(&data).unwrap();
    let database = data.join("polyzing.db");
    let writer = Writer::spawn(&database, Seq::ZERO).unwrap();
    writer.shutdown().await.unwrap();
    let before = std::fs::read(&database).unwrap();
    let env = [(DATA_DIR, text(&data).unwrap())];
    let check = cli(&env, &["migrate", "--check"], None).await.unwrap();
    assert_eq!(check.code, Some(0), "{}", check.output());
    for migration in MIGRATIONS.iter().filter(|migration| !migration.is_stub()) {
        assert!(check.stdout.contains(migration.name), "{}", check.output());
    }
    assert_eq!(std::fs::read(&database).unwrap(), before, "--check wrote");

    let (running, addr) = serve(&dir, &data, "recovered").await.unwrap();
    assert_eq!(
        backups(&data).unwrap().len(),
        1,
        "a backup before migrating"
    );
    let client = Client::new(addr).unwrap();
    client
        .setup(&setup_token(&data).unwrap(), PASSWORD)
        .await
        .unwrap();
    client.login(PASSWORD).await.unwrap();
    stopped(stop(running).await.unwrap());
    let check = cli(&env, &["migrate", "--check"], None).await.unwrap();
    assert!(
        check.stdout.contains("no pending migrations"),
        "{}",
        check.output()
    );
}

/// The unit file as shipped.
const UNIT: &str = include_str!("../../../../docs/polyzing.service");

#[test]
fn the_systemd_unit_restarts_on_failure_and_on_exit_75() {
    let lines: Vec<&str> = UNIT.lines().map(str::trim).collect();
    for wanted in [
        "Restart=on-failure",
        "RestartForceExitStatus=75",
        "ExecStart=/usr/local/bin/polyzing serve",
        "EnvironmentFile=-/etc/polyzing/polyzing.env",
        "UMask=0077",
        "NoNewPrivileges=yes",
        "CapabilityBoundingSet=",
        "ProtectSystem=strict",
        "ProtectProc=invisible",
        "ProtectClock=yes",
        "ProtectHostname=yes",
        "ProtectKernelLogs=yes",
        "RestrictNamespaces=yes",
        "RestrictRealtime=yes",
        "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
        "MemoryDenyWriteExecute=yes",
        "RemoveIPC=yes",
        "SystemCallArchitectures=native",
        "SystemCallFilter=@system-service",
    ] {
        assert!(lines.contains(&wanted), "{wanted} missing");
    }
    // The CLI runs as the service does: its user, its environment file, output kept off the
    // journal.
    for wanted in [
        "systemd-run --pipe",
        "-p User=polyzing",
        "-p EnvironmentFile=-/etc/polyzing/polyzing.env",
    ] {
        assert!(
            UNIT.contains(wanted),
            "{wanted} missing from the instructions"
        );
    }
    let Ok(found) = Process::new("systemd-analyze").arg("--version").output() else {
        eprintln!("NOTICE: systemd-analyze is not installed; the unit was not verified");
        return;
    };
    assert!(found.status.success());
    let dir = TempDir::new().unwrap();
    let unit = dir.path().join("polyzing.service");
    // verify needs the program to exist: the one just built stands in for the installed one.
    std::fs::write(
        &unit,
        UNIT.replace("/usr/local/bin/polyzing", env!("CARGO_BIN_EXE_polyzing")),
    )
    .unwrap();
    let verified = Process::new("systemd-analyze")
        .arg("verify")
        .arg(&unit)
        .output()
        .unwrap();
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&verified.stdout),
        String::from_utf8_lossy(&verified.stderr)
    );
    assert!(verified.status.success(), "{said}");
    assert!(!said.contains("polyzing.service"), "{said}");
}
