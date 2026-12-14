//! U45a and U45b: the sources component in the normal wiring, every Polymarket URL and the RPC
//! pointed at fakes.
//!
//! With zero rules nothing connects, however long the app runs; adding, pausing, shadowing and
//! deleting a rule starts and stops the parts it needs, the chain task, the reconciler and the
//! failover included; a shutdown with parts running ends cleanly, closes them and keeps what they
//! put on the facts lane; a wallet followed through the API has its open alert delivered to the
//! fake Discord, from a chain modelled on the fake RPC, and audited an hour after its seeding;
//! health and `/readyz` follow the chain, and read off the parts a switched-off wallet stream
//! leaves with nothing to serve; the failover poller counts the chain quiet from the first
//! demand; and the RPC section refuses plain schemes off loopback and gives dRPC's keyless
//! endpoint its CU plan.
//!
//! U45f: a book rule made through the API subscribes its token on the fake CLOB, and a pushed
//! fall of its best bid opens an alert at the fake Discord; deleting it closes the socket;
//! editing it keeps the socket and moves its registrations with no stale-version edge; and a
//! shadow book rule records its crossing as a shadow suppression and sends nothing.

#![cfg(test)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use polyzing_app::config::core::{BIND, DATA_DIR, DATABASE_FILE};
use polyzing_app::config::discord::PROXY as DISCORD_PROXY;
use polyzing_app::config::sources::{
    CLOB_URL, CLOB_WS_URL, CONTRACTS_FILE, DATA_API_URL, GAMMA_URL, RPC_HOT, RPC_HTTPS, RPC_WSS,
    SOURCES, SourcesConfig,
};
use polyzing_app::config::{Config, ConfigError, Env};
use polyzing_core::clock::{Clock, SystemClock, UtcMillis};
use polyzing_core::rules::firing::Suppression;
use polyzing_core::seams::{CursorKey, GammaOrder, SourceCursor, SourcePart};
use polyzing_e2e::app::{Auth, Client, HarnessError, InProcess, Method, Session};
use polyzing_e2e::replay::in_process_idle;
use polyzing_e2e::scenario::{discord_url, wait_for};
use polyzing_store::chain::ChainStore as _;
use polyzing_store::markets::SourceCursors as _;
use polyzing_store::rules::RuleStateStore as _;
use polyzing_store::tenancy::TenantStore as _;
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::fake_clob::FakeClob;
use polyzing_testkit::fake_data_api::{FakeDataApi, Reply, Request};
use polyzing_testkit::fake_discord::FakeDiscord;
use polyzing_testkit::fake_gamma::FakeGamma;
use polyzing_testkit::fake_rpc::{FakeRpc, RpcReply};
use polyzing_testkit::tempdir::TempDir;
use serde_json::{Value, json};
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use crate::u25a_skeleton::PASSWORD;

/// The longest a part may take to start or stop, in real time.
const PATIENCE: Duration = Duration::from_secs(30);

/// How long a test watches, in real time, for a connection that must not come.
const QUIET: Duration = Duration::from_secs(2);

/// The market the resolution rule watches.
const WATCHED: &str = "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

/// A Gamma `/markets/keyset` page recorded by U2F.
const GAMMA_PAGE: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../polyzing-testkit/fixtures/gamma/markets_keyset_updated_p1.json"
));

/// The health page's note for a catalogue whose rounds keep failing.
const FAILED_ROUNDS: &str = "catalogue rounds in a row failed";

/// The recorded page as the last one.
fn keyset_page() -> Vec<u8> {
    let mut page: Value = serde_json::from_slice(GAMMA_PAGE).unwrap();
    page["next_cursor"] = Value::Null;
    serde_json::to_vec(&page).unwrap()
}

fn answer(status: u16, body: Vec<u8>) -> Reply {
    Reply::Body {
        status,
        headers: Vec::new(),
        body,
    }
}

/// The ordering a Gamma read asked for.
fn order(request: &Request) -> Option<String> {
    request
        .query
        .iter()
        .find(|(name, _)| name == "order")
        .map(|(_, value)| value.clone())
}

/// A fake for every Polymarket URL and both RPC endpoints.
struct Fakes {
    data: FakeDataApi,
    gamma: FakeGamma,
    clob: FakeClob,
    rpc: FakeRpc,
    /// The RPC's socket endpoint, relayed so each socket the app opens counts, calls or not.
    rpc_sockets: Relay,
}

/// A loopback relay to a socket endpoint that counts the connections it accepts.
struct Relay {
    addr: SocketAddr,
    accepted: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Relay {
    /// Relays to `target`, a `ws://` URL on loopback.
    async fn spawn(target: &str) -> Self {
        let target = target.trim_start_matches("ws://").to_owned();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&accepted);
        let task = tokio::spawn(async move {
            while let Ok((mut inbound, _)) = listener.accept().await {
                counted.fetch_add(1, Ordering::SeqCst);
                let target = target.clone();
                tokio::spawn(async move {
                    if let Ok(mut outbound) = TcpStream::connect(&target).await {
                        // Either side closing ends the relay; how it ended says nothing here.
                        let _ = copy_bidirectional(&mut inbound, &mut outbound).await;
                    }
                });
            }
        });
        Self {
            addr,
            accepted,
            task,
        }
    }

    fn ws_url(&self) -> String {
        format!("ws://{}", self.addr)
    }

    fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Fakes {
    async fn spawn(clock: Arc<dyn Clock>) -> Self {
        let gamma = FakeGamma::spawn().await.unwrap();
        // Every connection the app opens must show up as a request.
        gamma.set_resets(false);
        let clob = FakeClob::spawn(Arc::clone(&clock)).await.unwrap();
        let rpc = FakeRpc::spawn(clock).await.unwrap();
        let rpc_sockets = Relay::spawn(&rpc.ws_url()).await;
        Self {
            data: FakeDataApi::spawn().await.unwrap(),
            gamma,
            clob,
            rpc,
            rpc_sockets,
        }
    }

    fn env(&self, data: &Path) -> Vec<(&'static str, String)> {
        vec![
            (DATA_DIR, data.to_str().unwrap().to_owned()),
            (BIND, "127.0.0.1:0".to_owned()),
            (DATA_API_URL, self.data.origin()),
            (GAMMA_URL, self.gamma.origin()),
            (CLOB_URL, self.clob.rest_origin()),
            (CLOB_WS_URL, self.clob.ws_url()),
            (RPC_WSS, self.rpc_sockets.ws_url()),
            (RPC_HTTPS, self.rpc.http_url()),
        ]
    }

    /// The CLOB sockets open now: the lifecycle socket subscribes no token. A `PONG` is the
    /// frame every socket takes without effect.
    fn lifecycle_sockets(&self) -> usize {
        self.clob.send(
            |messages| {
                messages.first().is_some_and(|first| {
                    first["custom_feature_enabled"] == json!(true)
                        && first["assets_ids"] == json!([])
                })
            },
            "PONG",
        )
    }

    /// What reached any fake, or `None` when nothing did.
    fn reached(&self) -> Option<String> {
        let open = self.clob.send(|_| true, "PONG");
        let seen = [
            ("data api requests", self.data.requests().len()),
            ("gamma requests", self.gamma.requests().len()),
            ("clob requests", self.clob.requests().len()),
            ("clob messages", self.clob.messages().len()),
            ("clob sockets", open),
            ("rpc calls", self.rpc.calls().len()),
            ("rpc sockets", self.rpc_sockets.accepted()),
        ];
        let reached: Vec<String> = seen
            .iter()
            .filter(|(_, count)| *count > 0)
            .map(|(what, count)| format!("{what}: {count}"))
            .collect();
        (!reached.is_empty()).then(|| reached.join(", "))
    }
}

/// The app, its client and the Owner's session.
struct App {
    app: InProcess,
    client: Client,
    session: Session,
}

async fn start(fakes: &Fakes, data: &Path, clock: Arc<dyn Clock>) -> App {
    start_with(fakes, data, clock, &[]).await
}

/// The app with `extra` variables besides the fakes'.
async fn start_with(
    fakes: &Fakes,
    data: &Path,
    clock: Arc<dyn Clock>,
    extra: &[(&'static str, &str)],
) -> App {
    let mut env = fakes.env(data);
    env.extend(
        extra
            .iter()
            .map(|(name, value)| (*name, (*value).to_owned())),
    );
    let app = InProcess::start(env, clock).await.unwrap();
    let client = Client::new(app.addr()).unwrap();
    let token = std::fs::read_to_string(data.join("setup-token")).unwrap();
    client.setup(token.trim_end(), PASSWORD).await.unwrap();
    let session = client.login(PASSWORD).await.unwrap();
    App {
        app,
        client,
        session,
    }
}

impl App {
    async fn call(&self, method: Method, path: &str, body: Option<&Value>, status: u16) -> Value {
        let reply = self
            .client
            .send(method, path, Auth::Session(&self.session), body)
            .await
            .unwrap();
        assert_eq!(reply.status, status, "{path}: {}", reply.text());
        if status == 204 {
            Value::Null
        } else {
            reply.json()
        }
    }

    /// Creates a rule on new markets, which needs the lifecycle socket and the catalogue;
    /// paused when `enabled` is false. Returns its id.
    async fn new_markets_rule(&self, enabled: bool) -> String {
        let body = json!({
            "schema": "polyzing.rule/v1",
            "name": "New markets",
            "enabled": enabled,
            "trigger": {"kind": "market.created"},
            "routes": [],
        });
        let rule = self.call(Method::POST, "/v1/rules", Some(&body), 201).await;
        rule["id"].as_str().unwrap().to_owned()
    }

    /// Creates a rule on the resolution of one market, which the `/v2/resolutions` poller asks
    /// about.
    async fn resolution_rule(&self) {
        let body = json!({
            "schema": "polyzing.rule/v1",
            "name": "Resolving",
            "trigger": {"kind": "market.resolution", "markets": {"ids": [WATCHED]}},
            "routes": [],
        });
        self.call(Method::POST, "/v1/rules", Some(&body), 201).await;
    }

    /// Creates a rule on a token's best bid, which needs book shards.
    async fn book_rule(&self) {
        let body = json!({
            "schema": "polyzing.rule/v1",
            "name": "Bid falling",
            "trigger": {
                "kind": "book.price_move",
                "tokens": {"ids": ["12345"]},
                "price": "best_bid",
                "direction": "down",
                "delta": "0.05",
                "window": "1m",
            },
            "routes": [],
        });
        self.call(Method::POST, "/v1/rules", Some(&body), 201).await;
    }

    /// Creates a rule on a followed wallet's new positions, which needs only the chain parts;
    /// returns its id.
    async fn wallet_rule(&self) -> String {
        let body = json!({
            "schema": "polyzing.rule/v1",
            "name": "Whale opens",
            "trigger": {
                "kind": "position.changed",
                "wallets": {"ids": ["0x1111111111111111111111111111111111111111"]},
                "actions": ["open"],
            },
            "routes": [],
        });
        let rule = self.call(Method::POST, "/v1/rules", Some(&body), 201).await;
        rule["id"].as_str().unwrap().to_owned()
    }

    /// `/readyz`'s status.
    async fn readiness(&self) -> u16 {
        self.client
            .send(Method::GET, "/readyz", Auth::Anonymous, None)
            .await
            .unwrap()
            .status
    }

    /// Waits until `/readyz` answers `status`.
    async fn ready_is(&self, status: u16) {
        wait_for(PATIENCE, "the readiness", async || {
            let now = self.readiness().await;
            Ok(if now == status {
                Ok(())
            } else {
                Err(format!("{now}"))
            })
        })
        .await
        .unwrap();
    }

    /// Moves `manual` on a second at a time, so health checks run, until `/readyz` answers
    /// `status`.
    async fn ready_as_time_passes(&self, manual: &ManualClock, status: u16) {
        wait_for(PATIENCE, "the readiness", async || {
            manual.advance(Duration::from_secs(1));
            real_pause(Duration::from_millis(100)).await;
            let now = self.readiness().await;
            Ok(if now == status {
                Ok(())
            } else {
                Err(format!("{now}"))
            })
        })
        .await
        .unwrap();
    }

    /// Moves `manual` on until the health page shows `text`.
    async fn page_shows_as_time_passes(&self, manual: &ManualClock, text: &str) {
        wait_for(PATIENCE, "the health page", async || {
            manual.advance(Duration::from_secs(2));
            real_pause(Duration::from_millis(100)).await;
            Ok(if self.health_page().await.contains(text) {
                Ok(())
            } else {
                Err(format!("no {text:?} yet"))
            })
        })
        .await
        .unwrap();
    }

    /// Searches markets as a picker does; returns the status.
    async fn search(&self, text: &str) -> u16 {
        let path = format!("/v1/markets?q={text}");
        self.client
            .send(Method::GET, &path, Auth::Session(&self.session), None)
            .await
            .unwrap()
            .status
    }

    /// The health page.
    async fn health_page(&self) -> String {
        let reply = self
            .client
            .send(Method::GET, "/health", Auth::Session(&self.session), None)
            .await
            .unwrap();
        assert_eq!(reply.status, 200, "{}", reply.text());
        reply.text()
    }

    async fn set_status(&self, rule: &str, status: &str) {
        let body = json!({"status": status});
        let path = format!("/v1/rules/{rule}/status");
        self.call(Method::POST, &path, Some(&body), 200).await;
    }

    async fn stop(self) {
        self.app.stop().await.unwrap().unwrap();
    }
}

async fn real_pause(duration: Duration) {
    SystemClock
        .sleep_until(SystemClock.now().saturating_add(duration))
        .await;
}

/// Waits until `count` lifecycle sockets are open.
async fn lifecycle_sockets(fakes: &Fakes, count: usize) {
    wait_for(PATIENCE, "lifecycle socket count", async || {
        let open = fakes.lifecycle_sockets();
        Ok(if open == count {
            Ok(())
        } else {
            Err(format!("{open} open"))
        })
    })
    .await
    .unwrap();
}

/// Waits until Gamma has had a request.
async fn gamma_asked(fakes: &Fakes) {
    wait_for(PATIENCE, "Gamma request", async || {
        Ok(if fakes.gamma.requests().is_empty() {
            Err("none".to_owned())
        } else {
            Ok(())
        })
    })
    .await
    .unwrap();
}

fn manual() -> (ManualClock, Arc<dyn Clock>) {
    let manual = ManualClock::new(UtcMillis::from_millis(1_796_181_499_946));
    let clock: Arc<dyn Clock> = Arc::new(manual.clone());
    (manual, clock)
}

#[tokio::test(flavor = "multi_thread")]
async fn with_zero_rules_no_connection_reaches_any_fake() {
    let dir = TempDir::new().unwrap();
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let fakes = Fakes::spawn(Arc::clone(&clock)).await;
    let app = start(&fakes, &dir.path().join("data"), clock).await;
    let ready = app
        .client
        .send(Method::GET, "/readyz", Auth::Anonymous, None)
        .await
        .unwrap();
    assert_eq!(ready.status, 200, "{}", ready.text());
    real_pause(QUIET).await;
    assert_eq!(fakes.reached(), None);
    app.stop().await;
    assert_eq!(fakes.reached(), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn adding_and_deleting_a_rule_starts_and_stops_the_parts_it_needs() {
    let dir = TempDir::new().unwrap();
    let (manual, clock) = manual();
    let fakes = Fakes::spawn(Arc::clone(&clock)).await;
    let app = start(&fakes, &dir.path().join("data"), clock).await;

    let rule = app.new_markets_rule(true).await;
    lifecycle_sockets(&fakes, 1).await;
    gamma_asked(&fakes).await;
    // Neither the chain, the Data API nor book shards serve a new-markets rule.
    assert!(fakes.rpc.calls().is_empty());
    assert!(fakes.data.requests().is_empty());
    assert!(fakes.clob.requests().is_empty());

    app.call(Method::DELETE, &format!("/v1/rules/{rule}"), None, 204)
        .await;
    lifecycle_sockets(&fakes, 0).await;
    // The catalogue stopped with the socket: its next poll would come 10 s on.
    let asked = fakes.gamma.requests().len();
    manual.advance(Duration::from_secs(60));
    real_pause(QUIET).await;
    assert_eq!(fakes.gamma.requests().len(), asked);
    assert_eq!(fakes.lifecycle_sockets(), 0);
    app.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn shadow_rules_count_as_demand() {
    let dir = TempDir::new().unwrap();
    let (_manual, clock) = manual();
    let fakes = Fakes::spawn(Arc::clone(&clock)).await;
    let app = start(&fakes, &dir.path().join("data"), clock).await;

    let rule = app.new_markets_rule(false).await;
    real_pause(QUIET).await;
    assert_eq!(fakes.reached(), None, "a paused rule needs nothing");

    app.set_status(&rule, "shadow").await;
    lifecycle_sockets(&fakes, 1).await;
    gamma_asked(&fakes).await;

    app.set_status(&rule, "paused").await;
    lifecycle_sockets(&fakes, 0).await;
    app.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn shutdown_with_parts_running_leaves_no_pending_batch() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let (manual, clock) = manual();
    let fakes = Fakes::spawn(Arc::clone(&clock)).await;
    let mut page: Value = serde_json::from_slice(GAMMA_PAGE).unwrap();
    page["next_cursor"] = Value::Null;
    let page = serde_json::to_vec(&page).unwrap();
    fakes.gamma.on("/markets/keyset", move |_| Reply::Body {
        status: 200,
        headers: Vec::new(),
        body: page.clone(),
    });
    let app = start(&fakes, &data, Arc::clone(&clock)).await;
    app.new_markets_rule(true).await;
    gamma_asked(&fakes).await;
    // The catalogue's first round ends when Gamma hears nothing more: its watermarks are on the
    // facts lane then, behind the round's facts.
    let mut asked = 0;
    wait_for(PATIENCE, "the catalogue's first round to end", async || {
        let now = fakes.gamma.requests().len();
        let settled = now == asked;
        asked = now;
        real_pause(Duration::from_millis(500)).await;
        Ok(if settled {
            Ok(())
        } else {
            Err(format!("{now} requests"))
        })
    })
    .await
    .unwrap();
    // The engine drains its lanes before the sources stop, and no sources task may end first.
    // What this cannot prove: the engine takes each facts-lane item as it arrives and commits
    // it at once, and the catalogue awaits every send, so no item is reliably still pending at
    // stop, and a shutdown without the engine's final drain passes as well. It proves a clean
    // stop with parts running: the catalogue halted, every socket closed, and what the catalogue
    // put on the lane, its watermark behind its facts, committed.
    app.stop().await;
    assert_eq!(fakes.lifecycle_sockets(), 0);
    // The catalogue stopped with the app: its polls, 10 s apart, would go on otherwise, since a
    // poll that finds nothing newer sends nothing that could find the engine gone.
    let asked = fakes.gamma.requests().len();
    manual.advance(Duration::from_secs(60));
    real_pause(QUIET).await;
    assert_eq!(fakes.gamma.requests().len(), asked);

    // What the catalogue put on the facts lane is committed: its watermark, behind its facts.
    let store = SqliteStore::open(&data.join(DATABASE_FILE), clock)
        .await
        .unwrap();
    let cursors = store
        .source_cursors(&[CursorKey::GammaWatermark(GammaOrder::UpdatedAt)])
        .await
        .unwrap();
    store.close().await.unwrap();
    assert!(
        matches!(
            cursors.as_slice(),
            [SourceCursor::GammaWatermark {
                order: GammaOrder::UpdatedAt,
                ..
            }]
        ),
        "{cursors:?}"
    );
}

/// The `/v2/resolutions` requests the Data API fake has had.
fn resolution_polls(fakes: &Fakes) -> usize {
    fakes
        .data
        .requests()
        .iter()
        .filter(|request| request.path == "/v2/resolutions")
        .count()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_resolutions_poller_asks_about_watched_markets() {
    let dir = TempDir::new().unwrap();
    let (manual, clock) = manual();
    let fakes = Fakes::spawn(Arc::clone(&clock)).await;
    let app = start(&fakes, &dir.path().join("data"), clock).await;
    app.resolution_rule().await;
    wait_for(PATIENCE, "a resolutions poll", async || {
        manual.advance(Duration::from_secs(31));
        real_pause(Duration::from_millis(250)).await;
        Ok(if resolution_polls(&fakes) == 0 {
            Err("none".to_owned())
        } else {
            Ok(())
        })
    })
    .await
    .unwrap();
    app.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn switching_resolutions_off_stops_its_poller() {
    let dir = TempDir::new().unwrap();
    let (manual, clock) = manual();
    let fakes = Fakes::spawn(Arc::clone(&clock)).await;
    let allowed = [(SOURCES, "gamma_catalogue,clob_lifecycle")];
    let app = start_with(&fakes, &dir.path().join("data"), clock, &allowed).await;
    app.resolution_rule().await;
    // Four poll ticks of 30 s; the enabled poller asks at each.
    for _ in 0..4 {
        manual.advance(Duration::from_secs(31));
        real_pause(Duration::from_millis(500)).await;
    }
    assert_eq!(resolution_polls(&fakes), 0);
    app.stop().await;
}

/// What a resolution rule needs that this build runs: the chain parts it also needs are
/// switched off, so readiness turns on the poller alone.
const RESOLUTION_PARTS: &str = "resolutions,gamma_catalogue,clob_lifecycle";

/// The health page's note for a demanded poller with no successful poll since the demand
/// began, and fewer than three failed ones.
const FIRST_POLL: &str = "waiting for the first poll";

/// The health page's note for a poller whose polls keep failing.
const FAILED_POLLS: &str = "3 resolutions polls in a row failed";

/// How the fake `/v2/resolutions` answers: held (no answer until the client gives up), with
/// an empty page, or with a server error.
const HELD: u32 = 0;
const ANSWERED: u32 = 1;
const FAILING: u32 = 2;

/// How long a held poll lasts on the manual clock: the Polymarket client's total timeout.
const HELD_POLL_ENDS: Duration = Duration::from_secs(10);

/// Moves `manual` on a second at a time, so health checks and polls run, until `done` holds
/// for the app; patient enough for several 30 s poll periods on a loaded host.
async fn as_polls_pass(
    app: &App,
    manual: &ManualClock,
    what: &str,
    done: impl AsyncFn(&App) -> bool,
) {
    wait_for(Duration::from_secs(180), what, async || {
        manual.advance(Duration::from_secs(1));
        real_pause(Duration::from_millis(100)).await;
        Ok(if done(app).await {
            Ok(())
        } else {
            Err("not yet".to_owned())
        })
    })
    .await
    .unwrap();
}

/// Whether only the poller holds readiness back, waiting for its first poll.
async fn only_the_poller_waits(app: &App) -> bool {
    let page = app.health_page().await;
    page.contains(FIRST_POLL)
        && !page.contains("syncing")
        && !page.contains("connecting")
        && app.readiness().await == 503
}

#[tokio::test(flavor = "multi_thread")]
async fn a_resolution_rule_is_ready_after_a_successful_poll_and_not_after_three_failed_ones() {
    let dir = TempDir::new().unwrap();
    let (manual, clock) = manual();
    let fakes = Fakes::spawn(Arc::clone(&clock)).await;
    let page = keyset_page();
    fakes
        .gamma
        .on("/markets/keyset", move |_| answer(200, page.clone()));
    let gate = Arc::new(AtomicU32::new(HELD));
    let answering = Arc::clone(&gate);
    fakes.data.on("/v2/resolutions", move |_| {
        match answering.load(Ordering::SeqCst) {
            HELD => Reply::Hang,
            ANSWERED => answer(200, br#"{"data":[]}"#.to_vec()),
            _ => answer(500, b"{}".to_vec()),
        }
    });
    let app = start_with(
        &fakes,
        &dir.path().join("data"),
        clock,
        &[(SOURCES, RESOLUTION_PARTS)],
    )
    .await;
    let started = manual.now();
    app.resolution_rule().await;
    lifecycle_sockets(&fakes, 1).await;
    // The catalogue's first round runs at once, in real time, and ends with its closedTime read.
    wait_for(PATIENCE, "the catalogue's first round", async || {
        let read = fakes
            .gamma
            .requests()
            .iter()
            .any(|request| order(request).as_deref() == Some("closedTime"));
        Ok(if read {
            Ok(())
        } else {
            Err("not yet".to_owned())
        })
    })
    .await
    .unwrap();

    // No resolutions poll can end before this observation. The rule exists before the clock
    // first moves, so every poll from then on asks about its market and is held: it ends only
    // once its 10 s timeout passes on the manual clock, and the poller's next poll is 30 s after
    // its first. So the clock stays under 10 s past the rule here, a second at a time, each
    // check given real time to show.
    let mut waiting = false;
    while !waiting {
        let elapsed = manual.now().saturating_duration_since(started);
        assert!(
            elapsed + Duration::from_secs(1) < HELD_POLL_ENDS,
            "only the poller should wait by now: {}",
            app.health_page().await
        );
        manual.advance(Duration::from_secs(1));
        waiting = wait_for(
            Duration::from_secs(3),
            "only the poller to hold readiness back",
            async || {
                Ok(if only_the_poller_waits(&app).await {
                    Ok(())
                } else {
                    Err("not yet".to_owned())
                })
            },
        )
        .await
        .is_ok();
    }

    // Readiness waits for resolutions alone, so a 200 is the poller's first successful poll.
    gate.store(ANSWERED, Ordering::SeqCst);
    as_polls_pass(&app, &manual, "a successful poll", async |app| {
        app.readiness().await == 200
    })
    .await;

    // Counted before the switch, so a poll already in flight can only add to the three.
    let before = resolution_polls(&fakes);
    gate.store(FAILING, Ordering::SeqCst);
    as_polls_pass(&app, &manual, "three failed polls", async |app| {
        app.health_page().await.contains(FAILED_POLLS)
    })
    .await;
    assert_eq!(app.readiness().await, 503);
    assert!(resolution_polls(&fakes) >= before + 3);
    app.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_book_rule_runs_its_book_shard_without_blaming_the_config() {
    let dir = TempDir::new().unwrap();
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let fakes = Fakes::spawn(Arc::clone(&clock)).await;
    // The catalogue a book rule also needs completes its rounds, so readiness turns on the books.
    let page = keyset_page();
    fakes
        .gamma
        .on("/markets/keyset", move |_| answer(200, page.clone()));
    let app = start(&fakes, &dir.path().join("data"), clock).await;
    app.ready_is(200).await;
    // A token's book needs book shards, which this build runs: the shard subscribes the token.
    app.book_rule().await;
    until("the token's subscription", || {
        fakes.book_sockets(BOOK_TOKEN) == 1
    })
    .await;
    let page = app.health_page().await;
    assert!(!page.contains("off (POLYZING_SOURCES)"), "{page}");
    assert!(!page.contains("not available in this build"), "{page}");
    // Served, the book rule is ready: health reads its shard healthy, and the catalogue synced.
    wait_for(PATIENCE, "book shards read healthy", async || {
        let page = app.health_page().await;
        let books = page
            .split("<code>clob_books</code>")
            .nth(1)
            .and_then(|row| row.split("</tr>").next())
            .unwrap_or_default()
            .to_owned();
        Ok(if books.contains("<td>healthy</td>") {
            Ok(())
        } else {
            Err(books)
        })
    })
    .await
    .unwrap();
    app.ready_is(200).await;
    app.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_catalogue_is_not_ready_while_its_rounds_fail() {
    let dir = TempDir::new().unwrap();
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let fakes = Fakes::spawn(Arc::clone(&clock)).await;
    // Gamma answers every request 404: no round completes.
    let app = start(&fakes, &dir.path().join("data"), clock).await;
    app.new_markets_rule(true).await;
    lifecycle_sockets(&fakes, 1).await;
    gamma_asked(&fakes).await;
    // Past a few health checks, 1 s apart: the socket is up, so only the catalogue holds it back.
    real_pause(Duration::from_millis(2_500)).await;
    for _ in 0..4 {
        assert_eq!(app.readiness().await, 503);
        real_pause(Duration::from_millis(500)).await;
    }
    app.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_catalogue_is_ready_once_a_round_completes() {
    let dir = TempDir::new().unwrap();
    let (manual, clock) = manual();
    let fakes = Fakes::spawn(Arc::clone(&clock)).await;
    let held = Arc::new(AtomicBool::new(true));
    let holding = Arc::clone(&held);
    let page = keyset_page();
    fakes.gamma.on("/markets/keyset", move |_| {
        if holding.load(Ordering::SeqCst) {
            answer(500, b"{}".to_vec())
        } else {
            answer(200, page.clone())
        }
    });
    let app = start(&fakes, &dir.path().join("data"), clock).await;
    app.new_markets_rule(true).await;
    lifecycle_sockets(&fakes, 1).await;
    // Health has the rule, the socket is up, and no round has completed.
    app.ready_as_time_passes(&manual, 503).await;
    held.store(false, Ordering::SeqCst);
    app.ready_as_time_passes(&manual, 200).await;
    app.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_empty_first_sync_is_neither_ready_nor_searchable() {
    let dir = TempDir::new().unwrap();
    let (manual, clock) = manual();
    let fakes = Fakes::spawn(Arc::clone(&clock)).await;
    fakes.gamma.on("/markets/keyset", |_| {
        answer(200, br#"{"markets":[],"next_cursor":null}"#.to_vec())
    });
    let app = start(&fakes, &dir.path().join("data"), clock).await;
    // A picker's search is the only demand; Gamma lists no market, so nothing syncs.
    app.search("rain").await;
    gamma_asked(&fakes).await;
    for _ in 0..4 {
        manual.advance(Duration::from_secs(10));
        real_pause(Duration::from_millis(150)).await;
    }
    for _ in 0..3 {
        manual.advance(Duration::from_secs(1));
        real_pause(Duration::from_millis(250)).await;
        let both = (app.readiness().await, app.search("rain").await);
        assert_eq!(both, (503, 503), "readiness and search");
    }
    app.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_first_market_seen_by_a_poll_after_an_empty_sync_makes_the_catalogue_ready() {
    let dir = TempDir::new().unwrap();
    let (manual, clock) = manual();
    let fakes = Fakes::spawn(Arc::clone(&clock)).await;
    let empty = br#"{"markets":[],"next_cursor":null}"#.to_vec();
    let samples = AtomicU32::new(0);
    fakes.gamma.on("/markets/keyset", move |request| {
        match order(request).as_deref() {
            // The sync's first `updatedAt` sample and its walk find nothing; the first market
            // shows up by the first `updatedAt` poll.
            Some("updatedAt") if samples.fetch_add(1, Ordering::SeqCst) == 0 => {
                answer(200, empty.clone())
            }
            None => answer(200, empty.clone()),
            _ => answer(200, keyset_page()),
        }
    });
    let app = start(&fakes, &dir.path().join("data"), clock).await;
    app.new_markets_rule(true).await;
    lifecycle_sockets(&fakes, 1).await;
    // Rule demand alone, with no search, brings the catalogue to ready.
    app.ready_as_time_passes(&manual, 200).await;
    assert_eq!(app.search("earthquakes").await, 200);
    app.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn renewed_demand_reads_starting_while_its_first_round_is_pending() {
    let dir = TempDir::new().unwrap();
    let (manual, clock) = manual();
    let fakes = Fakes::spawn(Arc::clone(&clock)).await;
    let failing = Arc::new(AtomicBool::new(true));
    let answering = Arc::clone(&failing);
    fakes.gamma.on("/markets/keyset", move |_| {
        if answering.load(Ordering::SeqCst) {
            answer(500, b"{}".to_vec())
        } else {
            Reply::Hang
        }
    });
    let app = start(&fakes, &dir.path().join("data"), clock).await;
    let rule = app.new_markets_rule(true).await;
    lifecycle_sockets(&fakes, 1).await;
    app.page_shows_as_time_passes(&manual, FAILED_ROUNDS).await;
    // From now on Gamma never answers: a new run's first round stays pending.
    failing.store(false, Ordering::SeqCst);
    app.call(Method::DELETE, &format!("/v1/rules/{rule}"), None, 204)
        .await;
    lifecycle_sockets(&fakes, 0).await;
    wait_for(PATIENCE, "health to see no demand", async || {
        manual.advance(Duration::from_secs(1));
        real_pause(Duration::from_millis(100)).await;
        Ok(if app.health_page().await.contains(FAILED_ROUNDS) {
            Err("still failing".to_owned())
        } else {
            Ok(())
        })
    })
    .await
    .unwrap();

    app.new_markets_rule(true).await;
    let mut syncing = false;
    for _ in 0..8 {
        let page = app.health_page().await;
        assert!(!page.contains(FAILED_ROUNDS), "{page}");
        syncing |= page.contains("syncing");
        real_pause(Duration::from_millis(100)).await;
        manual.advance(Duration::from_millis(500));
        real_pause(Duration::from_millis(150)).await;
    }
    assert!(syncing);
    app.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn unchanged_successful_rounds_keep_the_catalogue_ready() {
    let dir = TempDir::new().unwrap();
    let (manual, clock) = manual();
    let fakes = Fakes::spawn(Arc::clone(&clock)).await;
    let page = keyset_page();
    fakes
        .gamma
        .on("/markets/keyset", move |_| answer(200, page.clone()));
    let app = start(&fakes, &dir.path().join("data"), clock).await;
    app.new_markets_rule(true).await;
    lifecycle_sockets(&fakes, 1).await;
    app.ready_as_time_passes(&manual, 200).await;
    // Eleven minutes of rounds that find nothing newer, so no watermark moves.
    let asked = fakes.gamma.requests().len();
    for _ in 0..66 {
        manual.advance(Duration::from_secs(10));
        real_pause(Duration::from_millis(50)).await;
    }
    assert!(fakes.gamma.requests().len() > asked);
    for _ in 0..3 {
        manual.advance(Duration::from_secs(1));
        real_pause(Duration::from_millis(250)).await;
        assert_eq!(app.readiness().await, 200);
    }
    app.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failing_ordering_fails_readiness_while_another_advances() {
    let dir = TempDir::new().unwrap();
    let (manual, clock) = manual();
    let fakes = Fakes::spawn(Arc::clone(&clock)).await;
    let minutes = AtomicU32::new(0);
    fakes.gamma.on("/markets/keyset", move |request| {
        match order(request).as_deref() {
            Some("createdAt") => answer(500, b"{}".to_vec()),
            // Each `updatedAt` read finds a newer change, so its watermark advances.
            Some("updatedAt") => {
                let minute = minutes.fetch_add(1, Ordering::SeqCst);
                let mut page: Value = serde_json::from_slice(&keyset_page()).unwrap();
                page["markets"][0]["updatedAt"] = json!(format!(
                    "2026-12-03T{:02}:{:02}:00Z",
                    minute / 60 % 24,
                    minute % 60
                ));
                answer(200, serde_json::to_vec(&page).unwrap())
            }
            _ => answer(200, keyset_page()),
        }
    });
    let app = start(&fakes, &dir.path().join("data"), clock).await;
    app.new_markets_rule(true).await;
    lifecycle_sockets(&fakes, 1).await;
    wait_for(PATIENCE, "failed rounds on the health page", async || {
        manual.advance(Duration::from_secs(2));
        real_pause(Duration::from_millis(100)).await;
        let page = app.health_page().await;
        Ok(if page.contains("catalogue rounds in a row failed") {
            Ok(())
        } else {
            Err("not yet".to_owned())
        })
    })
    .await
    .unwrap();
    for _ in 0..3 {
        manual.advance(Duration::from_secs(1));
        real_pause(Duration::from_millis(250)).await;
        assert_eq!(app.readiness().await, 503);
    }
    app.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_market_search_alone_is_catalogue_demand_for_health() {
    let dir = TempDir::new().unwrap();
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let fakes = Fakes::spawn(Arc::clone(&clock)).await;
    let app = start(&fakes, &dir.path().join("data"), clock).await;
    app.ready_is(200).await;
    // No rule: the picker's search runs the catalogue, whose rounds fail on the 404s.
    app.client
        .send(
            Method::GET,
            "/v1/markets?q=earthquakes",
            Auth::Session(&app.session),
            None,
        )
        .await
        .unwrap();
    gamma_asked(&fakes).await;
    app.ready_is(503).await;
    app.stop().await;
}

/// The section parsed from `pairs`.
fn sources(pairs: &[(&str, &str)]) -> Result<SourcesConfig, ConfigError> {
    SourcesConfig::from_env(&Env::from_pairs(pairs.iter().copied()))
}

#[test]
fn the_rpc_section_refuses_plain_schemes_off_loopback() {
    let secure = [
        (RPC_WSS, "wss://rpc.example.com/v2/s3cr3t-key"),
        (RPC_HTTPS, "https://rpc.example.com/v2/s3cr3t-key"),
    ];
    assert_eq!(sources(&secure).unwrap().providers.len(), 1);
    let refused = [
        (
            RPC_WSS,
            "ws://rpc.example.com/v2/s3cr3t-key",
            "https://rpc.example.com/v2/s3cr3t-key",
        ),
        (
            RPC_HTTPS,
            "wss://rpc.example.com/v2/s3cr3t-key",
            "http://rpc.example.com/v2/s3cr3t-key",
        ),
        (
            RPC_WSS,
            "ws://10.0.0.7:8546/s3cr3t-key",
            "https://10.0.0.7/s3cr3t-key",
        ),
        (
            RPC_HTTPS,
            "wss://192.168.1.2/s3cr3t-key",
            "http://192.168.1.2/s3cr3t-key",
        ),
        (
            RPC_WSS,
            "ws://localhost:8546/s3cr3t-key",
            "https://localhost/s3cr3t-key",
        ),
    ];
    for (variable, wss, https) in refused {
        let error = sources(&[(RPC_WSS, wss), (RPC_HTTPS, https)]).unwrap_err();
        let text = error.to_string();
        assert!(
            matches!(&error, ConfigError::Invalid { variable: named, .. } if *named == variable),
            "{wss} {https}: {text}"
        );
        assert!(!text.contains("s3cr3t"), "{text}");
        assert!(!text.contains("example.com"), "{text}");
    }
    // A second provider's plain endpoint is refused as well.
    let error = sources(&[
        (RPC_WSS, "wss://a.example.com,ws://b.example.com"),
        (RPC_HTTPS, "https://a.example.com,https://b.example.com"),
    ])
    .unwrap_err();
    assert!(error.to_string().starts_with(RPC_WSS), "{error}");
    // Loopback fakes keep plain schemes.
    for (wss, https) in [
        ("ws://127.0.0.1:8546", "http://127.0.0.1:8545"),
        ("ws://[::1]:8546", "http://[::1]:8545"),
    ] {
        let config = sources(&[(RPC_WSS, wss), (RPC_HTTPS, https)]).unwrap();
        assert_eq!(config.providers.len(), 1);
    }
}

#[test]
fn rpc_endpoints_show_as_provider_labels_never_hosts() {
    let config = sources(&[
        (
            RPC_WSS,
            "wss://s3cr3t-label.rpc.example.com,wss://polygon.drpc.org",
        ),
        (
            RPC_HTTPS,
            "https://s3cr3t-label.rpc.example.com/v1,https://polygon.drpc.org",
        ),
    ])
    .unwrap();
    let lines: Vec<String> = config
        .redacted()
        .into_iter()
        .map(|line| format!("{}={}", line.variable, line.value))
        .collect();
    let checked = lines.join("\n");
    assert!(
        checked.contains("POLYZING_RPC_WSS=rpc-1 (wss),drpc (wss)"),
        "{checked}"
    );
    assert!(
        checked.contains("POLYZING_RPC_HTTPS=rpc-1 (https),drpc (https)"),
        "{checked}"
    );
    let debug = format!("{config:?}");
    for shown in [&checked, &debug] {
        assert!(!shown.contains("s3cr3t"), "{shown}");
        assert!(!shown.contains("example.com"), "{shown}");
    }
}

#[test]
fn the_rpc_lists_are_set_together() {
    for (set, url, unset) in [
        (RPC_WSS, "wss://rpc.example.com/v2/s3cr3t-key", RPC_HTTPS),
        (RPC_HTTPS, "https://rpc.example.com/v2/s3cr3t-key", RPC_WSS),
    ] {
        let error = sources(&[(set, url)]).unwrap_err();
        let text = error.to_string();
        assert!(
            matches!(&error, ConfigError::Invalid { variable, .. } if *variable == set),
            "{text}"
        );
        assert!(text.contains(unset), "{text}");
        assert!(!text.contains("s3cr3t"), "{text}");
    }
}

#[test]
fn fragments_are_refused_naming_the_variable() {
    let wss = "wss://rpc.example.com";
    let https = "https://rpc.example.com";
    let cases: [(&str, Vec<(&str, &str)>); 6] = [
        (
            RPC_WSS,
            vec![
                (RPC_WSS, "wss://rpc.example.com#s3cr3t"),
                (RPC_HTTPS, https),
            ],
        ),
        (
            RPC_HTTPS,
            vec![
                (RPC_WSS, wss),
                (RPC_HTTPS, "https://rpc.example.com/#s3cr3t"),
            ],
        ),
        (
            DATA_API_URL,
            vec![(DATA_API_URL, "https://data-api.polymarket.com#s3cr3t")],
        ),
        (
            GAMMA_URL,
            vec![(GAMMA_URL, "https://gamma-api.polymarket.com/#s3cr3t")],
        ),
        (
            CLOB_URL,
            vec![(CLOB_URL, "https://clob.polymarket.com#s3cr3t")],
        ),
        (
            CLOB_WS_URL,
            vec![(
                CLOB_WS_URL,
                "wss://ws-subscriptions-clob.polymarket.com/ws/market#s3cr3t",
            )],
        ),
    ];
    for (named, pairs) in cases {
        let error = sources(&pairs).unwrap_err();
        let text = error.to_string();
        assert!(
            matches!(&error, ConfigError::Invalid { variable, .. } if *variable == named),
            "{text}"
        );
        assert!(!text.contains("s3cr3t"), "{text}");
    }
}

#[test]
fn a_pair_is_keyed_only_when_both_its_urls_carry_a_key() {
    let mixed = [
        (
            "wss://polygon.drpc.org",
            "https://lb.drpc.org/ogrpc?network=polygon&dkey=s3cr3t",
        ),
        (
            "wss://lb.drpc.org/ogws?network=polygon&dkey=s3cr3t",
            "https://polygon.drpc.org",
        ),
        // An empty query, or a parameter with no value, carries no key.
        ("wss://polygon.drpc.org/?", "https://polygon.drpc.org?"),
        (
            "wss://polygon.drpc.org/?dkey=",
            "https://polygon.drpc.org/?dkey=",
        ),
    ];
    for (wss, https) in mixed {
        let config = sources(&[(RPC_WSS, wss), (RPC_HTTPS, https)]).unwrap();
        let provider = &config.providers[0];
        assert_eq!(
            format!("{:?}", provider.access()),
            "Keyless",
            "{wss} {https}"
        );
        assert_eq!(
            provider.compute_units().map(|plan| plan.quota),
            Some(50_000_000),
            "{wss} {https}"
        );
        assert_eq!(provider.log_range().get(), 100, "{wss} {https}");
    }
}

#[test]
fn keyless_endpoints_that_bill_compute_units_get_their_plan() {
    let defaults = sources(&[]).unwrap();
    let plans: Vec<_> = defaults
        .providers
        .iter()
        .map(|provider| {
            (
                provider.name().as_str().to_owned(),
                format!("{:?}", provider.role()),
                format!("{:?}", provider.access()),
                provider
                    .compute_units()
                    .map(|plan| (plan.per_call, plan.per_notification, plan.quota)),
                provider.log_range().get(),
            )
        })
        .collect();
    let drpc_free = Some((20, 20, 50_000_000));
    assert_eq!(
        plans,
        [
            (
                "publicnode".to_owned(),
                "Hot".to_owned(),
                "Keyless".to_owned(),
                None,
                1_000
            ),
            (
                "drpc".to_owned(),
                "Standby".to_owned(),
                "Keyless".to_owned(),
                drpc_free,
                100
            ),
        ]
    );
    // dRPC with a key is a paid plan the governor does not watch.
    let keyed = sources(&[
        (
            RPC_WSS,
            "wss://lb.drpc.org/ogws?network=polygon&dkey=s3cr3t",
        ),
        (
            RPC_HTTPS,
            "https://lb.drpc.org/ogrpc?network=polygon&dkey=s3cr3t",
        ),
    ])
    .unwrap();
    let keyed = &keyed.providers[0];
    assert_eq!(format!("{:?}", keyed.access()), "Keyed");
    assert_eq!(keyed.compute_units(), None);
    // The hot count makes the first providers hot.
    let both = sources(&[(RPC_HOT, "2")]).unwrap();
    let roles: Vec<String> = both
        .providers
        .iter()
        .map(|provider| format!("{:?}", provider.role()))
        .collect();
    assert_eq!(roles, ["Hot", "Hot"]);
    for hot in ["0", "3", "-1", "one"] {
        let error = sources(&[(RPC_HOT, hot)]).unwrap_err();
        assert!(error.to_string().starts_with(RPC_HOT), "{hot}: {error}");
    }
}

// U45b: the chain source, positions, the reconciler and failover, wired.

/// The wallet [`App::wallet_rule`] follows.
const FOLLOWED: &str = "0x1111111111111111111111111111111111111111";

/// The wallet it buys from.
const SELLER: &str = "0x9999999999999999999999999999999999999999";

/// The CTF Exchange, which emits `OrderFilled` and operates the transfers (A §3.3).
const CTF_EXCHANGE: &str = "0xe111180000d2663c0091e4f400237545b87b996b";

/// The Conditional Tokens contract, which emits `TransferSingle`.
const CONDITIONAL_TOKENS: &str = "0x4d97dcd97ec945f40cf65f87097ace5ea0476045";

/// `balanceOfBatch(address[],uint256[])`'s selector.
const BALANCE_OF_BATCH: &str = "0x4e1273f4";

/// `OrderFilled`'s topic0.
const ORDER_FILLED: &str = "0xd543adfd945773f1a62f74f0ee55a5e3b9b1a28262980ba90b1a89f2ea84d8ee";

/// ERC-1155 `TransferSingle`'s topic0.
const TRANSFER_SINGLE: &str = "0xc3d58168c5ae7397731d063d5bbf3d657854427343f4c083240f7aacaa2d0f62";

/// The modelled chain's first block.
const FIRST_BLOCK: u64 = 70_000_000;

/// Blocks `finalized` stays behind the head.
const DEPTH: u64 = 3;

/// The outcome token the followed wallet buys.
const TOKEN: u64 = 7;

/// The micro-shares it buys.
const BOUGHT: u64 = 2_000_000;

/// The Discord webhook the wallet rule routes to.
const DISCORD_WEBHOOK: u64 = 1_200_000_000_000_000_145;
const DISCORD_TOKEN: &str = "u45b-open-token_0123456789";

/// How long a chain scenario may take, in real time: blocks come one virtual second apart.
const CHAIN_PATIENCE: Duration = Duration::from_secs(180);

/// `value` as a 32-byte word, hex without `0x`.
fn word(value: u64) -> String {
    format!("{value:064x}")
}

/// `address` (`0x` and 40 hex digits) as a 32-byte word, hex without `0x`.
fn address_word(address: &str) -> String {
    format!("{:0>64}", address.trim_start_matches("0x"))
}

/// The number in the hex quantity `value`.
fn quantity(value: &Value) -> Option<u64> {
    u64::from_str_radix(value.as_str()?.trim_start_matches("0x"), 16).ok()
}

/// The hash of block `n`.
fn block_hash(n: u64) -> String {
    format!("0x{:016x}{n:048x}", 0xb10c_u64)
}

/// One log of the modelled chain.
#[derive(Clone, Debug)]
struct Log {
    address: &'static str,
    topics: Vec<String>,
    data: String,
    tx: u64,
}

impl Log {
    /// The followed wallet's `TransferSingle` in: `BOUGHT` of `TOKEN` from [`SELLER`].
    fn bought(tx: u64) -> Self {
        Self {
            address: CONDITIONAL_TOKENS,
            topics: vec![
                TRANSFER_SINGLE.to_owned(),
                format!("0x{}", address_word(CTF_EXCHANGE)),
                format!("0x{}", address_word(SELLER)),
                format!("0x{}", address_word(FOLLOWED)),
            ],
            data: format!("0x{}{}", word(TOKEN), word(BOUGHT)),
            tx,
        }
    }

    /// The followed wallet's own fill of that buy: its order buys `BOUGHT` at 0.5, the
    /// exchange taking the other side.
    fn filled(tx: u64) -> Self {
        let data: String = [0, TOKEN, BOUGHT / 2, BOUGHT, 0, 0, 0]
            .into_iter()
            .map(word)
            .collect();
        Self {
            address: CTF_EXCHANGE,
            topics: vec![
                ORDER_FILLED.to_owned(),
                format!("0x{}", word(tx)),
                format!("0x{}", address_word(FOLLOWED)),
                format!("0x{}", address_word(CTF_EXCHANGE)),
            ],
            data: format!("0x{data}"),
            tx,
        }
    }

    /// A fill of the followed wallet's order buying `shares` of `TOKEN` at 0.5 in `tx`, matched
    /// against `taker`'s order: a maker fill of the followed wallet.
    fn made(tx: u64, taker: &str, shares: u64) -> Self {
        let data: String = [0, TOKEN, shares / 2, shares, 0, 0, 0]
            .into_iter()
            .map(word)
            .collect();
        Self {
            address: CTF_EXCHANGE,
            topics: vec![
                ORDER_FILLED.to_owned(),
                format!("0x{}", word(tx)),
                format!("0x{}", address_word(FOLLOWED)),
                format!("0x{}", address_word(taker)),
            ],
            data: format!("0x{data}"),
            tx,
        }
    }

    /// Whether the `eth_getLogs` or `eth_subscribe` filter object `filter` takes it.
    fn matches(&self, filter: &Value) -> bool {
        let same = |text: &Value, ours: &str| {
            text.as_str()
                .is_some_and(|text| text.eq_ignore_ascii_case(ours))
        };
        let addressed = match &filter["address"] {
            Value::Array(addresses) => addresses.iter().any(|one| same(one, self.address)),
            one @ Value::String(_) => same(one, self.address),
            _ => true,
        };
        let topics = filter["topics"].as_array().cloned().unwrap_or_default();
        addressed
            && topics.iter().enumerate().all(|(index, wanted)| {
                let Some(topic) = self.topics.get(index) else {
                    return wanted.is_null();
                };
                match wanted {
                    Value::Null => true,
                    Value::Array(words) => words.iter().any(|word| same(word, topic)),
                    one @ Value::String(_) => same(one, topic),
                    _ => false,
                }
            })
    }

    fn json(&self, n: u64, index: usize) -> Value {
        json!({
            "address": self.address,
            "topics": self.topics,
            "data": self.data,
            "blockNumber": format!("{n:#x}"),
            "blockHash": block_hash(n),
            "transactionHash": format!("0x{:064x}", self.tx),
            "transactionIndex": "0x0",
            "logIndex": format!("{index:#x}"),
            "removed": false,
        })
    }
}

/// The modelled chain the fake RPC serves: each block's time and logs, and the followed
/// wallet's balance of `TOKEN` from the block that set it on.
#[derive(Debug, Default)]
struct Ledger {
    head: u64,
    blocks: BTreeMap<u64, (u64, Vec<Log>)>,
    balances: BTreeMap<u64, u64>,
}

impl Ledger {
    const fn finalized(&self) -> u64 {
        self.head.saturating_sub(DEPTH)
    }

    fn header(&self, n: u64) -> Value {
        self.blocks.get(&n).map_or(Value::Null, |(time, _)| {
            json!({
                "number": format!("{n:#x}"),
                "hash": block_hash(n),
                "parentHash": block_hash(n.saturating_sub(1)),
                "timestamp": format!("{time:#x}"),
            })
        })
    }

    /// The block a call's tag, number or EIP-1898 hash names.
    fn block_of(&self, at: &Value) -> Option<u64> {
        if let Some(hash) = at.get("blockHash").and_then(Value::as_str) {
            return self.blocks.keys().copied().find(|n| block_hash(*n) == hash);
        }
        match at.as_str() {
            Some("latest" | "pending") => Some(self.head),
            Some("finalized" | "safe") => Some(self.finalized()),
            _ => quantity(at),
        }
    }

    fn logs(&self, filter: &Value) -> Value {
        let blocks: Vec<u64> = match filter.get("blockHash").and_then(Value::as_str) {
            Some(hash) => self
                .blocks
                .keys()
                .copied()
                .filter(|n| block_hash(*n) == hash)
                .collect(),
            None => {
                let from = quantity(&filter["fromBlock"]).unwrap_or(self.head);
                let to = quantity(&filter["toBlock"]).unwrap_or(self.head);
                (from..=to.min(self.head)).collect()
            }
        };
        let found: Vec<Value> = blocks
            .into_iter()
            .filter_map(|n| self.blocks.get(&n).map(|(_, logs)| (n, logs)))
            .flat_map(|(n, logs)| {
                logs.iter()
                    .enumerate()
                    .filter(|(_, log)| log.matches(filter))
                    .map(move |(index, log)| log.json(n, index))
            })
            .collect();
        Value::Array(found)
    }

    /// `balanceOfBatch`'s answer to the call `data` at `block`: the followed wallet's
    /// balance of `TOKEN`, nothing of anything else.
    fn balances(&self, data: &str, block: u64) -> Option<String> {
        let args = data.trim_start_matches("0x").get(8..)?;
        let number = |byte: usize| -> Option<usize> {
            usize::from_str_radix(args.get(byte * 2 + 48..byte * 2 + 64)?, 16).ok()
        };
        let word_at = |byte: usize| args.get(byte * 2..byte * 2 + 64);
        let (accounts, ids) = (number(0)?, number(32)?);
        let count = number(accounts)?;
        let held = self
            .balances
            .range(..=block)
            .next_back()
            .map_or(0, |(_, balance)| *balance);
        let mut out = format!("{}{}", word(32), word(u64::try_from(count).ok()?));
        for index in 0..count {
            let account = word_at(accounts + 32 * (index + 1))?;
            let id = word_at(ids + 32 * (index + 1))?;
            let ours = account.eq_ignore_ascii_case(&address_word(FOLLOWED)) && id == word(TOKEN);
            out.push_str(&word(if ours { held } else { 0 }));
        }
        Some(format!("0x{out}"))
    }
}

/// A Polygon chain modelled on the fake RPC, a block per virtual second as a test steps it.
#[derive(Clone)]
struct Chain {
    ledger: Arc<Mutex<Ledger>>,
    manual: ManualClock,
}

impl Chain {
    /// Ten blocks up to now, served by `rpc`.
    fn serve(rpc: &FakeRpc, manual: &ManualClock) -> Self {
        let chain = Self {
            ledger: Arc::new(Mutex::new(Ledger {
                head: FIRST_BLOCK - 1,
                ..Ledger::default()
            })),
            manual: manual.clone(),
        };
        for _ in 0..10 {
            chain.mine(Vec::new());
        }
        let ledger = Arc::clone(&chain.ledger);
        rpc.on("eth_getBlockByNumber", move |params| {
            let ledger = ledger.lock().unwrap();
            let header = ledger
                .block_of(&params[0])
                .map_or(Value::Null, |n| ledger.header(n));
            RpcReply::Result(header)
        });
        let ledger = Arc::clone(&chain.ledger);
        rpc.on("eth_getBlockByHash", move |params| {
            let ledger = ledger.lock().unwrap();
            let n = ledger.block_of(&json!({"blockHash": params[0]}));
            RpcReply::Result(n.map_or(Value::Null, |n| ledger.header(n)))
        });
        let ledger = Arc::clone(&chain.ledger);
        rpc.on("eth_getLogs", move |params| {
            RpcReply::Result(ledger.lock().unwrap().logs(&params[0]))
        });
        let ledger = Arc::clone(&chain.ledger);
        rpc.on("eth_call", move |params| {
            let ledger = ledger.lock().unwrap();
            let to = params[0]["to"].as_str().unwrap_or_default();
            let data = params[0]["data"].as_str().unwrap_or_default();
            if !to.eq_ignore_ascii_case(CONDITIONAL_TOKENS) || !data.starts_with(BALANCE_OF_BATCH) {
                return RpcReply::Error {
                    code: -32_000,
                    message: "only the Conditional Tokens' balanceOfBatch is modelled".to_owned(),
                };
            }
            let answer = ledger
                .block_of(&params[1])
                .and_then(|block| ledger.balances(data, block));
            answer.map_or_else(
                || RpcReply::Error {
                    code: -32_000,
                    message: "execution reverted".to_owned(),
                },
                |answer| RpcReply::Result(Value::String(answer)),
            )
        });
        rpc.on("eth_getTransactionReceipt", |_| {
            RpcReply::Result(Value::Null)
        });
        chain
    }

    /// Mines the next block with `logs` at the clock's time; returns its number.
    fn mine(&self, logs: Vec<Log>) -> u64 {
        let now = u64::try_from(self.manual.now().as_millis() / 1_000).unwrap();
        let mut ledger = self.ledger.lock().unwrap();
        let time = ledger
            .blocks
            .last_key_value()
            .map_or(now, |(_, (last, _))| now.max(last + 1));
        ledger.head += 1;
        let head = ledger.head;
        ledger.blocks.insert(head, (time, logs));
        head
    }

    /// Mines a block with `logs`, sends its head and logs to the subscriptions that carry
    /// them, moves the clock on a second, and returns once the app looks idle ([`in_process_idle`],
    /// a heuristic, not a completion barrier).
    ///
    /// A fixed pause is not enough on a loaded machine: the chain would run ahead of the app, so a
    /// late fill could join its block after the sweep that covers it, ten blocks on, had run, and
    /// a request after a clock jump past the web server's 30 s idle limit could go out on a
    /// connection the app is closing.
    async fn step(&self, rpc: &FakeRpc, logs: Vec<Log>) -> u64 {
        let n = self.mine(logs.clone());
        let header = self.ledger.lock().unwrap().header(n);
        rpc.notify(|params| params[0] == "newHeads", header);
        for (index, log) in logs.iter().enumerate() {
            rpc.notify(
                |params| params[0] == "logs" && log.matches(&params[1]),
                log.json(n, index),
            );
        }
        self.manual.advance(Duration::from_secs(1));
        real_pause(Duration::from_millis(100)).await;
        in_process_idle(PATIENCE).await.unwrap();
        n
    }

    /// The followed wallet buys `BOUGHT` of `TOKEN`, with its fill, in the next block.
    async fn buy(&self, rpc: &FakeRpc, tx: u64) -> u64 {
        {
            let mut ledger = self.ledger.lock().unwrap();
            let next = ledger.head + 1;
            ledger.balances.insert(next, BOUGHT);
        }
        self.step(rpc, vec![Log::bought(tx), Log::filled(tx)]).await
    }

    /// Steps the chain until `done` holds, within [`CHAIN_PATIENCE`].
    async fn until(&self, rpc: &FakeRpc, what: &str, mut done: impl AsyncFnMut() -> bool) {
        wait_for(CHAIN_PATIENCE, what, async || {
            self.step(rpc, Vec::new()).await;
            Ok(if done().await {
                Ok(())
            } else {
                Err("not yet".to_owned())
            })
        })
        .await
        .unwrap();
    }
}

/// The U2F fixture page `name` with no row and no next page: what an empty feed answers.
fn empty_page(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../polyzing-testkit/fixtures/data_api/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut page: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    page["data"] = json!([]);
    page["pagination"]["has_more"] = json!(false);
    page["pagination"]["next_cursor"] = Value::Null;
    serde_json::to_vec(&page).unwrap()
}

/// The fakes answering what a wallet rule needs: the chain on the RPC, empty `/v2/positions`
/// and `/v2/trades` pages, resolutions, and a Gamma catalogue page.
fn serve_wallet_parts(fakes: &Fakes, manual: &ManualClock) -> Chain {
    let positions = empty_page("v2_positions_open_p1.json");
    fakes
        .data
        .on("/v2/positions", move |_| answer(200, positions.clone()));
    let trades = empty_page("v2_trades_full_p1.json");
    fakes
        .data
        .on("/v2/trades", move |_| answer(200, trades.clone()));
    fakes.data.on("/v2/resolutions", |_| {
        answer(200, br#"{"data":[]}"#.to_vec())
    });
    let page = keyset_page();
    fakes
        .gamma
        .on("/markets/keyset", move |_| answer(200, page.clone()));
    Chain::serve(&fakes.rpc, manual)
}

/// The live log subscriptions that follow [`FOLLOWED`].
fn wallet_subscriptions(fakes: &Fakes) -> usize {
    let followed = address_word(FOLLOWED);
    fakes
        .rpc
        .subscriptions()
        .iter()
        .filter(|params| params[0] == "logs" && params[1].to_string().contains(&followed))
        .count()
}

/// The RPC calls so far.
fn rpc_calls(fakes: &Fakes) -> usize {
    fakes.rpc.calls().len()
}

impl App {
    /// Follows [`FOLLOWED`] on a wallet list, which its wallet page needs; returns the list's id.
    async fn followed_list(&self) -> String {
        let body = json!({"name": "Whales", "kind": "wallets"});
        let list = self.call(Method::POST, "/v1/lists", Some(&body), 201).await;
        let id = list["id"].as_str().unwrap().to_owned();
        let members = json!({"members": [{"item": {"wallet": FOLLOWED}}]});
        let path = format!("/v1/lists/{id}/members");
        self.call(Method::POST, &path, Some(&members), 200).await;
        id
    }

    /// Creates a rule on the new positions of `list`'s wallets, routed to `destinations`;
    /// returns its id.
    async fn list_rule(&self, list: &str, destinations: &[&str]) -> String {
        let routes: Vec<Value> = destinations
            .iter()
            .map(|destination| json!({"destination": destination}))
            .collect();
        let body = json!({
            "schema": "polyzing.rule/v1",
            "name": "Whale opens",
            "trigger": {
                "kind": "position.changed",
                "wallets": {"list": list},
                "actions": ["open"],
            },
            "routes": routes,
        });
        let rule = self.call(Method::POST, "/v1/rules", Some(&body), 201).await;
        rule["id"].as_str().unwrap().to_owned()
    }

    /// [`FOLLOWED`]'s wallet page.
    async fn wallet_page(&self) -> String {
        let path = format!("/wallets/{FOLLOWED}");
        let reply = self
            .client
            .send(Method::GET, &path, Auth::Session(&self.session), None)
            .await
            .unwrap();
        assert_eq!(reply.status, 200, "{}", reply.text());
        reply.text()
    }

    /// Steps `chain` until [`FOLLOWED`]'s wallet page says it is seeded, its OPEN positions
    /// read and its pairs baselined.
    async fn until_seeded(&self, chain: &Chain, rpc: &FakeRpc) {
        chain
            .until(rpc, "the wallet seeded", async || {
                self.wallet_page().await.contains("seeded at block")
            })
            .await;
    }

    /// Creates the Discord webhook destination; returns its id.
    async fn discord_destination(&self) -> String {
        let body = json!({
            "kind": "discord_webhook",
            "name": "Chat",
            "config": {"url": discord_url(DISCORD_WEBHOOK, DISCORD_TOKEN)},
        });
        let made = self
            .call(Method::POST, "/v1/destinations", Some(&body), 201)
            .await;
        made["id"].as_str().unwrap().to_owned()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_followed_wallets_open_reaches_the_fake_discord() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let (manual, clock) = manual();
    let fakes = Fakes::spawn(Arc::clone(&clock)).await;
    let chain = serve_wallet_parts(&fakes, &manual);
    let discord = FakeDiscord::spawn().await.unwrap();
    discord.add_webhook(DISCORD_WEBHOOK, DISCORD_TOKEN);
    let proxy = discord.origin();
    let app = start_with(&fakes, &data, clock, &[(DISCORD_PROXY, &proxy)]).await;
    let chat = app.discord_destination().await;
    let list = app.followed_list().await;
    app.list_rule(&list, &[&chat]).await;

    chain
        .until(&fakes.rpc, "the wallet's subscriptions", async || {
            wallet_subscriptions(&fakes) == 3
        })
        .await;
    // Seeded, the buy is a live change of a known position.
    app.until_seeded(&chain, &fakes.rpc).await;
    chain.buy(&fakes.rpc, 0xb0b).await;
    chain
        .until(&fakes.rpc, "the open alert on Discord", async || {
            !discord.received().is_empty()
        })
        .await;
    let sent = discord.received();
    assert_eq!(sent.len(), 1, "{sent:?}");
    let message = sent[0].json().to_string().to_lowercase();
    assert!(message.contains("open: 0 to 2 shares"), "{message}");
    assert!(message.contains(FOLLOWED), "{message}");
    app.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wallet_rule_is_ready_once_the_chain_serves_it_and_not_once_its_provider_dies() {
    let dir = TempDir::new().unwrap();
    let (manual, clock) = manual();
    let fakes = Fakes::spawn(Arc::clone(&clock)).await;
    let chain = serve_wallet_parts(&fakes, &manual);
    let app = start(&fakes, &dir.path().join("data"), clock).await;
    app.ready_as_time_passes(&manual, 200).await;
    app.wallet_rule().await;
    // No head is sent yet: the chain parts are starting, not missing from the build.
    app.page_shows_as_time_passes(&manual, "no head yet").await;
    let page = app.health_page().await;
    assert!(!page.contains("not available in this build"), "{page}");
    assert_eq!(app.readiness().await, 503);

    chain
        .until(&fakes.rpc, "readiness with the chain serving", async || {
            app.readiness().await == 200
        })
        .await;

    // The provider dies: it answers nothing and sends no head.
    fakes.rpc.freeze();
    wait_for(CHAIN_PATIENCE, "a stale chain", async || {
        manual.advance(Duration::from_secs(1));
        real_pause(Duration::from_millis(100)).await;
        let page = app.health_page().await;
        let dead = page.contains("no new head for")
            || page.contains("every chain provider is failing to connect");
        Ok(if dead && app.readiness().await == 503 {
            Ok(())
        } else {
            Err("not yet".to_owned())
        })
    })
    .await
    .unwrap();
    app.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn with_zero_rules_no_part_reads_as_time_passes() {
    let dir = TempDir::new().unwrap();
    let (manual, clock) = manual();
    let fakes = Fakes::spawn(Arc::clone(&clock)).await;
    serve_wallet_parts(&fakes, &manual);
    let app = start(&fakes, &dir.path().join("data"), clock).await;
    // Past the failover's 10 s of staleness, several 15 s reconciler and 3 s failover turns,
    // and a 30 s resolutions poll.
    for _ in 0..90 {
        manual.advance(Duration::from_secs(1));
        real_pause(Duration::from_millis(20)).await;
    }
    real_pause(QUIET).await;
    assert_eq!(fakes.reached(), None);
    app.stop().await;
    assert_eq!(fakes.reached(), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn adding_and_deleting_a_wallet_rule_starts_and_stops_the_chain() {
    let dir = TempDir::new().unwrap();
    let (manual, clock) = manual();
    let fakes = Fakes::spawn(Arc::clone(&clock)).await;
    let chain = serve_wallet_parts(&fakes, &manual);
    let app = start(&fakes, &dir.path().join("data"), clock).await;
    let rule = app.wallet_rule().await;
    chain
        .until(&fakes.rpc, "the wallet's subscriptions", async || {
            wallet_subscriptions(&fakes) == 3
        })
        .await;
    // The reconciler reads the trade feeds for the followed wallet once a cursor is final.
    chain
        .until(&fakes.rpc, "a reconciler read", async || {
            fakes
                .data
                .requests()
                .iter()
                .any(|request| request.path == "/v2/trades")
        })
        .await;

    app.call(Method::DELETE, &format!("/v1/rules/{rule}"), None, 204)
        .await;
    chain
        .until(&fakes.rpc, "no subscription left", async || {
            fakes.rpc.subscriptions().is_empty()
        })
        .await;
    // Nothing reads any more, as minutes pass: no RPC call, no Data API request.
    real_pause(QUIET).await;
    let (calls, requests) = (rpc_calls(&fakes), fakes.data.requests().len());
    for _ in 0..60 {
        manual.advance(Duration::from_secs(1));
        real_pause(Duration::from_millis(20)).await;
    }
    real_pause(QUIET).await;
    assert_eq!(rpc_calls(&fakes), calls);
    assert_eq!(fakes.data.requests().len(), requests);
    app.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn shutdown_with_the_chain_running_stops_it_cleanly_and_keeps_its_finality() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let (manual, clock) = manual();
    let fakes = Fakes::spawn(Arc::clone(&clock)).await;
    let chain = serve_wallet_parts(&fakes, &manual);
    let app = start(&fakes, &data, Arc::clone(&clock)).await;
    let list = app.followed_list().await;
    app.list_rule(&list, &[]).await;
    app.until_seeded(&chain, &fakes.rpc).await;
    // The reconciler reads the trade feeds only once a chain cursor is committed, and failover
    // reads none while heads come.
    chain
        .until(&fakes.rpc, "a committed chain cursor", async || {
            trade_reads(&fakes) > 0
        })
        .await;
    // No sources task ends before its turn, so the stop is clean.
    app.stop().await;
    wait_for(PATIENCE, "every chain subscription closed", async || {
        let open = fakes.rpc.subscriptions().len();
        Ok(if open == 0 {
            Ok(())
        } else {
            Err(format!("{open} subscriptions"))
        })
    })
    .await
    .unwrap();
    let calls = rpc_calls(&fakes);
    manual.advance(Duration::from_secs(60));
    real_pause(QUIET).await;
    assert_eq!(
        rpc_calls(&fakes),
        calls,
        "the chain task stopped with the app"
    );

    // What the chain task put on the facts lane is committed: its cursor.
    let store = SqliteStore::open(&data.join(DATABASE_FILE), clock)
        .await
        .unwrap();
    let cursor = store.chain_cursor().await.unwrap().unwrap();
    store.close().await.unwrap();
    // A finalized block of this chain.
    let ledger = chain.ledger.lock().unwrap();
    let number = cursor.number.get();
    assert!(number <= ledger.finalized(), "{cursor:?}");
    assert_eq!(cursor.hash.to_string(), block_hash(number), "{cursor:?}");
}

/// The state the health page shows for `part`, if it has a row.
fn state_of(page: &str, part: SourcePart) -> Option<String> {
    let row = format!("<code>{part}</code>");
    page.split_once(&row)
        .and_then(|(_, rest)| rest.split_once("<td>"))
        .and_then(|(_, rest)| rest.split_once("</td>"))
        .map(|(state, _)| state.to_owned())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wallet_stream_switched_off_reads_off_on_every_part_that_only_followed_wallets() {
    let dir = TempDir::new().unwrap();
    let (manual, clock) = manual();
    let fakes = Fakes::spawn(Arc::clone(&clock)).await;
    let chain = serve_wallet_parts(&fakes, &manual);
    let allowed: Vec<&str> = SourcePart::ALL
        .into_iter()
        .filter(|part| *part != SourcePart::ChainWalletFills)
        .map(SourcePart::as_str)
        .collect();
    let allowed = allowed.join(",");
    let app = start_with(
        &fakes,
        &dir.path().join("data"),
        clock,
        &[(SOURCES, &allowed)],
    )
    .await;
    app.wallet_rule().await;
    // The rule's resolutions still run on S4, so heads come; S2 and S3 follow no wallet.
    chain
        .until(
            &fakes.rpc,
            "the heads serving the rule's resolutions",
            async || {
                state_of(&app.health_page().await, SourcePart::ChainHeads).as_deref()
                    == Some("healthy")
            },
        )
        .await;
    let page = app.health_page().await;
    for part in [
        SourcePart::ChainWalletFills,
        SourcePart::ChainWalletTransfers,
        SourcePart::Positions,
    ] {
        assert_eq!(
            state_of(&page, part).as_deref(),
            Some("off (POLYZING_SOURCES)"),
            "{part}"
        );
    }
    // Nothing else serves the wallet: the reconciler and failover have nothing to do.
    for part in [SourcePart::Reconciler, SourcePart::Failover] {
        assert_eq!(
            state_of(&page, part).as_deref(),
            Some("idle: no rule needs it"),
            "{part}"
        );
    }
    assert_eq!(
        state_of(&page, SourcePart::ChainResolutions).as_deref(),
        Some("healthy")
    );
    assert_eq!(wallet_subscriptions(&fakes), 0);
    app.stop().await;
}

/// The `/v2/trades` reads so far.
fn trade_reads(fakes: &Fakes) -> usize {
    fakes
        .data
        .requests()
        .iter()
        .filter(|request| request.path == "/v2/trades")
        .count()
}

/// Moves `manual` on `seconds`, a second at a time, letting the app run between.
async fn pass(manual: &ManualClock, seconds: u32) {
    for _ in 0..seconds {
        manual.advance(Duration::from_secs(1));
        real_pause(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_failover_counts_the_chain_quiet_from_the_first_demand_and_stops_with_it() {
    let dir = TempDir::new().unwrap();
    let (manual, clock) = manual();
    let fakes = Fakes::spawn(Arc::clone(&clock)).await;
    // The chain answers calls but sends no head.
    serve_wallet_parts(&fakes, &manual);
    let app = start(&fakes, &dir.path().join("data"), clock).await;
    // Idle far past the failover's 10 s of quiet.
    pass(&manual, 30).await;
    let rule = app.wallet_rule().await;
    wait_for(PATIENCE, "the wallet's subscriptions", async || {
        let open = wallet_subscriptions(&fakes);
        Ok(if open == 3 {
            Ok(())
        } else {
            Err(format!("{open}"))
        })
    })
    .await
    .unwrap();
    pass(&manual, 5).await;
    real_pause(QUIET).await;
    assert_eq!(trade_reads(&fakes), 0, "the chain was quiet for 5 s only");
    // Quiet for 10 s since the demand: the failover reads the trade feeds.
    wait_for(CHAIN_PATIENCE, "a failover read", async || {
        pass(&manual, 1).await;
        Ok(if trade_reads(&fakes) > 0 {
            Ok(())
        } else {
            Err("none yet".to_owned())
        })
    })
    .await
    .unwrap();

    app.call(Method::DELETE, &format!("/v1/rules/{rule}"), None, 204)
        .await;
    wait_for(PATIENCE, "no subscription left", async || {
        pass(&manual, 1).await;
        let open = fakes.rpc.subscriptions().len();
        Ok(if open == 0 {
            Ok(())
        } else {
            Err(format!("{open} subscriptions"))
        })
    })
    .await
    .unwrap();
    real_pause(QUIET).await;
    let requests = fakes.data.requests().len();
    pass(&manual, 60).await;
    real_pause(QUIET).await;
    assert_eq!(
        fakes.data.requests().len(),
        requests,
        "a read after the last rule went"
    );
    app.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_seeded_wallet_is_audited_an_hour_later() {
    let dir = TempDir::new().unwrap();
    let (manual, clock) = manual();
    let fakes = Fakes::spawn(Arc::clone(&clock)).await;
    let chain = serve_wallet_parts(&fakes, &manual);
    let app = start(&fakes, &dir.path().join("data"), clock).await;
    let list = app.followed_list().await;
    app.list_rule(&list, &[]).await;
    app.until_seeded(&chain, &fakes.rpc).await;
    let page = app.wallet_page().await;
    assert!(page.contains("none yet"), "{page}");
    let reads = |fakes: &Fakes| {
        fakes
            .data
            .requests()
            .iter()
            .filter(|request| request.path == "/v2/positions")
            .count()
    };
    let seeded = reads(&fakes);
    // An hour on, with heads still coming, the hourly audit reads the OPEN positions again.
    manual.advance(Duration::from_secs(3_600));
    chain
        .until(&fakes.rpc, "the first audit", async || {
            app.wallet_page()
                .await
                .contains("complete, every OPEN page read and parsed")
        })
        .await;
    assert!(reads(&fakes) > seeded);
    app.stop().await;
}

/// After a clock jump past the web server's 30 s idle limit, a request sent at once can go out on
/// a pooled connection the app is closing. [`in_process_idle`], which [`Chain::step`] ends with,
/// paces the request until the runtime that closes the connection and sees it close looks idle.
/// It is a heuristic, not a completion barrier: it cannot see a close the kernel has not yet
/// handed to the runtime, so this pins the pacing the chain tests rely on, not a guarantee.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_after_a_jump_past_the_idle_limit_and_a_settle_gets_its_answer() {
    let dir = TempDir::new().unwrap();
    let (manual, clock) = manual();
    let fakes = Fakes::spawn(Arc::clone(&clock)).await;
    let app = start(&fakes, &dir.path().join("data"), clock).await;
    for jump in 1..=20 {
        app.readiness().await;
        manual.advance(Duration::from_secs(3_600));
        in_process_idle(PATIENCE).await.unwrap();
        let reply = app
            .client
            .send(Method::GET, "/readyz", Auth::Anonymous, None)
            .await;
        assert!(reply.is_ok(), "jump {jump}: {reply:?}");
    }
    app.stop().await;
}

/// Waits, in real time, until `count` live subscriptions follow [`FOLLOWED`].
async fn wallet_subscribed(fakes: &Fakes, count: usize) {
    wait_for(PATIENCE, "the wallet's subscriptions", async || {
        let open = wallet_subscriptions(fakes);
        Ok(if open == count {
            Ok(())
        } else {
            Err(format!("{open}"))
        })
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn renewed_demand_counts_the_chain_quiet_from_the_new_demand() {
    let dir = TempDir::new().unwrap();
    let (manual, clock) = manual();
    let fakes = Fakes::spawn(Arc::clone(&clock)).await;
    let chain = serve_wallet_parts(&fakes, &manual);
    let app = start(&fakes, &dir.path().join("data"), clock).await;
    let rule = app.wallet_rule().await;
    wallet_subscribed(&fakes, 3).await;
    // One head, then the rule goes and the chain idles for 30 s.
    chain.step(&fakes.rpc, Vec::new()).await;
    real_pause(QUIET).await;
    app.call(Method::DELETE, &format!("/v1/rules/{rule}"), None, 204)
        .await;
    wait_for(PATIENCE, "no subscription left", async || {
        pass(&manual, 1).await;
        let open = fakes.rpc.subscriptions().len();
        Ok(if open == 0 {
            Ok(())
        } else {
            Err(format!("{open} subscriptions"))
        })
    })
    .await
    .unwrap();
    pass(&manual, 30).await;
    real_pause(QUIET).await;
    let before = trade_reads(&fakes);

    // Demand again, with no head yet: the old head says nothing about this run.
    app.wallet_rule().await;
    wallet_subscribed(&fakes, 3).await;
    pass(&manual, 5).await;
    real_pause(QUIET).await;
    assert_eq!(trade_reads(&fakes), before, "read within 5 s of the demand");
    let page = app.health_page().await;
    assert_eq!(
        state_of(&page, SourcePart::ChainHeads).as_deref(),
        Some("starting"),
        "{page}"
    );
    // Quiet for 10 s since the demand: the failover reads the trade feeds.
    wait_for(CHAIN_PATIENCE, "a failover read", async || {
        pass(&manual, 1).await;
        Ok(if trade_reads(&fakes) > before {
            Ok(())
        } else {
            Err("none yet".to_owned())
        })
    })
    .await
    .unwrap();
    app.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rule_on_an_empty_wallet_list_needs_no_chain_until_the_list_has_a_wallet() {
    let dir = TempDir::new().unwrap();
    let (manual, clock) = manual();
    let fakes = Fakes::spawn(Arc::clone(&clock)).await;
    let chain = serve_wallet_parts(&fakes, &manual);
    let app = start(&fakes, &dir.path().join("data"), clock).await;
    let list = app
        .call(
            Method::POST,
            "/v1/lists",
            Some(&json!({"name": "Whales", "kind": "wallets"})),
            201,
        )
        .await;
    let list = list["id"].as_str().unwrap().to_owned();
    let body = json!({
        "schema": "polyzing.rule/v1",
        "name": "Whale trades",
        "trigger": {"kind": "trade", "wallets": {"list": list}},
        "routes": [],
    });
    app.call(Method::POST, "/v1/rules", Some(&body), 201).await;
    // No wallet to follow: the chain starts nothing, and health needs nothing of it, only the
    // catalogue the rule reads.
    app.ready_as_time_passes(&manual, 200).await;
    let page = app.health_page().await;
    assert_eq!(
        state_of(&page, SourcePart::ChainHeads).as_deref(),
        Some("idle: no rule needs it"),
        "{page}"
    );
    assert_eq!(
        state_of(&page, SourcePart::GammaCatalogue).as_deref(),
        Some("healthy"),
        "{page}"
    );
    assert_eq!((rpc_calls(&fakes), fakes.rpc_sockets.accepted()), (0, 0));

    // A wallet on the list: the chain is needed again, and ready once it serves.
    let members = json!({"members": [{"item": {"wallet": FOLLOWED}}]});
    let path = format!("/v1/lists/{list}/members");
    app.call(Method::POST, &path, Some(&members), 200).await;
    app.page_shows_as_time_passes(&manual, "no head yet").await;
    assert_eq!(app.readiness().await, 503);
    chain
        .until(&fakes.rpc, "readiness with the chain serving", async || {
            app.readiness().await == 200
        })
        .await;
    app.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn config_check_and_serve_agree_on_a_contracts_file_even_with_every_part_off() {
    let dir = TempDir::new().unwrap();
    let (_manual, clock) = manual();
    let fakes = Fakes::spawn(Arc::clone(&clock)).await;
    let contracts = dir.path().join("contracts.json");
    let contracts_text = contracts.to_str().unwrap().to_owned();
    let mut env = fakes.env(&dir.path().join("data"));
    env.extend([
        (CONTRACTS_FILE, contracts_text),
        (SOURCES, "none".to_owned()),
    ]);
    let ctf = r#"{"name": "CTF Exchange", "address": "0xE111180000d2663C0091e4f400237545B87B996B", "role": "exchange", "protocol": "ctf_v1"}"#;
    let v3 = r#"{"name": "ExchangeV3", "address": "0xe3333700cA9d93003F00f0F71f8515005F6c00Aa", "role": "exchange", "protocol": "pm_v2"}"#;

    // No pm_v2 exchange: `config check`, which loads what serve loads, and serve both refuse it,
    // naming the variable.
    std::fs::write(&contracts, format!(r#"{{"contracts": [{ctf}]}}"#)).unwrap();
    let checked = Config::from_env(&Env::from_pairs(env.clone())).unwrap_err();
    assert!(
        matches!(&checked, ConfigError::Invalid { variable, .. } if *variable == CONTRACTS_FILE),
        "{checked}"
    );
    let served = InProcess::start(env.clone(), Arc::clone(&clock))
        .await
        .err()
        .unwrap();
    assert!(
        matches!(
            &served,
            HarnessError::Config(ConfigError::Invalid { variable, .. }) if *variable == CONTRACTS_FILE
        ),
        "{served}"
    );

    // An exchange of each protocol: both accept it, and serve runs.
    std::fs::write(&contracts, format!(r#"{{"contracts": [{ctf}, {v3}]}}"#)).unwrap();
    Config::from_env(&Env::from_pairs(env.clone())).unwrap();
    let app = InProcess::start(env, clock).await.unwrap();
    app.stop().await.unwrap().unwrap();
}

// ---- U45f: book shards from the engine's detector registrations ----

/// The tokens the book rules watch.
const BOOK_TOKEN: &str = "12345";
const SECOND_TOKEN: &str = "67890";

/// The market the book frames name.
const BOOK_MARKET: &str = "0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

/// The engine's count of detector edges from a rule version no longer installed.
const STALE_EDGES: &str = "signal_edge_stale_total";

/// `token`'s book at `at`: bids at 0.50 and 0.60, an ask at 0.70.
fn opening_book(token: &str, at: UtcMillis) -> String {
    json!({
        "event_type": "book",
        "market": BOOK_MARKET,
        "asset_id": token,
        "timestamp": at.as_millis().to_string(),
        "hash": "0",
        "bids": [{"price": "0.50", "size": "100"}, {"price": "0.60", "size": "100"}],
        "asks": [{"price": "0.70", "size": "100"}],
        "tick_size": "0.01",
        "last_trade_price": "0.6",
    })
    .to_string()
}

/// The 0.60 bid level of [`opening_book`] gone at `at`: the best bid falls to 0.50.
fn best_bid_gone(token: &str, at: UtcMillis) -> String {
    json!({
        "event_type": "price_change",
        "market": BOOK_MARKET,
        "timestamp": at.as_millis().to_string(),
        "price_changes": [{
            "asset_id": token, "price": "0.60", "size": "0", "side": "BUY", "hash": "0",
            "best_bid": "0.50", "best_ask": "0.70",
        }],
    })
    .to_string()
}

/// Whether a socket's messages so far leave `token` subscribed.
fn subscribes(messages: &[Value], token: &str) -> bool {
    let mut subscribed = false;
    for message in messages {
        let names = message["assets_ids"]
            .as_array()
            .is_some_and(|ids| ids.iter().any(|id| id.as_str() == Some(token)));
        if names {
            subscribed = message["operation"] != "unsubscribe";
        }
    }
    subscribed
}

impl Fakes {
    /// The CLOB sockets open now that watch `token`.
    fn book_sockets(&self, token: &str) -> usize {
        self.clob
            .send(|messages| subscribes(messages, token), "PONG")
    }

    /// The CLOB sockets open now.
    fn clob_sockets(&self) -> usize {
        self.clob.send(|_| true, "PONG")
    }

    /// Opens [`BOOK_TOKEN`]'s book at a best bid of 0.60, then takes the bid to 0.50: a fall of
    /// 0.10 within the minute, both frames at `at`.
    fn best_bid_falls(&self, at: UtcMillis) {
        self.best_bid_falls_on(BOOK_TOKEN, at);
    }

    /// [`Fakes::best_bid_falls`] on `token`.
    fn best_bid_falls_on(&self, token: &str, at: UtcMillis) {
        for frame in [opening_book(token, at), best_bid_gone(token, at)] {
            let sent = self
                .clob
                .send(|messages| subscribes(messages, token), &frame);
            assert_eq!(sent, 1, "one socket watches the token");
        }
    }
}

/// Waits until `check` holds.
async fn until(what: &str, check: impl Fn() -> bool) {
    wait_for(PATIENCE, what, async || {
        Ok(if check() {
            Ok(())
        } else {
            Err("not yet".to_owned())
        })
    })
    .await
    .unwrap();
}

/// A `book.price_move` rule: the best bid of `tokens` falling by `delta` within a minute,
/// routed to `destinations`.
fn bid_rule(tokens: &[&str], delta: &str, enabled: bool, destinations: &[&str]) -> Value {
    let routes: Vec<Value> = destinations
        .iter()
        .map(|destination| json!({"destination": destination}))
        .collect();
    json!({
        "schema": "polyzing.rule/v1",
        "name": "Bid falling",
        "enabled": enabled,
        "trigger": {
            "kind": "book.price_move",
            "tokens": {"ids": tokens},
            "price": "best_bid",
            "direction": "down",
            "delta": delta,
            "window": "1m",
        },
        "routes": routes,
    })
}

impl App {
    /// Creates `body`; returns the rule's id.
    async fn create(&self, body: &Value) -> String {
        let rule = self.call(Method::POST, "/v1/rules", Some(body), 201).await;
        rule["id"].as_str().unwrap().to_owned()
    }

    /// The alerts, newest first.
    async fn alerts(&self) -> Vec<Value> {
        let page = self.call(Method::GET, "/v1/alerts", None, 200).await;
        page["alerts"].as_array().unwrap().clone()
    }

    /// The alerts of `rule`, newest first; system alerts and other rules' are left out.
    async fn rule_alerts(&self, rule: &str) -> Vec<Value> {
        let mut alerts = self.alerts().await;
        alerts.retain(|alert| alert["rule"]["id"] == json!(rule));
        alerts
    }

    /// The counter `name` on the metrics page; 0 before its first increment.
    async fn counter(&self, name: &str) -> u64 {
        let reply = self
            .client
            .send(Method::GET, "/metrics", Auth::Anonymous, None)
            .await
            .unwrap();
        assert_eq!(reply.status, 200, "{}", reply.text());
        reply
            .text()
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(' ')?.parse().ok())
            .unwrap_or(0)
    }

    /// The rules page.
    async fn rules_page(&self) -> String {
        let reply = self
            .client
            .send(Method::GET, "/rules", Auth::Session(&self.session), None)
            .await
            .unwrap();
        assert_eq!(reply.status, 200, "{}", reply.text());
        reply.text()
    }

    /// Moves `manual` on a second at a time until `done` holds for the app, letting the app settle
    /// after each move ([`in_process_idle`]): a move while a pool read runs counts toward that
    /// read's time limit, and two moves during one read would run it out.
    async fn as_time_passes(
        &self,
        manual: &ManualClock,
        what: &str,
        done: impl AsyncFn(&Self) -> bool,
    ) {
        wait_for(PATIENCE, what, async || {
            manual.advance(Duration::from_secs(1));
            real_pause(Duration::from_millis(100)).await;
            in_process_idle(PATIENCE).await?;
            Ok(if done(self).await {
                Ok(())
            } else {
                Err("not yet".to_owned())
            })
        })
        .await
        .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_book_rule_watches_its_token_and_its_crossing_reaches_the_fake_discord() {
    let dir = TempDir::new().unwrap();
    let (manual, clock) = manual();
    let fakes = Fakes::spawn(Arc::clone(&clock)).await;
    let discord = FakeDiscord::spawn().await.unwrap();
    discord.add_webhook(DISCORD_WEBHOOK, DISCORD_TOKEN);
    let proxy = discord.origin();
    let data = dir.path().join("data");
    let app = start_with(&fakes, &data, clock, &[(DISCORD_PROXY, &proxy)]).await;
    let chat = app.discord_destination().await;
    let rule = app
        .create(&bid_rule(&[BOOK_TOKEN], "0.05", true, &[&chat]))
        .await;
    until("the token's subscription", || {
        fakes.book_sockets(BOOK_TOKEN) == 1
    })
    .await;
    assert_eq!(
        fakes.clob_sockets(),
        1,
        "no lifecycle socket for a book rule"
    );

    fakes.best_bid_falls(manual.now());
    app.as_time_passes(&manual, "the open alert on Discord", async |_| {
        !discord.received().is_empty()
    })
    .await;
    assert_eq!(discord.received().len(), 1, "{:?}", discord.received());
    let alerts = app.alerts().await;
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert_eq!(alerts[0]["rule"], json!({"id": rule, "version": 1}));
    assert_eq!(alerts[0]["type"], json!("alert.fired"));
    assert_eq!(alerts[0]["facts"]["move"], json!("0.100000"));

    // Deleted, the rule lets its token go: the shard closes with its only token.
    app.call(Method::DELETE, &format!("/v1/rules/{rule}"), None, 204)
        .await;
    until("the book socket to close", || fakes.clob_sockets() == 0).await;
    real_pause(QUIET).await;
    assert_eq!(fakes.clob_sockets(), 0);
    app.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn editing_a_book_rule_keeps_its_socket_and_moves_its_registrations() {
    let dir = TempDir::new().unwrap();
    let (manual, clock) = manual();
    let fakes = Fakes::spawn(Arc::clone(&clock)).await;
    let app = start(&fakes, &dir.path().join("data"), clock).await;
    let rule = app
        .create(&bid_rule(&[BOOK_TOKEN], "0.05", true, &[]))
        .await;
    until("the token's subscription", || {
        fakes.book_sockets(BOOK_TOKEN) == 1
    })
    .await;
    let stale = app.counter(STALE_EDGES).await;

    // Version 2 watches a second token as well: its subscription shows the new version
    // registered, the first token's taken over before version 1 let it go.
    let edited = bid_rule(&[BOOK_TOKEN, SECOND_TOKEN], "0.04", true, &[]);
    let path = format!("/v1/rules/{rule}");
    app.call(Method::PUT, &path, Some(&edited), 200).await;
    until("the second token's subscription", || {
        fakes.book_sockets(SECOND_TOKEN) == 1
    })
    .await;
    assert_eq!(fakes.clob_sockets(), 1, "the edit keeps the socket");
    assert!(
        fakes
            .clob
            .messages()
            .iter()
            .all(|message| message.socket == 0),
        "{:?}",
        fakes.clob.messages()
    );
    assert_eq!(fakes.book_sockets(BOOK_TOKEN), 1);

    fakes.best_bid_falls(manual.now());
    app.as_time_passes(&manual, "the open alert", async |app| {
        !app.alerts().await.is_empty()
    })
    .await;
    let alerts = app.alerts().await;
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert_eq!(alerts[0]["rule"], json!({"id": rule, "version": 2}));
    assert_eq!(alerts[0]["type"], json!("alert.fired"));
    assert_eq!(app.counter(STALE_EDGES).await, stale);
    app.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_shadow_book_rule_records_its_crossing_and_sends_nothing() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let (manual, clock) = manual();
    let fakes = Fakes::spawn(Arc::clone(&clock)).await;
    let discord = FakeDiscord::spawn().await.unwrap();
    discord.add_webhook(DISCORD_WEBHOOK, DISCORD_TOKEN);
    let proxy = discord.origin();
    let app = start_with(
        &fakes,
        &data,
        Arc::clone(&clock),
        &[(DISCORD_PROXY, &proxy)],
    )
    .await;
    let chat = app.discord_destination().await;
    let rule = app
        .create(&bid_rule(&[BOOK_TOKEN], "0.05", false, &[&chat]))
        .await;
    real_pause(QUIET).await;
    assert_eq!(fakes.clob_sockets(), 0, "a paused rule watches nothing");
    app.set_status(&rule, "shadow").await;
    until("the token's subscription", || {
        fakes.book_sockets(BOOK_TOKEN) == 1
    })
    .await;

    fakes.best_bid_falls(manual.now());
    // The rules page counts the match as stopped, and nothing as fired.
    app.as_time_passes(&manual, "the shadow suppression", async |app| {
        app.rules_page().await.contains("<td>0</td><td>1</td>")
    })
    .await;
    real_pause(QUIET).await;
    assert!(app.alerts().await.is_empty());
    assert!(discord.received().is_empty(), "{:?}", discord.received());
    app.stop().await;

    let store = SqliteStore::open(&data.join(DATABASE_FILE), clock)
        .await
        .unwrap();
    let tenants = store.tenants().await.unwrap();
    let suppressions = store
        .suppressions(tenants[0].id, rule.parse().unwrap(), NonZeroU32::MIN)
        .await
        .unwrap();
    store.close().await.unwrap();
    assert_eq!(
        suppressions
            .iter()
            .map(|row| row.reason)
            .collect::<Vec<_>>(),
        [Suppression::Shadow]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_list_that_loses_a_token_keeps_the_other_tokens_socket_and_open_incident() {
    let dir = TempDir::new().unwrap();
    let (manual, clock) = manual();
    let fakes = Fakes::spawn(Arc::clone(&clock)).await;
    // The catalogue completes its rounds, so no feed-stale system alert joins the book rule's.
    let page = keyset_page();
    fakes
        .gamma
        .on("/markets/keyset", move |_| answer(200, page.clone()));
    let app = start(&fakes, &dir.path().join("data"), clock).await;
    let body = json!({"name": "Books", "kind": "tokens"});
    let list = app.call(Method::POST, "/v1/lists", Some(&body), 201).await;
    let list = list["id"].as_str().unwrap().to_owned();
    let members = json!({"members": [
        {"item": {"token": BOOK_TOKEN}},
        {"item": {"token": SECOND_TOKEN}},
    ]});
    let path = format!("/v1/lists/{list}/members");
    app.call(Method::POST, &path, Some(&members), 200).await;
    let rule = json!({
        "schema": "polyzing.rule/v1",
        "name": "Bid falling",
        "trigger": {
            "kind": "book.price_move",
            "tokens": {"list": list},
            "price": "best_bid",
            "direction": "down",
            "delta": "0.05",
            "window": "10s",
        },
        "routes": [],
    });
    let rule = app.create(&rule).await;
    until("both tokens' subscriptions", || {
        fakes.book_sockets(BOOK_TOKEN) == 1 && fakes.book_sockets(SECOND_TOKEN) == 1
    })
    .await;
    let stale = app.counter(STALE_EDGES).await;
    fakes.best_bid_falls(manual.now());
    wait_for(PATIENCE, "incident 1's alert", async || {
        Ok(if app.rule_alerts(&rule).await.is_empty() {
            Err("none".to_owned())
        } else {
            Ok(())
        })
    })
    .await
    .unwrap();

    // The list loses the second token; the rule keeps its version, and the first token its
    // socket, its book and its open incident.
    let gone = format!("/v1/lists/{list}/members/{SECOND_TOKEN}");
    app.call(Method::DELETE, &gone, None, 204).await;
    until("the second token's release", || {
        fakes.book_sockets(SECOND_TOKEN) == 0
    })
    .await;
    assert_eq!(fakes.clob_sockets(), 1);
    assert_eq!(fakes.book_sockets(BOOK_TOKEN), 1);
    assert!(
        fakes
            .clob
            .messages()
            .iter()
            .all(|message| message.socket == 0),
        "{:?}",
        fakes.clob.messages()
    );

    // The bid stays at 0.50: the window forgets the 0.60, and incident 1 clears.
    app.as_time_passes(&manual, "incident 1's clear", async |app| {
        app.rule_alerts(&rule)
            .await
            .iter()
            .any(|alert| alert["type"] == json!("alert.cleared"))
    })
    .await;
    let alerts = app.rule_alerts(&rule).await;
    let seen: Vec<(&Value, &Value)> = alerts
        .iter()
        .map(|alert| (&alert["type"], &alert["facts"]["incident"]))
        .collect();
    let fired = seen
        .iter()
        .filter(|(kind, _)| **kind == json!("alert.fired"))
        .count();
    assert_eq!(fired, 1, "{alerts:?}");
    assert!(
        seen.iter().all(|(_, incident)| **incident == json!(1)),
        "{alerts:?}"
    );
    assert_eq!(app.counter(STALE_EDGES).await, stale);
    app.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_list_that_loses_a_token_with_an_open_incident_retires_it_and_keeps_the_others() {
    let dir = TempDir::new().unwrap();
    let (manual, clock) = manual();
    let fakes = Fakes::spawn(Arc::clone(&clock)).await;
    let page = keyset_page();
    fakes
        .gamma
        .on("/markets/keyset", move |_| answer(200, page.clone()));
    let app = start(&fakes, &dir.path().join("data"), clock).await;
    let body = json!({"name": "Books", "kind": "tokens"});
    let list = app.call(Method::POST, "/v1/lists", Some(&body), 201).await;
    let list = list["id"].as_str().unwrap().to_owned();
    let members = json!({"members": [
        {"item": {"token": BOOK_TOKEN}},
        {"item": {"token": SECOND_TOKEN}},
    ]});
    let path = format!("/v1/lists/{list}/members");
    app.call(Method::POST, &path, Some(&members), 200).await;
    let rule = json!({
        "schema": "polyzing.rule/v1",
        "name": "Bid falling",
        "trigger": {
            "kind": "book.price_move",
            "tokens": {"list": list},
            "price": "best_bid",
            "direction": "down",
            "delta": "0.05",
            "window": "10s",
        },
        "routes": [],
    });
    let rule = app.create(&rule).await;
    until("both tokens' subscriptions", || {
        fakes.book_sockets(BOOK_TOKEN) == 1 && fakes.book_sockets(SECOND_TOKEN) == 1
    })
    .await;
    let stale = app.counter(STALE_EDGES).await;
    fakes.best_bid_falls_on(BOOK_TOKEN, manual.now());
    fakes.best_bid_falls_on(SECOND_TOKEN, manual.now());
    let of = |alerts: &[Value], kind: &str, token: &str| -> Vec<Value> {
        alerts
            .iter()
            .filter(|alert| alert["type"] == json!(kind) && alert["facts"]["token"] == json!(token))
            .cloned()
            .collect()
    };
    wait_for(PATIENCE, "both tokens' alerts", async || {
        let alerts = app.rule_alerts(&rule).await;
        Ok(
            if of(&alerts, "alert.fired", BOOK_TOKEN).is_empty()
                || of(&alerts, "alert.fired", SECOND_TOKEN).is_empty()
            {
                Err(format!("{alerts:?}"))
            } else {
                Ok(())
            },
        )
    })
    .await
    .unwrap();

    // The list loses the second token, whose detector goes with it: its open incident can no
    // longer clear on its own, so it is retired. The first token keeps its socket and incident.
    let gone = format!("/v1/lists/{list}/members/{SECOND_TOKEN}");
    app.call(Method::DELETE, &gone, None, 204).await;
    until("the second token's release", || {
        fakes.book_sockets(SECOND_TOKEN) == 0
    })
    .await;
    assert_eq!(fakes.clob_sockets(), 1);
    assert_eq!(fakes.book_sockets(BOOK_TOKEN), 1);
    app.as_time_passes(&manual, "the first token's clear", async |app| {
        let alerts = app.rule_alerts(&rule).await;
        !of(&alerts, "alert.cleared", BOOK_TOKEN).is_empty()
    })
    .await;
    let alerts = app.rule_alerts(&rule).await;
    let retired = of(&alerts, "alert.cleared", SECOND_TOKEN);
    assert_eq!(retired.len(), 1, "{alerts:?}");
    assert_eq!(retired[0]["facts"]["clear_reason"], json!("superseded"));
    let cleared = of(&alerts, "alert.cleared", BOOK_TOKEN);
    assert_eq!(cleared.len(), 1, "{alerts:?}");
    assert_ne!(cleared[0]["facts"]["clear_reason"], json!("superseded"));
    assert_eq!(cleared[0]["facts"]["incident"], json!(1));
    for token in [BOOK_TOKEN, SECOND_TOKEN] {
        assert_eq!(of(&alerts, "alert.fired", token).len(), 1, "{alerts:?}");
    }
    assert!(
        fakes
            .clob
            .messages()
            .iter()
            .all(|message| message.socket == 0),
        "{:?}",
        fakes.clob.messages()
    );
    assert_eq!(app.counter(STALE_EDGES).await, stale);
    app.stop().await;
}

// U38L: a late fill of a followed wallet's leg.

/// Another wallet whose order a followed wallet's maker fill matched.
const OTHER_TAKER: &str = "0x8888888888888888888888888888888888888888";

impl Chain {
    /// The log index the next log added to block `n` takes.
    fn next_index(&self, n: u64) -> usize {
        self.ledger.lock().unwrap().blocks[&n].1.len()
    }

    /// Adds `log` to block `n` at its next log index, from when on `eth_getLogs` returns it;
    /// returns its index.
    fn add_late(&self, n: u64, log: Log) -> usize {
        let mut ledger = self.ledger.lock().unwrap();
        let (_, logs) = ledger.blocks.get_mut(&n).unwrap();
        logs.push(log);
        logs.len() - 1
    }

    /// Sends `log`, at `index` of block `n`, to the subscriptions that carry it, without adding
    /// it to the chain `eth_getLogs` reads; says how many did.
    fn notify_only(rpc: &FakeRpc, n: u64, index: usize, log: &Log) -> usize {
        rpc.notify(
            |params| params[0] == "logs" && log.matches(&params[1]),
            log.json(n, index),
        )
    }
}

impl App {
    /// Creates a rule on every trade of [`FOLLOWED`]; returns its id.
    async fn followed_trades_rule(&self) -> String {
        self.create(&json!({
            "schema": "polyzing.rule/v1",
            "name": "Whale trades",
            "trigger": {"kind": "trade", "wallets": {"ids": [FOLLOWED]}},
            "routes": [],
        }))
        .await
    }
}

/// How the second fill of a leg reaches the app.
#[derive(Clone, Copy, Debug)]
enum LateFill {
    /// On the live subscription, after the leg's alert fired.
    Live,
    /// Only through `eth_getLogs`: the finality sweep finds it.
    Swept,
}

/// The followed wallet's maker fill fires the trade rule's alert; a second fill of the same leg
/// then comes as `late` says, and updates that alert once, with both fills. A live one stays out
/// of every `eth_getLogs` answer until its update is committed, so only the live frame can make
/// it; the sweeps that then find it add no transition.
async fn a_late_fill_updates_its_alert_once(late: LateFill) {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let (manual, clock) = manual();
    let fakes = Fakes::spawn(Arc::clone(&clock)).await;
    let chain = serve_wallet_parts(&fakes, &manual);
    let app = start(&fakes, &data, clock).await;
    let rule = app.followed_trades_rule().await;
    chain
        .until(&fakes.rpc, "the wallet's subscriptions", async || {
            wallet_subscriptions(&fakes) == 3
        })
        .await;
    let tx = 0x1a7e;
    let n = chain
        .step(&fakes.rpc, vec![Log::made(tx, SELLER, 1_000_000)])
        .await;
    chain
        .until(&fakes.rpc, "the first fill's alert", async || {
            !app.rule_alerts(&rule).await.is_empty()
        })
        .await;
    let fired = app.rule_alerts(&rule).await;
    assert_eq!(fired.len(), 1, "{fired:#?}");
    assert_eq!(fired[0]["type"], "alert.fired", "{fired:#?}");
    let alert_id = fired[0]["alert_id"].clone();
    let second = Log::made(tx, OTHER_TAKER, 3_000_000);
    let index = chain.next_index(n);
    match late {
        LateFill::Live => assert_eq!(
            Chain::notify_only(&fakes.rpc, n, index, &second),
            1,
            "one subscription carries it"
        ),
        LateFill::Swept => assert_eq!(chain.add_late(n, second.clone()), index),
    }
    chain
        .until(&fakes.rpc, "the alert updated", async || {
            app.rule_alerts(&rule).await.len() > 1
        })
        .await;
    if matches!(late, LateFill::Live) {
        assert_eq!(chain.add_late(n, second), index);
    }
    // Past the next sweeps, which find both fills.
    for _ in 0..15 {
        chain.step(&fakes.rpc, Vec::new()).await;
    }
    let transitions = app.rule_alerts(&rule).await;
    let kinds: BTreeMap<&str, usize> =
        transitions
            .iter()
            .fold(BTreeMap::new(), |mut kinds, transition| {
                *kinds
                    .entry(transition["type"].as_str().unwrap())
                    .or_default() += 1;
                kinds
            });
    assert_eq!(
        kinds,
        BTreeMap::from([("alert.fired", 1), ("alert.updated", 1)]),
        "{late:?}: {transitions:#?}"
    );
    let updated = transitions
        .iter()
        .find(|transition| transition["type"] == "alert.updated")
        .unwrap();
    assert_eq!(updated["alert_id"], alert_id, "{transitions:#?}");
    assert_eq!(updated["facts"]["fills"], json!(2), "{updated:#}");
    assert_eq!(updated["facts"]["size"], json!("4.000000"), "{updated:#}");
    app.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_late_live_fill_of_a_followed_wallets_leg_updates_its_alert_once() {
    a_late_fill_updates_its_alert_once(LateFill::Live).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_late_fill_only_the_sweep_finds_updates_its_alert_once() {
    a_late_fill_updates_its_alert_once(LateFill::Swept).await;
}
