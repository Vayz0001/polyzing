//! U45a: the sources component in the normal wiring, every Polymarket URL pointed at fakes.
//!
//! With zero rules nothing connects; adding, pausing, shadowing and deleting a rule starts and
//! stops the parts it needs; a shutdown with parts running ends cleanly, closes them and keeps
//! what they put on the facts lane; and the RPC
//! section refuses plain schemes off loopback and gives dRPC's keyless endpoint its CU plan.
//!
//! Left for U45b, with the chain source: the followed wallet's open alert through the public API
//! to the fake Discord, positions, the reconciler and failover. Book shards wait for the engine
//! to share per-rule-version detector registrations.

#![cfg(test)]

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use polyzing_app::config::core::{BIND, DATA_DIR, DATABASE_FILE};
use polyzing_app::config::sources::{
    CLOB_URL, CLOB_WS_URL, DATA_API_URL, GAMMA_URL, RPC_HOT, RPC_HTTPS, RPC_WSS, SOURCES,
    SourcesConfig,
};
use polyzing_app::config::{ConfigError, Env};
use polyzing_core::clock::{Clock, SystemClock, UtcMillis};
use polyzing_core::seams::{CursorKey, GammaOrder, SourceCursor};
use polyzing_e2e::app::{Auth, Client, InProcess, Method, Session};
use polyzing_e2e::scenario::wait_for;
use polyzing_store::markets::SourceCursors as _;
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::fake_clob::FakeClob;
use polyzing_testkit::fake_data_api::{FakeDataApi, Reply, Request};
use polyzing_testkit::fake_gamma::FakeGamma;
use polyzing_testkit::fake_rpc::FakeRpc;
use polyzing_testkit::tempdir::TempDir;
use serde_json::{Value, json};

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
}

impl Fakes {
    async fn spawn(clock: Arc<dyn Clock>) -> Self {
        let gamma = FakeGamma::spawn().await.unwrap();
        // Every connection the app opens must show up as a request.
        gamma.set_resets(false);
        Self {
            data: FakeDataApi::spawn().await.unwrap(),
            gamma,
            clob: FakeClob::spawn(Arc::clone(&clock)).await.unwrap(),
            rpc: FakeRpc::spawn(clock).await.unwrap(),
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
            (RPC_WSS, self.rpc.ws_url()),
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

    /// Creates a rule on a followed wallet's new positions, which needs only the chain parts.
    async fn wallet_rule(&self) {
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
        self.call(Method::POST, "/v1/rules", Some(&body), 201).await;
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
async fn a_rule_needing_unwired_parts_fails_readiness_without_blaming_the_config() {
    let dir = TempDir::new().unwrap();
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let fakes = Fakes::spawn(Arc::clone(&clock)).await;
    let app = start(&fakes, &dir.path().join("data"), clock).await;
    app.ready_is(200).await;
    // A token's book needs book shards, which this build does not run.
    app.book_rule().await;
    app.ready_is(503).await;
    let page = app.health_page().await;
    assert!(!page.contains("off (POLYZING_SOURCES)"), "{page}");
    assert!(page.contains("not available in this build"), "{page}");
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
