//! U39: RSS at 600 book tokens, 10,000 rules and 1,000 wallets. #[ignore] benchmark.
//!
//! The real `polyzing serve` runs as a child process on the host clock, with every Polymarket URL
//! and the RPC pointed at the fakes of `u39_bench_latency`, which run in this test's process. So
//! the RSS read is the app's alone: no harness, fake or request history is in it. Through the API
//! the app gets 600 `book.price_move` rules, one per token of the recorded first CLOB frame, which
//! the fake CLOB then sends, so 600 books are built; a wallet list of 1,000 wallets with one
//! `position.changed` rule on it, so S2 and S3 subscribe them and seeding starts (at the Data API
//! budget's pace, so not every wallet is seeded when measured); and 9,399 connector rules: 10,000
//! rules in all, counting the [`PROBES`] probe rules below.
//!
//! Before RSS is read, every book is shown to be live: each token gets a book with its best bid
//! at 0.60 and then a price change that takes it to 0.50, and each of the 600 rules must fire for
//! its own token. Then each token gets its recorded book back, stamped now, and the app runs
//! [`SETTLE`] with that load. Alerts outlive a reconnect but books do not: a new socket starts
//! its tokens' books over, empty until the fake sends them again, which this test never does. So
//! the sockets that subscribed are read from the fake right before the live check and again right
//! after the RSS read, and must be the same, each still open.
//!
//! The fake only queues frames for its sockets, so the restored depth is checked in the child
//! itself, on [`PROBES`] tokens right before the RSS read and [`PROBES`] others right after it.
//! Each probed token gets a fresh `book.price_move` rule on a window no other rule uses, then a
//! `price_change` that rewrites its lowest recorded bid as it is, which arms the rule, and one
//! that removes its highest recorded bid. Neither reports best levels, so the child computes the
//! best bid from the depth it holds. Only a book holding the recorded depth falls from that bid
//! to the next one: the rule must fire with exactly those two prices. A book left as the live
//! check left it (one bid at 0.50) or an empty one would not fire, since the probed tokens' top
//! recorded bid is neither 0.50 nor 0.60. This checks the top two bid levels of the sampled
//! tokens, not every level of every book, and the probes before the read leave each of their
//! books one bid short when RSS is read. The health page's `clob_books` row is read right
//! before and right after the RSS read too, and only logged.
//!
//! The child's `VmRSS` (`/proc/<pid>/status`) is read once it started empty, once the rules and
//! wallets are made, and at the end; `VmHWM` is its peak. The allocator's arenas count too: run
//! once more with `MALLOC_ARENA_MAX=2`, which the test passes on to the child, to see how much of
//! the RSS is glibc keeping freed memory. Run with `cargo test --release -p polyzing --test it
//! u39_bench_memory -- --ignored --nocapture`.

#![cfg(test)]

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use polyzing_app::config::core::{BIND, DATA_DIR, LOG};
use polyzing_app::config::sources::{
    CLOB_URL, CLOB_WS_URL, DATA_API_URL, GAMMA_URL, RPC_HTTPS, RPC_WSS,
};
use polyzing_core::clock::{Clock, SystemClock, UtcMillis};
use polyzing_e2e::app::{Auth, Client, Method, Session};
use polyzing_e2e::process::{Binary, Serve};
use polyzing_e2e::scenario::{tiered_rule, transitions};
use polyzing_testkit::tempdir::TempDir;
use serde_json::{Value, json};

use crate::u25a_skeleton::PASSWORD;
use crate::u39_bench_latency::{Fakes, answer, empty_page, post};

const BOOK_TOKENS: usize = 600;
const WALLETS: usize = 1_000;
const RULES: usize = 10_000;
/// Rules created at once.
const CLIENTS: usize = 8;
/// How long the app runs with its load before RSS is read.
const SETTLE: Duration = Duration::from_secs(60);
/// The budget (A §19).
const BUDGET_MB: u64 = 300;
/// The members one list request takes at most (`MAX_LIST_VALUES`).
const MEMBERS_PER_REQUEST: usize = 500;
/// The longest the app may take to start, subscribe its tokens or fire every book rule.
const PATIENCE: Duration = Duration::from_secs(120);
/// Tokens probed for their recorded depth right before the RSS read, and as many others right
/// after it.
const PROBES: usize = 12;
/// The window of the probe rules, which no other rule uses, so their series start fresh.
const PROBE_WINDOW: &str = "5m";
/// The glibc setting passed on to the child when the test has it.
const ARENAS: &str = "MALLOC_ARENA_MAX";

const FIRST_FRAME: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../polyzing-testkit/fixtures/clob/market_first_frame.json"
));
const POSITIONS_PAGE: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../polyzing-testkit/fixtures/data_api/v2_positions_open_p1.json"
));

/// A field of `/proc/<pid>/status` in kB.
fn status_kb(pid: u32, field: &str) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let line = status.lines().find(|line| line.starts_with(field)).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

/// The pid of this process's one `polyzing serve` child, from each thread's `children`.
fn serve_pid() -> u32 {
    let mut pids = Vec::new();
    for task in std::fs::read_dir("/proc/self/task").unwrap() {
        // A thread that ended meanwhile has no file left; it had no child of interest.
        let children =
            std::fs::read_to_string(task.unwrap().path().join("children")).unwrap_or_default();
        pids.extend(
            children
                .split_whitespace()
                .map(|pid| pid.parse::<u32>().unwrap()),
        );
    }
    let serving: Vec<u32> = pids
        .into_iter()
        .filter(|pid| {
            std::fs::read(format!("/proc/{pid}/cmdline"))
                .is_ok_and(|line| line.split(|byte| *byte == 0).any(|arg| arg == b"serve"))
        })
        .collect();
    assert_eq!(serving.len(), 1, "polyzing serve children: {serving:?}");
    serving[0]
}

/// Starts `polyzing serve` on `dir` with the fakes, sets it up and logs the Owner in.
async fn serve(fakes: &Fakes, dir: &Path) -> (Serve, Client, Session) {
    let data_dir = dir.join("data");
    let mut binary = Binary::new(env!("CARGO_BIN_EXE_polyzing"), dir)
        .env(DATA_DIR, data_dir.to_str().unwrap())
        .env(BIND, "127.0.0.1:0")
        .env(LOG, "info")
        .env(DATA_API_URL, fakes.data.origin())
        .env(GAMMA_URL, fakes.gamma.origin())
        .env(CLOB_URL, fakes.clob.rest_origin())
        .env(CLOB_WS_URL, fakes.clob.ws_url())
        .env(RPC_WSS, fakes.rpc.ws_url())
        .env(RPC_HTTPS, fakes.rpc.http_url());
    if let Ok(arenas) = std::env::var(ARENAS) {
        binary = binary.env(ARENAS, arenas);
    }
    let mut serve = binary.serve("memory").unwrap();
    let addr = serve.listening(PATIENCE).await.unwrap();
    let client = Client::new(addr).unwrap();
    let token = std::fs::read_to_string(data_dir.join("setup-token")).unwrap();
    client.setup(token.trim_end(), PASSWORD).await.unwrap();
    let session = client.login(PASSWORD).await.unwrap();
    (serve, client, session)
}

/// `book`'s token opened at `at` with bids at 0.50 and 0.60 and an ask at 0.70, as one
/// `book` message.
fn opening_book(book: &Value, at: UtcMillis) -> String {
    json!({
        "event_type": "book",
        "market": book["market"],
        "asset_id": book["asset_id"],
        "timestamp": at.as_millis().to_string(),
        "hash": "0",
        "bids": [{"price": "0.50", "size": "100"}, {"price": "0.60", "size": "100"}],
        "asks": [{"price": "0.70", "size": "100"}],
        "tick_size": "0.01",
        "last_trade_price": "0.6",
    })
    .to_string()
}

/// The 0.60 bid of [`opening_book`] gone at `at`: the best bid falls to 0.50.
fn best_bid_gone(book: &Value, at: UtcMillis) -> String {
    json!({
        "event_type": "price_change",
        "market": book["market"],
        "timestamp": at.as_millis().to_string(),
        "price_changes": [{
            "asset_id": book["asset_id"], "price": "0.60", "size": "0", "side": "BUY",
            "hash": "0", "best_bid": "0.50", "best_ask": "0.70",
        }],
    })
    .to_string()
}

/// The sockets that have subscribed to the fake CLOB so far, by the fake's connect order. A
/// reconnect shows as a socket not in an earlier reading.
fn subscribed_sockets(fakes: &Fakes) -> BTreeSet<usize> {
    fakes
        .clob
        .messages()
        .iter()
        .map(|message| message.socket)
        .collect()
}

/// The `clob_books` row of the health page as text: its state, since when, lag and details.
async fn books_health(client: &Client, session: &Session) -> String {
    let reply = client
        .send(Method::GET, "/health", Auth::Session(session), None)
        .await
        .unwrap();
    assert_eq!(reply.status, 200, "{}", reply.text());
    let page = reply.text();
    let row = page
        .split("<code>clob_books</code>")
        .nth(1)
        .and_then(|rest| rest.split("</tr>").next())
        .unwrap_or("no clob_books row");
    let mut text = String::new();
    let mut in_tag = false;
    for c in row.chars() {
        match c {
            '<' => {
                in_tag = true;
                text.push(' ');
            }
            '>' => in_tag = false,
            _ if !in_tag => text.push(c),
            _ => {}
        }
    }
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// A price such as `"0.52"` in millionths.
fn micros(price: &str) -> u64 {
    let (whole, fraction) = price.split_once('.').unwrap_or((price, ""));
    assert!(fraction.len() <= 6, "price {price}");
    let fraction = format!("{fraction:0<6}");
    whole.parse::<u64>().unwrap() * 1_000_000 + fraction.parse::<u64>().unwrap()
}

/// A recorded book probed for its depth: its token, highest bid and next bid, and the frames
/// that touch its lowest bid and remove its highest.
struct Probe {
    token: String,
    high: u64,
    next: u64,
    touch: Value,
    fall: Value,
}

impl Probe {
    /// The probe of `book`, when its recorded bids allow one: at least two, the highest at least
    /// a cent above the next, and neither 0.50 nor 0.60, the bids the live check left.
    fn of(book: &Value) -> Option<Self> {
        let mut bids: Vec<(u64, &str, &str)> = book["bids"]
            .as_array()?
            .iter()
            .map(|level| {
                let price = level["price"].as_str().unwrap();
                (micros(price), price, level["size"].as_str().unwrap())
            })
            .collect();
        bids.sort_unstable_by_key(|(micros, _, _)| *micros);
        let [(_, low, low_size), .., (next, _, _), (high, high_price, _)] = bids[..] else {
            return None;
        };
        if high < next + 10_000 || high == 500_000 || high == 600_000 {
            return None;
        }
        let change = |price: &str, size: &str| {
            json!({
                "event_type": "price_change",
                "market": book["market"],
                "price_changes": [{
                    "asset_id": book["asset_id"], "price": price, "size": size, "side": "BUY",
                    "hash": "0",
                }],
            })
        };
        Some(Self {
            token: book["asset_id"].as_str()?.to_owned(),
            high,
            next,
            touch: change(low, low_size),
            fall: change(high_price, "0"),
        })
    }

    fn rule(&self) -> Value {
        json!({
            "schema": "polyzing.rule/v1",
            "name": "Depth probe",
            "trigger": {
                "kind": "book.price_move",
                "tokens": {"ids": [self.token]},
                "price": "best_bid",
                "direction": "down",
                "delta": "0.01",
                "window": PROBE_WINDOW,
            },
            "routes": [],
        })
    }
}

/// `frame` stamped now, to every socket.
fn send_now(fakes: &Fakes, frame: &Value) {
    let mut frame = frame.clone();
    frame["timestamp"] = json!(SystemClock.now().as_millis().to_string());
    fakes
        .clob
        .send(|messages| !messages.is_empty(), &frame.to_string());
}

/// Probes `probes`, whose rules are `rules`: touches each lowest bid a few times so that every
/// rule is registered and armed, removes each highest bid, and waits until each rule fired from
/// that bid to the next. Returns how long that took.
async fn probe_depth(
    fakes: &Fakes,
    client: &Client,
    reader: &str,
    probes: &[Probe],
    rules: &[String],
) -> Duration {
    let begun = SystemClock.now();
    for _ in 0..3 {
        for probe in probes {
            send_now(fakes, &probe.touch);
        }
        SystemClock.sleep(Duration::from_secs(1)).await;
    }
    for probe in probes {
        send_now(fakes, &probe.fall);
    }
    let deadline = SystemClock.now().saturating_add(PATIENCE);
    loop {
        let all = transitions(client, Auth::Key(reader)).await.unwrap();
        let fired: Vec<&Value> = all
            .iter()
            .filter(|transition| {
                rules
                    .iter()
                    .any(|rule| transition["rule"]["id"].as_str() == Some(rule.as_str()))
            })
            .collect();
        let shown = probes
            .iter()
            .zip(rules)
            .filter(|(probe, rule)| {
                fired.iter().any(|transition| {
                    let facts = &transition["facts"];
                    transition["rule"]["id"].as_str() == Some(rule.as_str())
                        && facts["token"].as_str() == Some(probe.token.as_str())
                        && facts["reference_price"].as_str().map(micros) == Some(probe.high)
                        && facts["price"].as_str().map(micros) == Some(probe.next)
                })
            })
            .count();
        if shown == probes.len() {
            return SystemClock.now().saturating_duration_since(begun);
        }
        assert!(
            SystemClock.now() < deadline,
            "{shown} of {} probed books fell from their recorded best bid to the next; probe alerts: {fired:?}",
            probes.len()
        );
        SystemClock.sleep(Duration::from_secs(1)).await;
    }
}

/// The distinct tokens the alerts so far fired for, read with `reader`.
async fn fired_tokens(client: &Client, reader: &str) -> BTreeSet<String> {
    transitions(client, Auth::Key(reader))
        .await
        .unwrap()
        .iter()
        .filter_map(|transition| transition["facts"]["token"].as_str().map(ToOwned::to_owned))
        .collect()
}

fn wallet(n: usize) -> String {
    format!("0x{:040x}", 0xa000_0000_usize + n)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "benchmark: several minutes of real time; run in release with --ignored --nocapture"]
async fn rss_at_600_book_tokens_10k_rules_and_1000_wallets() {
    let fakes = Fakes::spawn().await;
    let positions = empty_page(POSITIONS_PAGE);
    fakes
        .data
        .on("/v2/positions", move |_| answer(200, positions.clone()));
    fakes.data.on("/v2/resolutions", |_| {
        answer(200, br#"{"data":[]}"#.to_vec())
    });
    let frame: Vec<Value> = serde_json::from_str(FIRST_FRAME).unwrap();
    let books = &frame[..BOOK_TOKENS];
    let tokens: Vec<String> = books
        .iter()
        .map(|book| book["asset_id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        tokens.iter().collect::<BTreeSet<_>>().len(),
        BOOK_TOKENS,
        "distinct tokens"
    );

    let dir = TempDir::new().unwrap();
    let (mut app, client, session) = serve(&fakes, dir.path()).await;
    let pid = serve_pid();
    let started_kb = status_kb(pid, "VmRSS:");
    let key = post(
        &client,
        &session,
        "/v1/keys",
        &json!({"scopes": ["alerts:read"]}),
    )
    .await;
    let reader = key["key"].as_str().unwrap().to_owned();
    let begun = SystemClock.now();

    let list = post(
        &client,
        &session,
        "/v1/lists",
        &json!({"name": "Followed", "kind": "wallets"}),
    )
    .await;
    let list = list["id"].as_str().unwrap().to_owned();
    let wallets: Vec<String> = (0..WALLETS).map(wallet).collect();
    for chunk in wallets.chunks(MEMBERS_PER_REQUEST) {
        let members: Vec<Value> = chunk
            .iter()
            .map(|wallet| json!({"item": {"wallet": wallet}}))
            .collect();
        let path = format!("/v1/lists/{list}/members");
        let reply = client
            .send(
                Method::POST,
                &path,
                Auth::Session(&session),
                Some(&json!({"members": members})),
            )
            .await
            .unwrap();
        assert_eq!(reply.status, 200, "{}", reply.text());
    }
    let source = post(&client, &session, "/v1/sources", &json!({"name": "bench"})).await;
    let source = source["id"].as_str().unwrap().to_owned();

    let mut bodies: Vec<Value> = tokens
        .iter()
        .map(|token| {
            json!({
                "schema": "polyzing.rule/v1",
                "name": "Bid falling",
                "trigger": {
                    "kind": "book.price_move",
                    "tokens": {"ids": [token]},
                    "price": "best_bid",
                    "direction": "down",
                    "delta": "0.05",
                    "window": "1m",
                },
                "routes": [],
            })
        })
        .collect();
    bodies.push(json!({
        "schema": "polyzing.rule/v1",
        "name": "Followed opens",
        "trigger": {"kind": "position.changed", "wallets": {"list": list}, "actions": ["open"]},
        "routes": [],
    }));
    while bodies.len() < RULES - 2 * PROBES {
        bodies.push(tiered_rule(
            &format!("Connector {}", bodies.len()),
            &source,
            &json!([]),
        ));
    }
    let bodies = Arc::new(bodies);
    let next = Arc::new(AtomicUsize::new(0));
    let workers: Vec<_> = (0..CLIENTS)
        .map(|_| {
            let (client, session, bodies, next) = (
                client.clone(),
                session.clone(),
                Arc::clone(&bodies),
                Arc::clone(&next),
            );
            tokio::spawn(async move {
                while let Some(body) = bodies.get(next.fetch_add(1, Ordering::Relaxed)) {
                    post(&client, &session, "/v1/rules", body).await;
                }
            })
        })
        .collect();
    for worker in workers {
        worker.await.unwrap();
    }
    let loaded = SystemClock.now().saturating_duration_since(begun);
    let rules_kb = status_kb(pid, "VmRSS:");

    // The shards subscribe their tokens; then the recorded first frame builds the books.
    let deadline = SystemClock.now().saturating_add(PATIENCE);
    loop {
        let subscribed: usize = fakes
            .clob
            .messages()
            .iter()
            .filter_map(|message| message.message["assets_ids"].as_array().map(Vec::len))
            .sum();
        if subscribed >= BOOK_TOKENS {
            break;
        }
        assert!(
            SystemClock.now() < deadline,
            "{subscribed} tokens subscribed"
        );
        SystemClock.sleep(Duration::from_millis(100)).await;
    }
    let sockets = fakes
        .clob
        .send(|messages| !messages.is_empty(), FIRST_FRAME);
    // Every book is live once each token's rule fires on a fall its own book shows.
    SystemClock.sleep(Duration::from_secs(2)).await;
    let epoch = subscribed_sockets(&fakes);
    let at = SystemClock.now();
    for book in books {
        for message in [opening_book(book, at), best_bid_gone(book, at)] {
            fakes.clob.send(|messages| !messages.is_empty(), &message);
        }
    }
    let deadline = SystemClock.now().saturating_add(PATIENCE);
    let live = loop {
        let fired = fired_tokens(&client, &reader).await;
        let live = tokens.iter().filter(|token| fired.contains(*token)).count();
        if live == BOOK_TOKENS {
            break live;
        }
        if SystemClock.now() >= deadline {
            let metrics = client
                .send(Method::GET, "/metrics", Auth::Anonymous, None)
                .await
                .unwrap()
                .text();
            let counters: Vec<&str> = metrics
                .lines()
                .filter(|line| {
                    !line.starts_with('#') && (line.contains("clob") || line.contains("edge"))
                })
                .collect();
            let all = transitions(&client, Auth::Key(&reader)).await.unwrap();
            assert_eq!(
                live,
                BOOK_TOKENS,
                "book rules fired; {} tokens alerted, {} alerts in all, the first {:?}; counters {counters:?}",
                fired.len(),
                all.len(),
                all.first()
            );
        }
        SystemClock.sleep(Duration::from_secs(1)).await;
    };
    // The recorded depth back on every book, stamped now so that it is not stale.
    let at = SystemClock.now();
    for book in books {
        let mut restored = book.clone();
        restored["event_type"] = json!("book");
        restored["timestamp"] = json!(at.as_millis().to_string());
        let reached = fakes
            .clob
            .send(|messages| !messages.is_empty(), &restored.to_string());
        assert_eq!(
            reached, sockets,
            "sockets open when the books were restored"
        );
    }
    SystemClock.sleep(SETTLE).await;

    // Books 0 is restored again after the RSS read, so it is not probed.
    let probes: Vec<Probe> = books[1..]
        .iter()
        .filter_map(Probe::of)
        .take(2 * PROBES)
        .collect();
    assert_eq!(
        probes.len(),
        2 * PROBES,
        "recorded books that can be probed"
    );
    let mut probe_rules = Vec::with_capacity(probes.len());
    for probe in &probes {
        let rule = post(&client, &session, "/v1/rules", &probe.rule()).await;
        probe_rules.push(rule["id"].as_str().unwrap().to_owned());
    }
    let (before, after) = probes.split_at(PROBES);
    let (rules_before, rules_after) = probe_rules.split_at(PROBES);
    let probed_before = probe_depth(&fakes, &client, &reader, before, rules_before).await;
    let health_before = books_health(&client, &session).await;
    let after_kb = status_kb(pid, "VmRSS:");
    let peak_kb = status_kb(pid, "VmHWM:");
    let health_after = books_health(&client, &session).await;
    let probed_after = probe_depth(&fakes, &client, &reader, after, rules_after).await;
    // No socket came or went from the live check to the RSS read, so no book was started over
    // by a reconnect. The probes show the recorded depth held only on the sampled tokens, and
    // only their top two bid levels, not every level of all 600 books; the probes before the read
    // removed one bid from each of their books. A frame that only restores the first book again
    // counts the sockets still open.
    let restored_first = {
        let mut restored = books[0].clone();
        restored["event_type"] = json!("book");
        restored["timestamp"] = json!(SystemClock.now().as_millis().to_string());
        fakes
            .clob
            .send(|messages| !messages.is_empty(), &restored.to_string())
    };
    assert_eq!(
        subscribed_sockets(&fakes),
        epoch,
        "a socket subscribed between the live check and the RSS read: its books started over"
    );
    assert_eq!(
        restored_first, sockets,
        "sockets still open after the RSS read"
    );
    let positions_asked = fakes
        .data
        .requests()
        .iter()
        .filter(|request| request.path.starts_with("/v2/positions"))
        .count();
    println!(
        "rss: recorded depth held in the child: {PROBES} probed books fell from their recorded best bid to the next right before the RSS read (in {probed_before:?}) and {PROBES} others right after it (in {probed_after:?})"
    );
    println!(
        "rss: the same {} sockets from the live check to after the RSS read; the health page's clob_books row before it: {health_before}; after it: {health_after}",
        epoch.len()
    );
    println!(
        "rss: {RULES} rules, {BOOK_TOKENS} book tokens on {sockets} sockets ({live} books shown live), {WALLETS} wallets created in {loaded:?}; /v2/positions asked {positions_asked} times by the time RSS was read; {ARENAS}={}",
        std::env::var(ARENAS).unwrap_or_else(|_| "unset".to_owned())
    );
    println!(
        "rss: the polyzing serve child: {} MB once it started empty, {} MB with the rules and wallets made, {} MB after the books and {SETTLE:?} (budget {BUDGET_MB} MB); peak {} MB",
        started_kb / 1_024,
        rules_kb / 1_024,
        after_kb / 1_024,
        peak_kb / 1_024,
    );
    app.terminate().unwrap();
    assert!(app.exited(PATIENCE).await.unwrap().success());
}
