//! U37: the health and wallet pages and market search, through the real router and layers over
//! the real SQLite store, with a browser session (or an API key) as the credential.

use std::error::Error;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::header::{
    AUTHORIZATION, CONTENT_TYPE, COOKIE, HOST, ORIGIN, RETRY_AFTER, SET_COOKIE,
};
use axum::http::{Request, StatusCode};
use futures_util::future::BoxFuture;
use polyzing_core::clock::UtcMillis;
use polyzing_core::crypto::{ApiKey, MasterKey, PasswordHash};
use polyzing_core::event::kinds::{MarketLink, MarketRef};
use polyzing_core::ids::{BlockNumber, ConditionId, ProtocolVersion, TenantId, TokenId, Wallet};
use polyzing_core::money::{Shares, Usdc};
use polyzing_core::seams::{
    AuditOutcome, HealthView, MarketHit, MarketQuery, MarketSearch, MarketSearchError, MarketSlug,
    Measurement, OutcomeHit, PartHealth, PartState, PositionState, Seeding, SourceHealth,
    SourcePart, UnknownReason, WalletPosition, WalletStatus, WalletStatusError, WalletStatusView,
};
use polyzing_store::auth::{
    ApiKeyStore, ApiScope, ApiScopes, AuditActor, KeyGrant, NewApiKey, UserStore,
};
use polyzing_store::tenancy::TenantStore;
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_testkit::clock::ManualClock;
use polyzing_testkit::tempdir::TempDir;
use polyzing_web::ctx::{AppCtx, StorageStatus, StorageView, WriterState};
use polyzing_web::server;
use serde_json::{Value, json};
use tower::ServiceExt as _;

use crate::support;

const NOW: UtcMillis = UtcMillis::from_millis(1_764_000_000_000);
const PASSWORD: &str = "correct horse battery staple";
const SITE: &str = "http://localhost:18080";
const WALLET: &str = "0x1111111111111111111111111111111111111111";
const SCRIPT: &str = "<script>alert(1)</script>";
const ESCAPED: &str = "&#60;script&#62;alert(1)&#60;/script&#62;";
/// An outcome label that breaks out of its element unless escaped.
const LABEL: &str = "Yes</small><img src=x onerror=\"alert(2)\">";
const LABEL_ESCAPED: &str = "Yes&#60;/small&#62;&#60;img src=x onerror=&#34;alert(2)&#34;&#62;";

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

struct FakeHealth(SourceHealth);

impl HealthView for FakeHealth {
    fn source_health(&self) -> SourceHealth {
        self.0.clone()
    }
}

struct FakeStorage(StorageStatus);

impl StorageView for FakeStorage {
    fn status(&self) -> StorageStatus {
        self.0.clone()
    }
}

/// Answers every wallet with one result and records what it was asked.
struct FakeWallets {
    answer: Result<WalletStatus, WalletStatusError>,
    asked: Mutex<Vec<(TenantId, Wallet)>>,
}

impl WalletStatusView for FakeWallets {
    fn wallet_status(
        &self,
        tenant: TenantId,
        wallet: Wallet,
    ) -> BoxFuture<'_, Result<WalletStatus, WalletStatusError>> {
        self.asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((tenant, wallet));
        let answer = self.answer.clone();
        Box::pin(async move { answer })
    }
}

/// Answers every search with one result and records what it was asked.
struct FakeMarkets {
    answer: Result<Vec<MarketHit>, MarketSearchError>,
    asked: Mutex<Vec<(String, u32)>>,
}

impl MarketSearch for FakeMarkets {
    fn search<'a>(
        &'a self,
        query: &'a MarketQuery,
        limit: NonZeroU32,
    ) -> BoxFuture<'a, Result<Vec<MarketHit>, MarketSearchError>> {
        self.asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((query.as_str().to_owned(), limit.get()));
        let answer = self.answer.clone();
        Box::pin(async move { answer })
    }

    fn by_slug<'a>(
        &'a self,
        _slug: &'a MarketSlug,
    ) -> BoxFuture<'a, Result<Option<MarketHit>, MarketSearchError>> {
        Box::pin(async { Ok(None) })
    }
}

/// What the fakes answer.
struct Parts {
    health: SourceHealth,
    storage: StorageStatus,
    wallet: Result<WalletStatus, WalletStatusError>,
    markets: Result<Vec<MarketHit>, MarketSearchError>,
}

impl Default for Parts {
    fn default() -> Self {
        Self {
            health: SourceHealth::NotConfigured,
            storage: StorageStatus {
                writer: WriterState::Accepting,
                database_bytes: None,
                last_backup: None,
            },
            wallet: Err(WalletStatusError::NotConfigured),
            markets: Err(MarketSearchError::NotConfigured),
        }
    }
}

struct Harness {
    app: Router,
    wallets: Arc<FakeWallets>,
    markets: Arc<FakeMarkets>,
    tenant: TenantId,
    session: String,
    key: String,
    _dir: TempDir,
}

struct Page {
    status: StatusCode,
    html: String,
    retry_after: Option<String>,
    content_type: Option<String>,
}

async fn harness(parts: Parts) -> TestResult<Harness> {
    let dir = TempDir::new()?;
    let clock = ManualClock::new(NOW);
    let store = Arc::new(
        SqliteStore::open(&dir.path().join("polyzing.db"), Arc::new(clock.clone())).await?,
    );
    let tenant = store.ensure_default_tenant(NOW).await?;
    let hash = PasswordHash::hash(&PASSWORD.to_owned().into())?;
    store
        .create_owner(tenant, &hash, AuditActor::System, NOW)
        .await?;
    let master = MasterKey::generate()?;
    let wallets = Arc::new(FakeWallets {
        answer: parts.wallet,
        asked: Mutex::new(Vec::new()),
    });
    let markets = Arc::new(FakeMarkets {
        answer: parts.markets,
        asked: Mutex::new(Vec::new()),
    });
    let base = support::app_ctx()?;
    let ctx = AppCtx {
        store: Arc::clone(&store),
        clock: Arc::new(clock),
        entitlements: base.entitlements,
        ingest: base.ingest,
        engine: base.engine,
        committed: base.committed,
        storage: Arc::new(FakeStorage(parts.storage)),
        enrich: base.enrich,
        discord_setup: base.discord_setup,
        health: Arc::new(FakeHealth(parts.health)),
        market_search: Arc::clone(&markets) as Arc<dyn MarketSearch>,
        wallet_status: Arc::clone(&wallets) as Arc<dyn WalletStatusView>,
        public_replay: base.public_replay,
        destination_kinds: base.destination_kinds,
        api_key_pepper: Arc::new(master.api_key_pepper_subkey()?),
        settings: base.settings,
        metrics: base.metrics,
    };
    let app = server::app(ctx);
    let login = Request::post("/login")
        .header(HOST, "localhost:18080")
        .header(ORIGIN, SITE)
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "password={}",
            PASSWORD.replace(' ', "+")
        )))?;
    let response = app.clone().oneshot(login).await?;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let session = response
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find_map(|value| value.strip_prefix("__Host-pz_session="))
        .and_then(|rest| rest.split(';').next())
        .ok_or("no session cookie")?
        .to_owned();
    // A key that may only read alerts: market search needs no particular scope.
    let api_key = ApiKey::generate()?;
    let new = NewApiKey {
        id: api_key.id(),
        mac: api_key.mac(&master.api_key_pepper()?),
        grant: KeyGrant::new(
            [ApiScope::AlertsRead].into_iter().collect::<ApiScopes>(),
            None,
        )?,
        expires_at: None,
    };
    store
        .create_api_key(tenant, &new, AuditActor::System, NOW)
        .await?;
    Ok(Harness {
        app,
        wallets,
        markets,
        tenant,
        session,
        key: api_key.expose_secret().to_owned(),
        _dir: dir,
    })
}

impl Harness {
    async fn send(&self, request: Request<Body>) -> TestResult<Page> {
        let response = self.app.clone().oneshot(request).await?;
        let status = response.status();
        let header = |name| {
            response
                .headers()
                .get(name)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned)
        };
        let (retry_after, content_type) = (header(RETRY_AFTER), header(CONTENT_TYPE));
        let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024).await?;
        Ok(Page {
            status,
            html: String::from_utf8_lossy(&bytes).into_owned(),
            retry_after,
            content_type,
        })
    }

    async fn get(&self, path: &str) -> TestResult<Page> {
        let request = Request::get(path)
            .header(HOST, "localhost:18080")
            .header(COOKIE, format!("__Host-pz_session={}", self.session))
            .body(Body::empty())?;
        self.send(request).await
    }

    async fn get_anonymous(&self, path: &str) -> TestResult<Page> {
        let request = Request::get(path)
            .header(HOST, "localhost:18080")
            .body(Body::empty())?;
        self.send(request).await
    }

    async fn get_with_key(&self, path: &str) -> TestResult<Page> {
        let request = Request::get(path)
            .header(HOST, "localhost:18080")
            .header(AUTHORIZATION, format!("Bearer {}", self.key))
            .body(Body::empty())?;
        self.send(request).await
    }

    fn asked_wallets(&self) -> Vec<(TenantId, Wallet)> {
        self.wallets
            .asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn asked_markets(&self) -> Vec<(String, u32)> {
        self.markets
            .asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

fn json_of(page: &Page) -> Value {
    serde_json::from_str(&page.html).unwrap_or(Value::Null)
}

fn part(part: SourcePart, state: PartState) -> PartHealth {
    PartHealth {
        part,
        state,
        since: NOW,
        lag: None,
        last_error: None,
        measurements: Vec::new(),
    }
}

fn measurement(name: &'static str, value: u64) -> Measurement {
    Measurement { name, value }
}

/// Every part, as a monitor reports them: chain parts running, the rest idle or off.
fn running_sources() -> SourceHealth {
    let parts = SourcePart::ALL
        .iter()
        .map(|which| match which {
            SourcePart::ChainHeads => PartHealth {
                lag: Some(Duration::from_millis(1_200)),
                measurements: vec![
                    measurement("finality_lag_blocks", 64),
                    measurement("sweep_found_unseen_total", 3),
                    measurement("engine_backpressure", 1),
                    measurement("cu_days_left", 9),
                ],
                last_error: Some("finality is 64 blocks behind".to_owned()),
                ..part(*which, PartState::Degraded)
            },
            SourcePart::ChainTrades => PartHealth {
                measurements: vec![
                    measurement("trades_moved_off", 1),
                    measurement("trades_silent_seconds", 42),
                ],
                last_error: Some(format!("provider note {SCRIPT}")),
                ..part(*which, PartState::Stale)
            },
            SourcePart::Positions => part(*which, PartState::Healthy),
            SourcePart::ClobBooks => part(*which, PartState::Off),
            other => part(*other, PartState::Idle),
        })
        .collect();
    SourceHealth::Running(parts)
}

fn condition(byte: u8) -> ConditionId {
    ConditionId::from_bytes([byte; 32])
}

fn token(byte: u8) -> TokenId {
    TokenId::from_be_bytes([byte; 32])
}

fn wallet() -> Wallet {
    Wallet::from_bytes([0x11; 20])
}

fn status() -> TestResult<WalletStatus> {
    let shares = |micros| Shares::from_micros(micros).ok_or("shares out of range");
    let usdc = |micros| Usdc::from_micros(micros).ok_or("usdc out of range");
    Ok(WalletStatus {
        wallet: wallet(),
        seeding: Seeding::Done {
            at: NOW,
            block: BlockNumber::new(70_000_123),
        },
        covered_from: Some(BlockNumber::new(70_000_124)),
        positions: vec![
            WalletPosition {
                token: token(1),
                market: MarketLink::Known(MarketRef {
                    condition_id: condition(0xab),
                    question: format!("Will {SCRIPT} win?"),
                    outcome: Some(LABEL.to_owned()),
                    tags: Vec::new(),
                    end_date: None,
                    protocol: ProtocolVersion::CtfV1,
                }),
                size: shares(12_500_000)?,
                cost_basis: usdc(6_250_000)?,
                state: PositionState::Known,
            },
            WalletPosition {
                token: token(2),
                market: MarketLink::Combo {
                    condition_id: condition(0xcd),
                },
                size: shares(1_000_000)?,
                cost_basis: usdc(400_000)?,
                state: PositionState::Unknown(UnknownReason::LateLog),
            },
            WalletPosition {
                token: token(3),
                market: MarketLink::Unknown,
                size: shares(0)?,
                cost_basis: usdc(0)?,
                state: PositionState::Unknown(UnknownReason::BaselineFailed),
            },
        ],
        last_audit: Some(NOW),
        last_audit_outcome: Some(AuditOutcome::Complete),
    })
}

fn hit() -> TestResult<MarketHit> {
    Ok(MarketHit {
        condition_id: condition(0xab),
        question: format!("Will {SCRIPT} win?"),
        slug: Some(MarketSlug::new("will-it-win")?),
        outcomes: vec![
            OutcomeHit {
                label: "Yes".to_owned(),
                token: token(1),
            },
            OutcomeHit {
                label: "No".to_owned(),
                token: token(2),
            },
        ],
        tags: vec!["politics".parse()?],
        closed: false,
        end_date: Some(NOW),
    })
}

// --- The health page ---------------------------------------------------------------------------

#[tokio::test]
async fn the_health_page_says_when_no_polymarket_source_runs() {
    let harness = harness(Parts::default()).await.unwrap();
    let page = harness.get("/health").await.unwrap();
    assert_eq!(page.status, StatusCode::OK, "{}", page.html);
    assert!(
        page.html
            .contains("No Polymarket source runs in this process")
    );
    assert!(page.html.contains("accepting"), "the writer state");
}

#[tokio::test]
async fn the_health_page_lists_every_part_with_idle_and_off_ones_and_their_numbers() {
    let parts = Parts {
        health: running_sources(),
        storage: StorageStatus {
            writer: WriterState::Degraded,
            database_bytes: Some(12_345_678),
            last_backup: Some(NOW),
        },
        ..Parts::default()
    };
    let harness = harness(parts).await.unwrap();
    let page = harness.get("/health").await.unwrap();
    assert_eq!(page.status, StatusCode::OK, "{}", page.html);
    let html = &page.html;
    for which in SourcePart::ALL {
        assert!(html.contains(which.as_str()), "{which}");
    }
    assert_eq!(
        html.matches("idle: no rule needs it").count(),
        SourcePart::ALL.len() - 4,
        "{html}"
    );
    assert!(html.contains("off (POLYZING_SOURCES)"));
    assert!(
        html.contains("A part a rule needs is not serving"),
        "a stale part fails /readyz"
    );
    // The numbers the brief names, with the names Prometheus exposes.
    for text in [
        "CU days to quota",
        "cu_days_left",
        "CU governor",
        "moved S1 off the standby",
        "engine_backpressure",
        "Finality lag",
        "finality_lag_blocks",
        "S1 silent",
        "42 s",
        "sweep_found_unseen_total",
        "1.2 s",
        "finality is 64 blocks behind",
    ] {
        assert!(html.contains(text), "{text}: {html}");
    }
    assert!(
        html.contains("Combo positions are not audited"),
        "the combo audit exclusion"
    );
    // Storage.
    assert!(html.contains("over 80%"));
    assert!(html.contains("12.3 MB"));
    assert!(html.contains("2025-11-24T16:00:00.000Z"));
    // Notes come from sources: escaped.
    assert!(html.contains(ESCAPED), "{html}");
    assert!(!html.contains(SCRIPT));
}

#[tokio::test]
async fn the_health_page_says_all_is_serving_when_every_needed_part_is() {
    let parts = Parts {
        health: SourceHealth::Running(vec![
            part(SourcePart::ChainHeads, PartState::Healthy),
            part(SourcePart::ChainTrades, PartState::Degraded),
            part(SourcePart::ClobBooks, PartState::Idle),
        ]),
        ..Parts::default()
    };
    let harness = harness(parts).await.unwrap();
    let page = harness.get("/health").await.unwrap();
    assert!(
        page.html.contains("Every part a rule needs is serving"),
        "{}",
        page.html
    );
}

#[tokio::test]
async fn the_health_page_needs_a_session() {
    let harness = harness(Parts::default()).await.unwrap();
    let anonymous = harness.get_anonymous("/health").await.unwrap();
    assert_ne!(anonymous.status, StatusCode::OK);
    assert!(!anonymous.html.contains("Polymarket"));
    let keyed = harness.get_with_key("/health").await.unwrap();
    assert_ne!(keyed.status, StatusCode::OK, "pages are for people");
}

// --- The wallet page ---------------------------------------------------------------------------

#[tokio::test]
async fn the_wallet_page_shows_seeding_and_every_unknown_reason_from_the_tracker() {
    let parts = Parts {
        wallet: Ok(status().unwrap()),
        ..Parts::default()
    };
    let harness = harness(parts).await.unwrap();
    let page = harness.get(&format!("/wallets/{WALLET}")).await.unwrap();
    assert_eq!(page.status, StatusCode::OK, "{}", page.html);
    assert_eq!(harness.asked_wallets(), [(harness.tenant, wallet())]);
    let html = &page.html;
    for text in [
        WALLET,
        "seeded at block 70000123",
        "70000124",
        "12.5",
        "6.25",
        "Yes",
        "known",
        "unknown: late_log",
        "unknown: baseline_failed",
        "combo",
        "not audited",
        "2 of 3 positions are Unknown",
    ] {
        assert!(html.contains(text), "{text}: {html}");
    }
    // Market text comes from Gamma: escaped, the question and the outcome label alike.
    assert!(html.contains(ESCAPED), "{html}");
    assert!(!html.contains(SCRIPT));
    assert!(html.contains(LABEL_ESCAPED), "{html}");
    assert!(!html.contains("<img"), "{html}");
}

#[tokio::test]
async fn the_wallet_page_shows_when_and_how_the_last_audit_ended() {
    for (last_audit, last_audit_outcome, text) in [
        (
            Some(NOW),
            Some(AuditOutcome::Complete),
            "2025-11-24T16:00:00.000Z: complete, every OPEN page read and parsed",
        ),
        (
            Some(NOW),
            Some(AuditOutcome::Incomplete),
            "2025-11-24T16:00:00.000Z: incomplete, some OPEN pages or rows were not read; the next audit waits twice as long",
        ),
        (
            Some(NOW),
            Some(AuditOutcome::Failed),
            "2025-11-24T16:00:00.000Z: failed, its read did not come back, so nothing was compared",
        ),
        (None, None, "none yet"),
    ] {
        let parts = Parts {
            wallet: Ok(WalletStatus {
                last_audit,
                last_audit_outcome,
                ..status().unwrap()
            }),
            ..Parts::default()
        };
        let harness = harness(parts).await.unwrap();
        let page = harness.get(&format!("/wallets/{WALLET}")).await.unwrap();
        assert_eq!(page.status, StatusCode::OK);
        let html = &page.html;
        assert!(html.contains(&format!("<dd>{text}</dd>")), "{text}: {html}");
        // The Gamma text beside it is still escaped.
        assert!(
            html.contains(ESCAPED) && html.contains(LABEL_ESCAPED),
            "{html}"
        );
        assert!(!html.contains(SCRIPT) && !html.contains("<img"), "{html}");
    }
}

#[tokio::test]
async fn the_wallet_page_shows_each_seeding_stage() {
    for (seeding, text) in [
        (Seeding::Queued, "queued"),
        (
            Seeding::Running { since: NOW },
            "seeding since 2025-11-24T16:00:00.000Z",
        ),
        (
            Seeding::Failed { at: NOW },
            "seeding failed at 2025-11-24T16:00:00.000Z",
        ),
    ] {
        let parts = Parts {
            wallet: Ok(WalletStatus {
                seeding,
                covered_from: None,
                positions: Vec::new(),
                last_audit: None,
                last_audit_outcome: None,
                ..status().unwrap()
            }),
            ..Parts::default()
        };
        let harness = harness(parts).await.unwrap();
        let page = harness.get(&format!("/wallets/{WALLET}")).await.unwrap();
        assert_eq!(page.status, StatusCode::OK);
        assert!(page.html.contains(text), "{text}: {}", page.html);
        assert!(page.html.contains("No positions"), "{}", page.html);
    }
}

#[tokio::test]
async fn a_wallet_the_tenant_does_not_follow_or_that_is_no_wallet_is_not_found() {
    let parts = Parts {
        wallet: Err(WalletStatusError::NotFollowed),
        ..Parts::default()
    };
    let harness = harness(parts).await.unwrap();
    let page = harness.get(&format!("/wallets/{WALLET}")).await.unwrap();
    assert_eq!(page.status, StatusCode::NOT_FOUND);
    for bad in [
        "0x123",
        "nope",
        "0x111111111111111111111111111111111111111g",
    ] {
        let page = harness.get(&format!("/wallets/{bad}")).await.unwrap();
        assert_eq!(page.status, StatusCode::NOT_FOUND, "{bad}");
    }
    assert_eq!(
        harness.asked_wallets().len(),
        1,
        "a bad address is never asked about"
    );
}

#[tokio::test]
async fn the_wallet_page_says_when_sources_do_not_run_or_fail() {
    let not_configured = harness(Parts::default()).await.unwrap();
    let page = not_configured
        .get(&format!("/wallets/{WALLET}"))
        .await
        .unwrap();
    assert_eq!(page.status, StatusCode::OK);
    assert!(
        page.html
            .contains("No Polymarket source runs in this process"),
        "{}",
        page.html
    );
    let parts = Parts {
        wallet: Err(WalletStatusError::Unavailable),
        ..Parts::default()
    };
    let unavailable = harness(parts).await.unwrap();
    let page = unavailable
        .get(&format!("/wallets/{WALLET}"))
        .await
        .unwrap();
    assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(page.html.contains("try again"), "{}", page.html);
}

#[tokio::test]
async fn the_wallet_page_needs_a_session() {
    let parts = Parts {
        wallet: Ok(status().unwrap()),
        ..Parts::default()
    };
    let harness = harness(parts).await.unwrap();
    let page = harness
        .get_anonymous(&format!("/wallets/{WALLET}"))
        .await
        .unwrap();
    assert_ne!(page.status, StatusCode::OK);
    assert!(harness.asked_wallets().is_empty());
}

// --- Market search -----------------------------------------------------------------------------

#[tokio::test]
async fn market_search_answers_hits_best_first_as_json() {
    let parts = Parts {
        markets: Ok(vec![hit().unwrap()]),
        ..Parts::default()
    };
    let harness = harness(parts).await.unwrap();
    let page = harness
        .get("/v1/markets?q=%20win%20&limit=5")
        .await
        .unwrap();
    assert_eq!(page.status, StatusCode::OK, "{}", page.html);
    assert_eq!(page.content_type.as_deref(), Some("application/json"));
    assert_eq!(harness.asked_markets(), [("win".to_owned(), 5)]);
    let body = json_of(&page);
    assert_eq!(
        body,
        json!({"markets": [{
            "condition_id": condition(0xab).to_string(),
            "question": format!("Will {SCRIPT} win?"),
            "slug": "will-it-win",
            "outcomes": [
                {"label": "Yes", "token_id": token(1).to_string()},
                {"label": "No", "token_id": token(2).to_string()},
            ],
            "tags": ["politics"],
            "closed": false,
            "end_date": "2025-11-24T16:00:00.000Z",
        }]})
    );
    // JSON carries the text as it is, never HTML-escaped.
    assert!(
        page.html
            .contains(&format!("\"question\":\"Will {SCRIPT} win?\"")),
        "{}",
        page.html
    );
    assert!(!page.html.contains("&#60;"), "{}", page.html);
}

#[tokio::test]
async fn market_search_takes_any_api_key_and_no_anonymous_request() {
    let parts = Parts {
        markets: Ok(Vec::new()),
        ..Parts::default()
    };
    let harness = harness(parts).await.unwrap();
    let keyed = harness.get_with_key("/v1/markets?q=rain").await.unwrap();
    assert_eq!(keyed.status, StatusCode::OK, "{}", keyed.html);
    assert_eq!(json_of(&keyed), json!({"markets": []}));
    let anonymous = harness.get_anonymous("/v1/markets?q=rain").await.unwrap();
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        harness.asked_markets(),
        [("rain".to_owned(), 100)],
        "default limit"
    );
}

#[tokio::test]
async fn market_search_refuses_bad_parameters_before_asking() {
    let parts = Parts {
        markets: Ok(Vec::new()),
        ..Parts::default()
    };
    let harness = harness(parts).await.unwrap();
    let long = "a".repeat(101);
    for (query, pointer) in [
        (String::new(), "/q"),
        ("q=".to_owned(), "/q"),
        ("q=%20%20".to_owned(), "/q"),
        (format!("q={long}"), "/q"),
        ("q=rain&limit=0".to_owned(), "/limit"),
        ("q=rain&limit=1001".to_owned(), "/limit"),
        ("q=rain&limit=x".to_owned(), "/limit"),
        ("q=rain&page=2".to_owned(), "/page"),
        ("q=rain&q=snow".to_owned(), "/q"),
    ] {
        let page = harness.get(&format!("/v1/markets?{query}")).await.unwrap();
        assert_eq!(
            page.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{query}: {}",
            page.html
        );
        let body = json_of(&page);
        assert_eq!(body["errors"][0]["pointer"], pointer, "{query}: {body}");
    }
    let at_most = "a".repeat(100);
    let page = harness
        .get(&format!("/v1/markets?q={at_most}&limit=1000"))
        .await
        .unwrap();
    assert_eq!(page.status, StatusCode::OK);
    assert_eq!(harness.asked_markets(), [(at_most, 1000)]);
}

#[tokio::test]
async fn market_search_is_unavailable_while_the_catalogue_is() {
    let parts = Parts {
        markets: Err(MarketSearchError::Unavailable),
        ..Parts::default()
    };
    let unavailable = harness(parts).await.unwrap();
    let page = unavailable.get("/v1/markets?q=rain").await.unwrap();
    assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(json_of(&page)["type"], "/unavailable");
    assert!(page.retry_after.is_some(), "it can succeed later");
    let not_configured = harness(Parts::default()).await.unwrap();
    let page = not_configured.get("/v1/markets?q=rain").await.unwrap();
    assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        page.retry_after.is_none(),
        "no catalogue runs in this process"
    );
    assert!(
        json_of(&page)["detail"]
            .as_str()
            .unwrap()
            .contains("not configured")
    );
}
