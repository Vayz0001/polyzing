//! U48: dry run, explain, the shadow panel and Promote, through the real router and layers over
//! the real SQLite store and the real engine. API calls carry keys with the scopes under test;
//! editor posts carry the Owner's session and CSRF token. Public rows come from a fake
//! `PublicReplay` that keeps each tenant's rows apart, as the seam's contract says.

use std::error::Error;
use std::num::{NonZeroU32, NonZeroU64};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, HOST, ORIGIN, SET_COOKIE};
use axum::http::{Method, Request, StatusCode};
use futures_util::future::BoxFuture;
use polyzing_core::clock::{Clock, SystemClock, UtcMillis};
use polyzing_core::crypto::{ApiKey, MasterKey, PasswordHash};
use polyzing_core::destination::DestinationKind;
use polyzing_core::entitlements::{Cap, ConfigEntitlements, Limits};
use polyzing_core::event::alert::{AlertTransition, TransitionKind, alert_id, transition_id};
use polyzing_core::event::connector::DedupKey;
use polyzing_core::event::envelope::{Envelope, Finality, SchemaVersion, SourceRef};
use polyzing_core::event::fact::{ChainId, ContentHash, FactKey};
use polyzing_core::event::json::event_v1;
use polyzing_core::event::kinds::{EventKind, MarketLink, RetractReason, Role, TradeLeg};
use polyzing_core::ids::{
    BlockNumber, DestinationId, EventId, ProtocolVersion, RuleId, RuleVersion, SourceId, TenantId,
    TokenId, TxHash, Wallet,
};
use polyzing_core::money::{Price, Shares, Side, Usdc};
use polyzing_core::rules::ast::RuleStatus;
use polyzing_core::rules::firing::Suppression;
use polyzing_core::seams::{
    Coverage, EngineControl, FactSink, FactsItem, PublicRecord, PublicReplay, PublicReplayError,
    PublicReplayPage, ReplayCoverage, StopTrigger, stop_signal,
};
use polyzing_core::severity::{Scope, Severity};
use polyzing_core::time::format_rfc3339;
use polyzing_engine::engine::{Engine, EngineDeps, EngineHandle};
use polyzing_store::alerts::{AlertFilter, AlertOrigin, AlertStore, NewAlert, NewTransition};
use polyzing_store::auth::{
    ApiKeyStore, ApiScope, AuditActor, KeyGrant, NewApiKey, NewSource, SourceName, SourceStore,
    UserStore,
};
use polyzing_store::batch::{Batch, BatchCommitter, BatchItem, BatchLane};
use polyzing_store::events::{EventOrigin, EventStore, NewEvent};
use polyzing_store::outbox::DeliveryStatus;
use polyzing_store::rules::{
    AllowedMentions, DestinationStore, NewDestination, NewSuppression, RuleStateStore,
    RuleStatusChange, RuleStore, SealedConfig,
};
use polyzing_store::tenancy::{TenantSlug, TenantStore};
use polyzing_store_sqlite::store::SqliteStore;
use polyzing_testkit::prng::XorShift64;
use polyzing_testkit::tempdir::TempDir;
use polyzing_web::api::rules_dry_run::public_envelope;
use polyzing_web::ctx::AppCtx;
use polyzing_web::server;
use serde_json::{Map, Value, json};
use tower::ServiceExt as _;

use crate::support::{self, TestStore};

const PASSWORD: &str = "correct horse battery staple";
/// The harness's pool read limit. It runs on `SystemClock` in a debug build, where a dry run
/// scanning 10,001 rows on a loaded machine can take longer than production's 2 s limit; these
/// tests check what reads answer, not when the limit stops them.
const READ_LIMIT: Duration = Duration::from_secs(60);
const SITE: &str = "http://localhost:18080";
const HOST_NAME: &str = "localhost:18080";
const SCHEMA: &str = "polyzing.rule/v1";

/// A Discord role a destination allows and a route mentions.
const ROLE: &str = "123456789012345678";

/// How the shadow panel counts public matches it cannot show.
const UNSHOWN_PUBLIC: &str =
    "of the first matches are public events that are counted but cannot be shown";

/// How "Save as shadow" refuses a rule that changed since its page was read.
const CHANGED: &str = "Nothing was saved: this rule changed since the page was read";
const BUSY: &str = "The rule was not saved: PolyZing is busy right now. Try again in a moment.";

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

// --- A public replay that keeps tenants apart ---------------------------------------------------

/// Public rows as each tenant recorded them: a row is returned only to the tenant it is stored
/// for, as the seam's implementation does. Records which tenant each window read was for.
/// A transition naming a public row: the tenant, the rule whose alert it is on, the row's id and
/// fact, and the transition's number.
type Naming = (TenantId, RuleId, EventId, FactKey, NonZeroU32);

#[derive(Default)]
struct FakeReplay {
    rows: Mutex<Vec<(TenantId, Envelope)>>,
    /// Rows a tenant recorded whose fact type does not replay: id and fact.
    opaque: Mutex<Vec<(TenantId, EventId, FactKey)>>,
    /// Which rule's alert names which row in which of its transitions.
    named: Mutex<Vec<Naming>>,
    asked: Mutex<Vec<TenantId>>,
}

impl FakeReplay {
    fn add(&self, tenant: TenantId, event: Envelope) {
        self.rows
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((tenant, event));
    }

    /// A row of `tenant` whose fact type does not replay.
    fn add_opaque(&self, tenant: TenantId, id: EventId, fact: FactKey) {
        self.opaque
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((tenant, id, fact));
    }

    /// `rule`'s alert of `tenant` names the row `id` of `fact` in its fired transition.
    fn name(&self, tenant: TenantId, rule: RuleId, id: EventId, fact: FactKey) {
        self.name_nth(tenant, rule, id, fact, NonZeroU32::MIN);
    }

    /// `rule`'s alert of `tenant` names the row `id` of `fact` in its transition `n`.
    fn name_nth(&self, tenant: TenantId, rule: RuleId, id: EventId, fact: FactKey, n: NonZeroU32) {
        self.named
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((tenant, rule, id, fact, n));
    }

    fn asked(&self) -> Vec<TenantId> {
        self.asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl PublicReplay for FakeReplay {
    fn public_between(
        &self,
        tenant: TenantId,
        from: UtcMillis,
        to: UtcMillis,
        limit: NonZeroU32,
    ) -> BoxFuture<'_, Result<PublicReplayPage, PublicReplayError>> {
        self.asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(tenant);
        let rows = self.rows.lock().unwrap_or_else(PoisonError::into_inner);
        // In the order they were added: the order the engine decided them, which the web keeps.
        let mut events: Vec<Envelope> = rows
            .iter()
            .filter(|(owner, event)| {
                *owner == tenant && event.occurred_at >= from && event.occurred_at < to
            })
            .map(|(_, event)| event.clone())
            .collect();
        let cap = usize::try_from(limit.get()).unwrap_or(usize::MAX);
        let truncated = events.len() > cap;
        events.truncate(cap);
        let page = PublicReplayPage {
            events,
            truncated,
            coverage: ReplayCoverage {
                trade: Coverage::Full,
                position_changed: Coverage::None,
                book_price_move: Coverage::None,
                book_depth_change: Coverage::None,
                market_created: Coverage::None,
                market_resolution: Coverage::None,
            },
        };
        Box::pin(async move { Ok(page) })
    }

    fn public_event(
        &self,
        tenant: TenantId,
        id: EventId,
    ) -> BoxFuture<'_, Result<Option<Envelope>, PublicReplayError>> {
        let found = self
            .rows
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|(owner, event)| *owner == tenant && event.id == id)
            .map(|(_, event)| event.clone());
        Box::pin(async move { Ok(found) })
    }

    fn public_record(
        &self,
        tenant: TenantId,
        rule: RuleId,
        id: EventId,
    ) -> BoxFuture<'_, Result<Option<PublicRecord>, PublicReplayError>> {
        let fact = self
            .rows
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|(owner, event)| *owner == tenant && event.id == id)
            .map(|(_, event)| event.fact_key.clone())
            .or_else(|| {
                self.opaque
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .iter()
                    .find(|(owner, row, _)| *owner == tenant && *row == id)
                    .map(|(_, _, fact)| fact.clone())
            });
        let record = fact.map(|fact_key| PublicRecord {
            transitions: self
                .named
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .filter(|(owner, by, row, _, _)| *owner == tenant && *by == rule && *row == id)
                .map(|(_, _, _, fact, n)| transition_id(alert_id(tenant, rule, fact), *n))
                .collect(),
            fact_key,
        });
        Box::pin(async move { Ok(record) })
    }
}

/// The public rows the engine committed, read from the store as the app's store-backed replay
/// reads them: those the tenant's alerts recorded, in the order the engine decided them for the
/// tenant.
struct StoredRows(SqliteStore);

impl PublicReplay for StoredRows {
    fn public_between(
        &self,
        tenant: TenantId,
        from: UtcMillis,
        to: UtcMillis,
        limit: NonZeroU32,
    ) -> BoxFuture<'_, Result<PublicReplayPage, PublicReplayError>> {
        Box::pin(async move {
            let found = self
                .0
                .public_replay_rows(tenant, from, to, limit)
                .await
                .map_err(|_| PublicReplayError::Unavailable)?;
            Ok(PublicReplayPage {
                events: found
                    .rows
                    .iter()
                    .filter_map(|row| public_envelope(row).ok())
                    .collect(),
                truncated: found.truncated,
                coverage: ReplayCoverage {
                    trade: Coverage::Partial,
                    position_changed: Coverage::None,
                    book_price_move: Coverage::None,
                    book_depth_change: Coverage::None,
                    market_created: Coverage::None,
                    market_resolution: Coverage::None,
                },
            })
        })
    }
}

/// A taker buy of `notional` dollars by wallet `n` in transaction `n`, `ago` before now.
fn trade(n: u8, notional: i64, ago: Duration) -> TestResult<Envelope> {
    let at = SystemClock.now().saturating_sub(ago);
    let mut token = [0; 32];
    token[0] = 0x9d;
    token[31] = n;
    let leg = TradeLeg {
        protocol: ProtocolVersion::PmV2,
        exchange: Wallet::from_bytes([0xe0; 20]),
        tx: TxHash::from_bytes([n; 32]),
        block: BlockNumber::new(1),
        block_hash: None,
        wallet: Wallet::from_bytes([n; 20]),
        role: Role::Taker,
        side: Side::Buy,
        token: TokenId::from_be_bytes(token),
        shares: Shares::from_micros(2 * notional * 1_000_000).ok_or("shares")?,
        notional: Usdc::from_micros(notional * 1_000_000).ok_or("notional")?,
        price: Price::from_micros(500_000).ok_or("price")?,
        fills: 1,
        market: MarketLink::Unknown,
    };
    Ok(Envelope {
        schema: SchemaVersion::V1,
        id: EventId::new(at),
        fact_key: leg.fact_key(ChainId::POLYGON),
        revision: 0,
        scope: Scope::Public,
        source: SourceRef::Chain {
            provider: "test".to_owned(),
        },
        occurred_at: at,
        observed_at: at,
        finality: Finality::Pending,
        delayed: false,
        kind: EventKind::TradeLeg(leg),
    })
}

// --- The harness -------------------------------------------------------------------------------

struct Harness {
    app: Router,
    store: SqliteStore,
    /// The fault switches of the app's store when it is [`Front::Faults`]; over `store`.
    faults: Arc<TestStore>,
    tenant: TenantId,
    master: MasterKey,
    replay: Arc<FakeReplay>,
    /// The engine's facts lane, where public facts arrive.
    facts: EngineHandle,
    session: String,
    csrf: String,
    _engine: StopTrigger,
    _dir: TempDir,
}

/// A reply and its body, as JSON when it is JSON.
#[derive(Debug)]
struct Answer {
    status: StatusCode,
    text: String,
    json: Value,
}

impl Answer {
    fn ok(self) -> TestResult<Self> {
        if self.status.is_success() {
            Ok(self)
        } else {
            Err(format!("{}: {}", self.status, self.text).into())
        }
    }

    fn pointers(&self) -> Vec<&str> {
        self.json["errors"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|error| error["pointer"].as_str())
            .collect()
    }
}

/// Which public replay a harness wires.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Replay {
    /// [`FakeReplay`], whose rows the test adds.
    Fake,
    /// None: every read answers `NotConfigured`.
    NotConfigured,
    /// [`StoredRows`], the rows the engine committed to the store.
    Stored,
}

/// The production app over a fresh database, the real engine, the fake public replay (or
/// none) and a logged-in Owner.
async fn harness_with(replay: bool, limits: Limits) -> TestResult<Harness> {
    let replay = if replay {
        Replay::Fake
    } else {
        Replay::NotConfigured
    };
    harness_over(replay, limits).await
}

/// [`harness_with`] with the public replay `replay`.
async fn harness_over(replay: Replay, limits: Limits) -> TestResult<Harness> {
    harness_on(replay, limits, Front::Sqlite).await
}

/// Which store the app's requests reach.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Front {
    /// SQLite itself.
    Sqlite,
    /// [`TestStore`] over the same SQLite, so a test can flip its fault switches.
    Faults,
}

/// [`harness_over`] with the app's requests going to `front`.
async fn harness_on(replay: Replay, limits: Limits, front: Front) -> TestResult<Harness> {
    let dir = TempDir::new()?;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let faults = Arc::new(
        TestStore::open_with_read_limit(dir.path(), Arc::clone(&clock), READ_LIMIT).await?,
    );
    let store = faults.sqlite.clone();
    let now = clock.now();
    let tenant = store.ensure_default_tenant(now).await?;
    let hash = PasswordHash::hash(&PASSWORD.to_owned().into())?;
    store
        .create_owner(tenant, &hash, AuditActor::System, now)
        .await?;
    let entitlements = Arc::new(ConfigEntitlements::new(limits));
    let (engine, handle) = Engine::new();
    let (stop, signal) = stop_signal();
    drop(tokio::spawn(engine.run(EngineDeps {
        store: store.clone(),
        clock: Arc::clone(&clock),
        entitlements: entitlements.clone(),
        stop: signal,
    })));
    let fake = Arc::new(FakeReplay::default());
    let master = MasterKey::generate()?;
    let base = support::app_ctx()?;
    let ctx = AppCtx {
        store: Arc::new(store.clone()),
        clock,
        entitlements,
        ingest: Arc::new(handle.clone()),
        engine: Arc::new(handle.clone()),
        committed: base.committed,
        storage: base.storage,
        enrich: base.enrich,
        discord_setup: base.discord_setup,
        health: base.health,
        market_search: base.market_search,
        wallet_status: base.wallet_status,
        public_replay: match replay {
            Replay::Fake => Arc::clone(&fake) as Arc<dyn PublicReplay>,
            Replay::NotConfigured => base.public_replay,
            Replay::Stored => Arc::new(StoredRows(store.clone())),
        },
        destination_kinds: base.destination_kinds,
        api_key_pepper: Arc::new(master.api_key_pepper_subkey()?),
        settings: base.settings,
        metrics: base.metrics,
    };
    let app = match front {
        Front::Sqlite => server::app(ctx),
        Front::Faults => server::app(on_store(ctx, Arc::clone(&faults))),
    };
    let mut harness = Harness {
        app,
        store,
        faults,
        tenant,
        master,
        replay: fake,
        facts: handle,
        session: String::new(),
        csrf: String::new(),
        _engine: stop,
        _dir: dir,
    };
    harness.log_in().await?;
    Ok(harness)
}

/// `ctx` with its requests going to `store`.
fn on_store<S, T>(ctx: AppCtx<S>, store: Arc<T>) -> AppCtx<T> {
    AppCtx {
        store,
        clock: ctx.clock,
        entitlements: ctx.entitlements,
        ingest: ctx.ingest,
        engine: ctx.engine,
        committed: ctx.committed,
        storage: ctx.storage,
        enrich: ctx.enrich,
        discord_setup: ctx.discord_setup,
        health: ctx.health,
        market_search: ctx.market_search,
        wallet_status: ctx.wallet_status,
        public_replay: ctx.public_replay,
        destination_kinds: ctx.destination_kinds,
        api_key_pepper: ctx.api_key_pepper,
        settings: ctx.settings,
        metrics: ctx.metrics,
    }
}

async fn harness() -> TestResult<Harness> {
    harness_with(true, Limits::default()).await
}

/// The text between the first `start` and the next `end` after it.
fn between<'a>(text: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let from = text.find(start)? + start.len();
    let len = text[from..].find(end)?;
    Some(&text[from..from + len])
}

impl Harness {
    async fn log_in(&mut self) -> TestResult {
        let login = Request::post("/login")
            .header(HOST, HOST_NAME)
            .header(ORIGIN, SITE)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "password={}",
                PASSWORD.replace(' ', "+")
            )))?;
        let response = self.app.clone().oneshot(login).await?;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        self.session = response
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find_map(|value| value.strip_prefix("__Host-pz_session="))
            .and_then(|rest| rest.split(';').next())
            .ok_or("no session cookie")?
            .to_owned();
        let page = self.page(Method::GET, "/rules/new", None).await?.ok()?;
        self.csrf = between(&page.text, "hx-headers='{\"X-CSRF-Token\": \"", "\"")
            .ok_or("no CSRF token")?
            .to_owned();
        Ok(())
    }

    async fn send(&self, request: Request<Body>) -> TestResult<Answer> {
        let response = self.app.clone().oneshot(request).await?;
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024).await?;
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Ok(Answer { status, text, json })
    }

    /// A new key of `tenant` with `scopes`, bound to `source` when given.
    async fn key(
        &self,
        tenant: TenantId,
        scopes: &[ApiScope],
        source: Option<SourceId>,
    ) -> TestResult<String> {
        let key = ApiKey::generate()?;
        let new = NewApiKey {
            id: key.id(),
            mac: key.mac(&self.master.api_key_pepper()?),
            grant: KeyGrant::new(scopes.iter().copied().collect(), source)?,
            expires_at: None,
        };
        self.store
            .create_api_key(tenant, &new, AuditActor::System, SystemClock.now())
            .await?;
        Ok(key.expose_secret().to_owned())
    }

    /// `method path` with `key` and, when given, `body` as JSON.
    async fn call(
        &self,
        key: Option<&str>,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> TestResult<Answer> {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(HOST, HOST_NAME);
        if let Some(key) = key {
            request = request.header(AUTHORIZATION, format!("Bearer {key}"));
        }
        let request = match body {
            Some(body) => request
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))?,
            None => request.body(Body::empty())?,
        };
        self.send(request).await
    }

    /// A page request with the Owner's session, and for a post the form `fields` with the
    /// CSRF header as htmx sends it.
    async fn page(&self, method: Method, path: &str, fields: Option<&Form>) -> TestResult<Answer> {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(HOST, HOST_NAME)
            .header(ORIGIN, SITE)
            .header(COOKIE, format!("__Host-pz_session={}", self.session));
        let request = match fields {
            Some(form) => {
                let body = url::form_urlencoded::Serializer::new(String::new())
                    .extend_pairs(form.0.iter().map(|(name, value)| (name, value)))
                    .finish();
                request
                    .header("x-csrf-token", self.csrf.as_str())
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(body))?
            }
            None => request.body(Body::empty())?,
        };
        self.send(request).await
    }

    /// The editor at `path` submitted as it shows, with the button `action`.
    async fn press(&self, path: &str, form: &Form, action: &str) -> TestResult<Answer> {
        let mut form = form.clone();
        form.set("action", action);
        self.page(Method::POST, path, Some(&form)).await
    }

    /// A new connector source of the default tenant and an `events:write` key for it.
    async fn writer(&self, name: &str) -> TestResult<(SourceId, String)> {
        let source = self
            .store
            .create_source(
                self.tenant,
                &NewSource {
                    name: SourceName::new(name)?,
                },
                &Limits::default(),
                AuditActor::System,
                SystemClock.now(),
            )
            .await?;
        let key = self
            .key(self.tenant, &[ApiScope::EventsWrite], Some(source))
            .await?;
        Ok((source, key))
    }

    /// Sends one connector event with the source's key; its id once the engine has taken it.
    async fn ingest(&self, key: &str, body: &Value) -> TestResult<EventId> {
        let answer = self
            .call(Some(key), Method::POST, "/v1/events", Some(body))
            .await?
            .ok()?;
        Ok(answer.json["id"].as_str().ok_or("no event id")?.parse()?)
    }

    /// A rule saved through the API with `key`.
    async fn rule(&self, key: &str, body: &Value) -> TestResult<RuleId> {
        let answer = self
            .call(Some(key), Method::POST, "/v1/rules", Some(body))
            .await?
            .ok()?;
        Ok(answer.json["id"].as_str().ok_or("no rule id")?.parse()?)
    }

    async fn set_status(&self, key: &str, rule: RuleId, status: &str) -> TestResult<Answer> {
        self.call(
            Some(key),
            Method::POST,
            &format!("/v1/rules/{rule}/status"),
            Some(&json!({"status": status})),
        )
        .await
    }

    /// A Machine webhook destination stored directly: nothing delivers in these tests, so its
    /// delivery rows stay pending.
    async fn webhook(&self) -> TestResult<DestinationId> {
        self.destination(DestinationKind::Webhook, false).await
    }

    /// A destination of `kind` in its default class, stored directly, which rules without
    /// routes get when `auto_route` is set.
    async fn destination(
        &self,
        kind: DestinationKind,
        auto_route: bool,
    ) -> TestResult<DestinationId> {
        self.destination_with(kind, auto_route, AllowedMentions::default(), "")
            .await
    }

    /// [`Harness::destination`] that allows `mentions`, its name ending with `tag`.
    async fn destination_with(
        &self,
        kind: DestinationKind,
        auto_route: bool,
        mentions: AllowedMentions,
        tag: &str,
    ) -> TestResult<DestinationId> {
        let now = SystemClock.now();
        let id = DestinationId::new(now);
        let destination = NewDestination {
            id,
            kind,
            class: kind.default_class(),
            name: format!("{kind:?}{}{tag}", if auto_route { " auto" } else { "" }).parse()?,
            auto_route,
            config: SealedConfig {
                sealed: b"opaque".to_vec(),
                target: format!("target {id}"),
            },
            mentions,
            digest_every: None,
            digest_max_items: None,
            default_format: None,
            quiet_schedule: None,
        };
        let (made, _) = self
            .store
            .create_destination(
                self.tenant,
                &destination,
                &Limits::default(),
                AuditActor::System,
                now,
            )
            .await?;
        Ok(made)
    }

    async fn dry_run(&self, key: &str, body: &Value) -> TestResult<Answer> {
        self.call(Some(key), Method::POST, "/v1/rules/dry-run", Some(body))
            .await
    }
}

/// A connector rule on `source` with `extra` members.
fn connector_rule(source: SourceId, extra: &Value) -> Value {
    let mut rule = json!({
        "schema": SCHEMA,
        "name": "From the app",
        "trigger": {"kind": "connector", "sources": {"ids": [source.to_string()]}},
        "routes": [],
    });
    for (name, value) in extra.as_object().into_iter().flatten() {
        rule[name] = value.clone();
    }
    rule
}

// --- The editor's form, read as a browser submits it ---------------------------------------------

/// The fields a form submits, in order.
#[derive(Clone, Debug, Default)]
struct Form(Vec<(String, String)>);

impl Form {
    fn set(&mut self, name: &str, value: &str) {
        self.0.retain(|(key, _)| key != name);
        self.0.push((name.to_owned(), value.to_owned()));
    }
}

fn unescape(text: &str) -> String {
    text.replace("&#34;", "\"")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// The value of attribute `name` in a start tag's text, unescaped; `Some("")` when it has none.
fn attribute(tag: &str, name: &str) -> Option<String> {
    let mut rest = tag;
    while let Some(at) = rest.find(name) {
        let before = rest[..at].chars().last();
        let after = &rest[at + name.len()..];
        rest = after;
        if before.is_some_and(|c| !c.is_whitespace()) {
            continue;
        }
        if let Some(value) = after.strip_prefix("=\"") {
            return value.find('"').map(|end| unescape(&value[..end]));
        }
        if after.is_empty() || after.starts_with([' ', '>', '/']) {
            return Some(String::new());
        }
    }
    None
}

/// The fields the editor form submits: inputs (checked boxes only), selected options (else a
/// select's first) and textareas. Buttons are left out: a test names the one it presses.
fn form_of(html: &str) -> TestResult<Form> {
    let start = html.find("id=\"rule-editor\"").ok_or("no editor form")?;
    let end = start + html[start..].find("</form>").ok_or("unterminated form")?;
    let mut html = &html[start..end];
    let mut form = Form::default();
    let mut select: Option<(String, Option<String>, bool)> = None;
    while let Some(open) = html.find('<') {
        html = &html[open + 1..];
        let close = html.find('>').ok_or("unterminated tag")?;
        let tag = &html[..close];
        let name_end = tag.find(char::is_whitespace).unwrap_or(tag.len());
        let (element, rest) = tag.split_at(name_end);
        let field = attribute(rest, "name");
        match element {
            "input" => {
                let kind = attribute(rest, "type").unwrap_or_else(|| "text".to_owned());
                let value = attribute(rest, "value").unwrap_or_default();
                match (kind.as_str(), field) {
                    ("checkbox", Some(field)) if attribute(rest, "checked").is_some() => {
                        form.0.push((
                            field,
                            if value.is_empty() {
                                "on".to_owned()
                            } else {
                                value
                            },
                        ));
                    }
                    ("checkbox" | "submit" | "button", _) | (_, None) => {}
                    (_, Some(field)) => form.0.push((field, value)),
                }
            }
            "textarea" => {
                let body = &html[close + 1..];
                let text_end = body.find("</textarea>").ok_or("unterminated textarea")?;
                if let Some(field) = field {
                    form.0.push((field, unescape(&body[..text_end])));
                }
            }
            "select" => select = field.map(|field| (field, None, false)),
            "option" => {
                if let Some((_, first, chosen)) = select.as_mut() {
                    let value = attribute(rest, "value").unwrap_or_default();
                    if attribute(rest, "selected").is_some() && !*chosen {
                        *chosen = true;
                        *first = Some(value);
                    } else if first.is_none() {
                        *first = Some(value);
                    }
                }
            }
            "/select" => {
                if let Some((field, Some(value), _)) = select.take() {
                    form.0.push((field, value));
                }
            }
            _ => {}
        }
        html = &html[close + 1..];
    }
    Ok(form)
}

// --- Dry run -----------------------------------------------------------------------------------

#[tokio::test]
async fn a_trade_rule_without_stored_rows_reports_coverage_none_and_links_to_shadow() -> TestResult
{
    let h = harness_with(false, Limits::default()).await?;
    let key = h.key(h.tenant, &[ApiScope::RulesRead], None).await?;
    let rule = json!({"schema": SCHEMA, "name": "Whales", "trigger": {"kind": "trade", "markets": "any"}, "where": {"field": "trade.notional_usd", "op": "gt", "value": "10"}, "routes": []});
    let answer = h.dry_run(&key, &json!({"rule": rule})).await?.ok()?;
    let body = &answer.json;
    assert_eq!(body["coverage"], "none", "{body}");
    assert_eq!(body["matches"], 0);
    assert_eq!(body["scanned"], 0);
    assert_eq!(body["suggest_shadow"], true);
    let hint = body["hint"].as_str().ok_or("no hint")?;
    assert!(hint.contains("no stored data, try shadow"), "{hint}");
    assert_eq!(body["shadow"]["href"], "/v1/rules/{id}/status");
    assert_eq!(body["shadow"]["body"], json!({"status": "shadow"}));
    assert_eq!(body["results"], json!([]));

    // A connector rule's own events are always stored: full coverage, no hint.
    let (source, _) = h.writer("app").await?;
    let rule = connector_rule(source, &json!({}));
    let answer = h.dry_run(&key, &json!({"rule": rule})).await?.ok()?;
    assert_eq!(answer.json["coverage"], "full");
    assert_eq!(answer.json["suggest_shadow"], false);
    assert_eq!(answer.json["hint"], Value::Null);
    assert_eq!(answer.json["shadow"], Value::Null);
    // Every answer says where the engine, deciding whole batches, can differ.
    let note = answer.json["note"].as_str().ok_or("no note")?;
    assert!(
        note.starts_with("Each event is decided on its own"),
        "{note}"
    );
    assert!(note.contains("newest block of its whole batch"), "{note}");
    Ok(())
}

#[tokio::test]
async fn a_tenants_dry_run_never_returns_legs_stored_only_for_another_tenant() -> TestResult {
    let h = harness().await?;
    let other = h
        .store
        .create_tenant(&TenantSlug::new("other")?, SystemClock.now())
        .await?;
    let mine = [
        trade(1, 900, Duration::from_secs(600))?,
        trade(2, 50, Duration::from_secs(300))?,
    ];
    let theirs = trade(3, 5_000, Duration::from_secs(120))?;
    for leg in &mine {
        h.replay.add(h.tenant, leg.clone());
    }
    h.replay.add(other, theirs.clone());
    let rule = json!({"schema": SCHEMA, "name": "Every trade", "trigger": {"kind": "trade", "markets": "any"}, "where": {"field": "trade.notional_usd", "op": "gt", "value": "10"}, "routes": []});

    let key = h.key(h.tenant, &[ApiScope::RulesRead], None).await?;
    let answer = h.dry_run(&key, &json!({"rule": rule})).await?.ok()?;
    let ids: Vec<&str> = answer.json["results"]
        .as_array()
        .ok_or("no results")?
        .iter()
        .filter_map(|result| result["event_id"].as_str())
        .collect();
    let expected: Vec<String> = mine.iter().map(|leg| leg.id.to_string()).collect();
    assert_eq!(ids, expected);
    assert!(!answer.text.contains(&theirs.id.to_string()));
    assert!(!answer.text.contains(theirs.fact_key.as_str()));
    assert_eq!(answer.json["coverage"], "full");
    assert_eq!(answer.json["matches"], 2);

    let their_key = h.key(other, &[ApiScope::RulesRead], None).await?;
    let answer = h.dry_run(&their_key, &json!({"rule": rule})).await?.ok()?;
    assert_eq!(answer.json["matches"], 1);
    assert_eq!(answer.json["results"][0]["event_id"], theirs.id.to_string());
    for leg in &mine {
        assert!(!answer.text.contains(&leg.id.to_string()));
    }
    // Every read named the tenant of the credentials, never one from the request.
    assert_eq!(h.replay.asked(), vec![h.tenant, other]);
    Ok(())
}

#[tokio::test]
async fn dry_runs_equal_the_engines_decisions_on_generated_events() -> TestResult {
    const KINDS: [&str; 3] = ["app.deploy", "app.fill", "ops.alarm"];
    const LEVELS: [&str; 3] = ["info", "warn", "error"];
    let h = harness().await?;
    let owner = h
        .key(h.tenant, &[ApiScope::RulesRead, ApiScope::RulesWrite], None)
        .await?;
    let reader = h.key(h.tenant, &[ApiScope::RulesRead], None).await?;
    let hook = h.webhook().await?;
    let chat = h
        .destination(DestinationKind::DiscordWebhook, false)
        .await?;
    for seed in [48_u64, 4_800, 480_000] {
        let mut prng = XorShift64::new(seed);
        let mut draw = |bound: u64| prng.below(NonZeroU64::new(bound).unwrap_or(NonZeroU64::MIN));
        let (source, writer) = h.writer(&format!("app {seed}")).await?;
        let floor = draw(60);
        let rule = connector_rule(
            source,
            &json!({
                "where": {"any": [
                    {"field": "event.amount.size", "op": "gt", "value": floor.to_string()},
                    {"field": "event.kind", "op": "starts_with", "value": "ops."},
                ]},
                "on_unknown": if draw(2) == 0 { "skip" } else { "fire" },
                "severity": "from_event",
                "frequency": {"mode": "cooldown", "window": "1h", "group_by": ["event.kind"]},
                "routes": [
                    {"destination": hook.to_string()},
                    {"destination": chat.to_string(), "silent_below": "error"},
                ],
            }),
        );
        let id = h.rule(&owner, &rule).await?;
        let mut sent = Vec::new();
        for _ in 0..12 {
            let kind = KINDS[usize::try_from(draw(3))?];
            let level = LEVELS[usize::try_from(draw(3))?];
            let mut body =
                json!({"kind": kind, "title": format!("{kind} {level}"), "severity": level});
            if draw(4) != 0 {
                body["amounts"] = json!({"size": draw(100).to_string()});
            }
            sent.push(h.ingest(&writer, &body).await?);
        }
        let answer = h
            .dry_run(&reader, &json!({"rule": rule, "limit": 20}))
            .await?
            .ok()?;
        let mut fires = 0;
        let mut matches = 0;
        for event in &sent {
            let stored = h.store.event(h.tenant, *event).await?.ok_or("no event")?;
            let alert = h
                .store
                .alert_for_fact(h.tenant, id, &stored.fact_key)
                .await?;
            let suppressions = h
                .store
                .suppressions_for_fact(h.tenant, id, &stored.fact_key)
                .await?;
            let traced = answer.json["results"]
                .as_array()
                .ok_or("no results")?
                .iter()
                .find(|result| result["event_id"] == event.to_string());
            let decision = traced.map(|result| &result["trace"]);
            match (alert, suppressions.as_slice(), decision) {
                (Some(alert), [], Some(trace)) => {
                    fires += 1;
                    matches += 1;
                    assert_eq!(trace["decision"], "fires", "seed {seed}: {event}");
                    // Every predicted route outcome is a delivery row the engine committed.
                    let mut engine: Vec<(String, &str)> = alert
                        .deliveries
                        .iter()
                        .map(|row| (row.destination.to_string(), status_name(&row.status)))
                        .collect();
                    let mut routes = route_outcomes(trace)?;
                    assert_eq!(routes.len(), 2, "seed {seed}: {event}: {trace}");
                    engine.sort();
                    routes.sort();
                    assert_eq!(routes, engine, "seed {seed}: {event}");
                }
                (None, [row], Some(trace)) => {
                    matches += 1;
                    assert_eq!(trace["decision"], "suppressed", "seed {seed}: {event}");
                    assert_eq!(trace["reason"], row.reason.as_str(), "seed {seed}: {event}");
                }
                (None, [], None) => {}
                (alert, rows, trace) => {
                    return Err(format!(
                        "seed {seed}: {event}: the engine kept {:?} and {} suppressions, the dry \
                         run says {trace:?}",
                        alert.map(|alert| alert.summary.id),
                        rows.len()
                    )
                    .into());
                }
            }
        }
        assert_eq!(answer.json["matches"], matches, "seed {seed}");
        assert_eq!(answer.json["fires"], fires, "seed {seed}");
        assert_eq!(answer.json["suppressed"], matches - fires, "seed {seed}");
        assert_eq!(answer.json["estimated_fires_per_day"], fires, "seed {seed}");
        assert_eq!(
            answer.json["scanned"].as_u64(),
            Some(12 * (seed_index(seed) + 1))
        );
    }
    Ok(())
}

/// How many seeds ran before `seed` in the generated-events test: each adds 12 stored events.
const fn seed_index(seed: u64) -> u64 {
    match seed {
        48 => 0,
        4_800 => 1,
        _ => 2,
    }
}

#[tokio::test]
async fn dry_run_requests_are_checked() -> TestResult {
    let h = harness().await?;
    let key = h.key(h.tenant, &[ApiScope::RulesRead], None).await?;
    let (source, _) = h.writer("app").await?;
    let rule = connector_rule(source, &json!({}));

    let unknown = h
        .dry_run(&key, &json!({"rule": rule, "tenant": "someone else"}))
        .await?;
    assert_eq!(
        unknown.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        unknown.text
    );
    for limit in [json!(0), json!(21), json!(-1), json!("5")] {
        let answer = h
            .dry_run(&key, &json!({"rule": rule, "limit": limit}))
            .await?;
        assert_eq!(
            answer.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{limit}: {}",
            answer.text
        );
    }
    let answer = h.dry_run(&key, &json!({"rule": rule, "limit": 0})).await?;
    assert_eq!(answer.pointers(), vec!["/limit"]);
    let answer = h
        .dry_run(&key, &json!({"rule": rule, "window": "30d"}))
        .await?;
    assert_eq!(
        answer.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        answer.text
    );
    let answer = h
        .dry_run(&key, &json!({"rule": rule, "window": "7d", "limit": 1}))
        .await?
        .ok()?;
    assert_eq!(answer.json["window"], "7d");

    // A rule's problems point into the request, under /rule.
    let mut bad = rule.clone();
    bad["where"] = json!({"field": "event.nope", "op": "eq", "value": "x"});
    let answer = h.dry_run(&key, &json!({"rule": bad})).await?;
    assert_eq!(
        answer.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        answer.text
    );
    assert!(
        answer
            .pointers()
            .iter()
            .all(|pointer| pointer.starts_with("/rule/where")),
        "{}",
        answer.text
    );
    let answer = h.dry_run(&key, &json!({})).await?;
    assert_eq!(
        answer.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        answer.text
    );

    // Credentials: none is refused before the handler: a cookie-less, Origin-less POST is 403
    // and a GET is 401; a key without rules:read is 403.
    let answer = h
        .call(
            None,
            Method::POST,
            "/v1/rules/dry-run",
            Some(&json!({"rule": rule})),
        )
        .await?;
    assert!(answer.status.is_client_error(), "{}", answer.text);
    assert_eq!(answer.json.get("results"), None);
    let answer = h
        .call(
            None,
            Method::GET,
            "/v1/events/evt_x/explain?rule=rul_x",
            None,
        )
        .await?;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{}", answer.text);
    let events = h.key(h.tenant, &[ApiScope::EventsRead], None).await?;
    let answer = h.dry_run(&events, &json!({"rule": rule})).await?;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    Ok(())
}

#[tokio::test]
async fn limit_caps_the_rendered_matches_but_not_the_counts() -> TestResult {
    let h = harness().await?;
    let key = h.key(h.tenant, &[ApiScope::RulesRead], None).await?;
    let (source, writer) = h.writer("app").await?;
    for n in 0..3 {
        h.ingest(
            &writer,
            &json!({"kind": "app.deploy", "title": format!("Deployed {n}")}),
        )
        .await?;
    }
    let rule = connector_rule(source, &json!({}));
    let answer = h
        .dry_run(&key, &json!({"rule": rule, "limit": 2}))
        .await?
        .ok()?;
    assert_eq!(answer.json["matches"], 3);
    assert_eq!(answer.json["fires"], 3);
    let results = answer.json["results"].as_array().ok_or("no results")?;
    assert_eq!(results.len(), 2);
    let rendered = results[0]["rendered"].as_str().ok_or("not rendered")?;
    assert!(rendered.contains("Deployed 0"), "{rendered}");
    assert_eq!(results[0]["trace"]["decision"], "fires");
    // Nothing a dry run decides is stored.
    let alerts = h
        .store
        .recent_alerts(h.tenant, None, &AlertFilter::default(), 10.try_into()?)
        .await?;
    assert!(alerts.is_empty());
    Ok(())
}

// --- Explain -----------------------------------------------------------------------------------

#[tokio::test]
async fn explain_returns_the_recorded_outcomes_of_an_alerted_event() -> TestResult {
    let h = harness().await?;
    let owner = h
        .key(h.tenant, &[ApiScope::RulesRead, ApiScope::RulesWrite], None)
        .await?;
    let hook = h.webhook().await?;
    let (source, writer) = h.writer("app").await?;
    let rule = h
        .rule(
            &owner,
            &connector_rule(
                source,
                &json!({
                    "where": {"field": "event.kind", "op": "starts_with", "value": "app."},
                    "routes": [{"destination": hook.to_string()}],
                }),
            ),
        )
        .await?;
    let alerted = h
        .ingest(&writer, &json!({"kind": "app.deploy", "title": "Deployed"}))
        .await?;
    let quiet = h
        .ingest(&writer, &json!({"kind": "ops.note", "title": "Noted"}))
        .await?;
    let path = |event: EventId| format!("/v1/events/{event}/explain?rule={rule}");

    let detail = h
        .key(h.tenant, &[ApiScope::RulesRead, ApiScope::AlertsRead], None)
        .await?;
    let answer = h
        .call(Some(&detail), Method::GET, &path(alerted), None)
        .await?
        .ok()?;
    let body = &answer.json;
    assert_eq!(body["decision"], "recorded", "{body}");
    assert_eq!(body["simulation"], Value::Null);
    let stored = h
        .store
        .alert_for_fact(
            h.tenant,
            rule,
            &h.store
                .event(h.tenant, alerted)
                .await?
                .ok_or("gone")?
                .fact_key,
        )
        .await?
        .ok_or("no alert")?;
    let alert = &body["recorded"]["alert"];
    assert_eq!(alert["id"], stored.summary.id.to_string());
    assert_eq!(alert["state"], "open");
    assert_eq!(alert["transitions"][0]["type"], "alert.fired");
    assert_eq!(body["deliveries_shown"], true);
    let deliveries = body["recorded"]["deliveries"]
        .as_array()
        .ok_or("no deliveries")?;
    assert_eq!(deliveries.len(), stored.deliveries.len());
    assert_eq!(deliveries.len(), 1);
    assert_eq!(deliveries[0]["destination_id"], hook.to_string());
    assert_eq!(deliveries[0]["status"], "pending");
    assert_eq!(body["recorded"]["suppressions"], json!([]));

    // rules:read alone gets the decision without delivery rows.
    let read = h.key(h.tenant, &[ApiScope::RulesRead], None).await?;
    let answer = h
        .call(Some(&read), Method::GET, &path(alerted), None)
        .await?
        .ok()?;
    assert_eq!(answer.json["decision"], "recorded");
    assert_eq!(answer.json["deliveries_shown"], false);
    assert_eq!(answer.json["recorded"]["deliveries"], Value::Null);
    assert_eq!(
        answer.json["recorded"]["alert"]["id"],
        stored.summary.id.to_string()
    );

    // An event the rule did not match is simulated, and says so.
    let answer = h
        .call(Some(&detail), Method::GET, &path(quiet), None)
        .await?
        .ok()?;
    assert_eq!(answer.json["decision"], "simulated", "{}", answer.text);
    assert_eq!(answer.json["recorded"], Value::Null);
    let label = answer.json["label"].as_str().ok_or("no label")?;
    assert!(label.contains("Simulated with version 1"), "{label}");
    let trace = &answer.json["simulation"]["trace"];
    assert_eq!(trace["decision"], "not_matched");
    assert_eq!(trace["leaves"][0]["pointer"], "/where");
    assert_eq!(trace["leaves"][0]["result"], "false");

    // events:read alone may not explain; another tenant's key finds nothing.
    let events = h
        .key(
            h.tenant,
            &[ApiScope::EventsRead, ApiScope::AlertsRead],
            None,
        )
        .await?;
    let answer = h
        .call(Some(&events), Method::GET, &path(alerted), None)
        .await?;
    assert_eq!(answer.status, StatusCode::FORBIDDEN, "{}", answer.text);
    let other = h
        .store
        .create_tenant(&TenantSlug::new("other")?, SystemClock.now())
        .await?;
    let theirs = h
        .key(other, &[ApiScope::RulesRead, ApiScope::AlertsRead], None)
        .await?;
    let answer = h
        .call(Some(&theirs), Method::GET, &path(alerted), None)
        .await?;
    assert_eq!(answer.status, StatusCode::NOT_FOUND);
    assert!(!answer.text.contains("Deployed"));

    // The query is checked: no rule, an unknown member, ids that do not parse.
    for query in [
        format!("/v1/events/{alerted}/explain"),
        format!("/v1/events/{alerted}/explain?rule={rule}&tenant=x"),
        format!("/v1/events/{alerted}/explain?rule=nope"),
        format!("/v1/events/nope/explain?rule={rule}"),
    ] {
        let answer = h.call(Some(&read), Method::GET, &query, None).await?;
        assert!(
            matches!(
                answer.status,
                StatusCode::UNPROCESSABLE_ENTITY | StatusCode::NOT_FOUND
            ),
            "{query}: {}",
            answer.status
        );
    }
    let unknown_rule = format!(
        "/v1/events/{alerted}/explain?rule={}",
        RuleId::new(SystemClock.now())
    );
    let answer = h
        .call(Some(&read), Method::GET, &unknown_rule, None)
        .await?;
    assert_eq!(answer.status, StatusCode::NOT_FOUND);
    Ok(())
}

// --- Shadow and Promote -------------------------------------------------------------------------

#[tokio::test]
async fn a_shadow_rule_records_shadow_suppressions_and_promote_keeps_its_version() -> TestResult {
    let h = harness().await?;
    let owner = h
        .key(h.tenant, &[ApiScope::RulesRead, ApiScope::RulesWrite], None)
        .await?;
    let hook = h.webhook().await?;
    let (source, writer) = h.writer("app").await?;
    let mut body = connector_rule(
        source,
        &json!({
            "where": {"field": "event.kind", "op": "starts_with", "value": "app."},
            "routes": [{"destination": hook.to_string()}],
        }),
    );
    body["enabled"] = json!(false);
    let rule = h.rule(&owner, &body).await?;
    h.set_status(&owner, rule, "shadow").await?.ok()?;
    for title in ["First <b>deploy</b>", "Second deploy"] {
        h.ingest(&writer, &json!({"kind": "app.deploy", "title": title}))
            .await?;
    }
    h.ingest(
        &writer,
        &json!({"kind": "ops.note", "title": "Not a match"}),
    )
    .await?;

    let rows = h
        .store
        .suppressions(h.tenant, rule, 100.try_into()?)
        .await?;
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|row| row.reason == Suppression::Shadow));
    let alerts = h
        .store
        .recent_alerts(h.tenant, None, &AlertFilter::default(), 10.try_into()?)
        .await?;
    assert!(alerts.is_empty(), "a shadow rule raised {alerts:?}");

    let path = format!("/rules/{rule}/edit");
    let page = h.page(Method::GET, &path, None).await?.ok()?;
    assert!(
        page.text
            .contains("It matched 2 times in the last hour, before frequency limits."),
        "{}",
        page.text
    );
    // The first matches are rendered oldest first, escaped like every other value.
    let first = page
        .text
        .find("First &#60;b&#62;deploy&#60;/b&#62;")
        .ok_or_else(|| page.text.clone())?;
    let second = page.text.find("Second deploy").ok_or("not rendered")?;
    assert!(first < second);
    assert!(!page.text.contains("<b>deploy</b>"));
    assert!(!page.text.contains("Not a match"));

    let before = h.store.rule(h.tenant, rule).await?.ok_or("gone")?;
    let versions = h.store.rule_versions(h.tenant, rule).await?.len();
    let promoted = h
        .press(&path, &form_of(&page.text)?, "promote")
        .await?
        .ok()?;
    assert!(
        promoted.text.contains(&format!(
            "version {} is active",
            before.current.version.get()
        )),
        "{}",
        promoted.text
    );
    assert!(!promoted.text.contains("before frequency limits"));
    let after = h.store.rule(h.tenant, rule).await?.ok_or("gone")?;
    assert_eq!(after.status, RuleStatus::Active);
    assert_eq!(after.current.version, before.current.version);
    assert_eq!(after.current.generation, before.current.generation);
    assert_eq!(h.store.rule_versions(h.tenant, rule).await?.len(), versions);

    // Active now: the next match alerts.
    h.ingest(
        &writer,
        &json!({"kind": "app.deploy", "title": "Third deploy"}),
    )
    .await?;
    let alerts = h
        .store
        .recent_alerts(h.tenant, None, &AlertFilter::default(), 10.try_into()?)
        .await?;
    assert_eq!(alerts.len(), 1);
    Ok(())
}

#[tokio::test]
async fn promote_is_refused_for_a_rule_not_yet_saved() -> TestResult {
    let h = harness().await?;
    let page = h.page(Method::GET, "/rules/new", None).await?.ok()?;
    assert!(!page.text.contains("value=\"promote\""));
    let answer = h
        .press("/rules/new", &form_of(&page.text)?, "promote")
        .await?;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    Ok(())
}

// --- The editor --------------------------------------------------------------------------------

#[tokio::test]
async fn the_editor_tests_a_draft_against_the_last_24_hours_and_saves_it_as_shadow() -> TestResult {
    let h = harness().await?;
    let (source, writer) = h.writer("app").await?;
    for title in ["Deployed web", "Deployed api"] {
        h.ingest(&writer, &json!({"kind": "app.deploy", "title": title}))
            .await?;
    }
    h.ingest(&writer, &json!({"kind": "ops.note", "title": "Noted"}))
        .await?;
    let page = h.page(Method::GET, "/rules/new", None).await?.ok()?;
    assert!(page.text.contains("Test against last 24 h"));
    assert!(page.text.contains("Save as shadow"));
    let mut form = form_of(&page.text)?;
    form.set("name", "Deploys");
    form.set("source", &source.to_string());
    form.set("event_kinds", "app.*");

    let tested = h.press("/rules/new", &form, "dry_run").await?.ok()?;
    assert!(
        tested.text.contains("Tested against the last 24 h"),
        "{}",
        tested.text
    );
    assert!(tested.text.contains("Coverage: <strong>full</strong>"));
    assert!(
        tested.text.contains("2 matches: 2 would fire"),
        "{}",
        tested.text
    );
    assert!(tested.text.contains("Deployed web"));
    assert!(tested.text.contains("Deployed api"));
    assert!(!tested.text.contains("Noted"));
    assert!(
        tested.text.contains("Each event is decided on its own"),
        "{}",
        tested.text
    );
    // Nothing was saved, and the draft is still the form's.
    assert_eq!(h.store.rules(h.tenant).await?.len(), 1);
    let again = form_of(&tested.text)?;
    let mut kept = again.0.clone();
    let mut posted = form.0.clone();
    kept.sort();
    posted.sort();
    assert_eq!(kept, posted);

    let saved = h.press("/rules/new", &again, "save_shadow").await?.ok()?;
    assert!(
        saved.text.contains("Saved Deploys as a shadow rule"),
        "{}",
        saved.text
    );
    assert!(saved.text.contains("It matched 0 times in the last hour"));
    let rules = h.store.rules(h.tenant).await?;
    let rule = rules
        .iter()
        .find(|rule| rule.current.body.name.as_str() == "Deploys")
        .ok_or("not saved")?;
    assert_eq!(rule.status, RuleStatus::Shadow);
    // Created in shadow, never as an active version.
    assert!(!rule.current.body.enabled, "{:?}", rule.current.body);

    // A live match is counted in the panel and never alerts.
    h.ingest(
        &writer,
        &json!({"kind": "app.deploy", "title": "Deployed worker"}),
    )
    .await?;
    let path = format!("/rules/{}/edit", rule.id);
    let page = h.page(Method::GET, &path, None).await?.ok()?;
    assert!(
        page.text
            .contains("It matched 1 times in the last hour, before frequency limits.")
    );
    assert!(page.text.contains("Deployed worker"));
    let alerts = h
        .store
        .recent_alerts(h.tenant, None, &AlertFilter::default(), 10.try_into()?)
        .await?;
    assert!(alerts.is_empty());

    // Saving a shadow rule as shadow again keeps it in shadow with a new version.
    let mut form = form_of(&page.text)?;
    form.set("name", "Deploys, renamed");
    let resaved = h.press(&path, &form, "save_shadow").await?.ok()?;
    assert!(
        resaved
            .text
            .contains("Saved Deploys, renamed as a shadow rule"),
        "{}",
        resaved.text
    );
    let stored = h.store.rule(h.tenant, rule.id).await?.ok_or("gone")?;
    assert_eq!(stored.status, RuleStatus::Shadow);
    assert_eq!(stored.current.version.get(), rule.current.version.get() + 1);
    Ok(())
}

/// "Save as shadow" pressed on an editor read before the rule changed elsewhere.
#[tokio::test]
async fn save_as_shadow_refuses_a_rule_promoted_or_saved_since_the_page_was_read() -> TestResult {
    let h = harness().await?;
    let owner = h
        .key(h.tenant, &[ApiScope::RulesRead, ApiScope::RulesWrite], None)
        .await?;
    let (source, writer) = h.writer("app").await?;
    let mut body = connector_rule(
        source,
        &json!({"where": {"field": "event.kind", "op": "starts_with", "value": "app."}}),
    );
    body["enabled"] = json!(false);
    let rule = h.rule(&owner, &body).await?;
    h.set_status(&owner, rule, "shadow").await?.ok()?;
    let path = format!("/rules/{rule}/edit");
    let stale = |page: &Answer| -> TestResult<Form> {
        let mut form = form_of(&page.text)?;
        form.set("name", "Edited on a stale page");
        Ok(form)
    };
    let read = h.page(Method::GET, &path, None).await?.ok()?;
    let form = stale(&read)?;

    // Promoted between the read and the save: the Promote stands and nothing is saved.
    h.set_status(&owner, rule, "active").await?.ok()?;
    let promoted = h.store.rule(h.tenant, rule).await?.ok_or("gone")?;
    let revision = h.store.config_revision(h.tenant).await?;
    let versions = h.store.rule_versions(h.tenant, rule).await?.len();
    let refused = h.press(&path, &form, "save_shadow").await?.ok()?;
    assert!(refused.text.contains(CHANGED), "{}", refused.text);
    assert!(
        refused.text.contains("Edited on a stale page"),
        "the draft is kept"
    );
    assert_eq!(h.store.rule(h.tenant, rule).await?, Some(promoted.clone()));
    assert_eq!(h.store.rule_versions(h.tenant, rule).await?.len(), versions);
    assert_eq!(h.store.config_revision(h.tenant).await?, revision);
    h.ingest(
        &writer,
        &json!({"kind": "app.deploy", "title": "After the Promote"}),
    )
    .await?;
    let alerts = h
        .store
        .recent_alerts(h.tenant, None, &AlertFilter::default(), 10.try_into()?)
        .await?;
    assert_eq!(alerts.len(), 1, "the promoted version is the one running");

    // Saved through the API between the read and the save, its status kept: refused too.
    let read = h.page(Method::GET, &path, None).await?.ok()?;
    let form = stale(&read)?;
    let mut renamed = body.clone();
    renamed["name"] = json!("Renamed elsewhere");
    h.call(
        Some(&owner),
        Method::PUT,
        &format!("/v1/rules/{rule}"),
        Some(&renamed),
    )
    .await?
    .ok()?;
    let saved = h.store.rule(h.tenant, rule).await?.ok_or("gone")?;
    let revision = h.store.config_revision(h.tenant).await?;
    let refused = h.press(&path, &form, "save_shadow").await?.ok()?;
    assert!(refused.text.contains(CHANGED), "{}", refused.text);
    assert_eq!(h.store.rule(h.tenant, rule).await?, Some(saved.clone()));
    assert_eq!(h.store.config_revision(h.tenant).await?, revision);

    // A form without the version and status it was read at does not read.
    let mut bare = form_of(&h.page(Method::GET, &path, None).await?.ok()?.text)?;
    bare.0.retain(|(name, _)| name != "based_on");
    let answer = h.press(&path, &bare, "save_shadow").await?;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert_eq!(h.store.rule(h.tenant, rule).await?, Some(saved));
    Ok(())
}

#[tokio::test]
async fn a_new_rule_saved_as_shadow_is_stored_in_shadow_in_one_write_and_never_alerts() -> TestResult
{
    let h = harness().await?;
    let (source, writer) = h.writer("app").await?;
    let page = h.page(Method::GET, "/rules/new", None).await?.ok()?;
    let mut form = form_of(&page.text)?;
    form.set("name", "Deploys");
    form.set("source", &source.to_string());
    form.set("event_kinds", "app.*");
    form.set("enabled", "true");
    let before = h.store.config_revision(h.tenant).await?;
    let saved = h.press("/rules/new", &form, "save_shadow").await?.ok()?;
    assert!(
        saved.text.contains("Saved Deploys as a shadow rule"),
        "{}",
        saved.text
    );
    let rules = h.store.rules(h.tenant).await?;
    let rule = rules
        .iter()
        .find(|rule| rule.current.body.name.as_str() == "Deploys")
        .ok_or("not saved")?;
    // One write: a rule saved active or paused first and then put in shadow takes two
    // revisions, and an active version in between could alert.
    assert_eq!(rule.status, RuleStatus::Shadow);
    assert_eq!(
        h.store.config_revision(h.tenant).await?.get(),
        before.get() + 1
    );
    assert_eq!(h.store.rule_versions(h.tenant, rule.id).await?.len(), 1);
    assert!(!rule.current.body.enabled, "{:?}", rule.current.body);

    h.ingest(
        &writer,
        &json!({"kind": "app.deploy", "title": "Deployed worker"}),
    )
    .await?;
    let rows = h
        .store
        .suppressions(h.tenant, rule.id, 10.try_into()?)
        .await?;
    assert_eq!(rows.len(), 1);
    assert!(rows.iter().all(|row| row.reason == Suppression::Shadow));
    let alerts = h
        .store
        .recent_alerts(h.tenant, None, &AlertFilter::default(), 10.try_into()?)
        .await?;
    assert!(alerts.is_empty(), "a shadow rule raised {alerts:?}");
    Ok(())
}

#[tokio::test]
async fn save_as_shadow_leaves_a_suspended_rule_as_the_plan_set_it() -> TestResult {
    let h = harness().await?;
    let owner = h
        .key(h.tenant, &[ApiScope::RulesRead, ApiScope::RulesWrite], None)
        .await?;
    let (source, _) = h.writer("app").await?;
    let rule = h.rule(&owner, &connector_rule(source, &json!({}))).await?;
    let suspend = RuleStatusChange {
        status: RuleStatus::Suspended,
        reason: Some("Over the plan's rules".parse()?),
    };
    h.store
        .set_rule_status(h.tenant, rule, &suspend, SystemClock.now())
        .await?;
    let suspended = h.store.rule(h.tenant, rule).await?.ok_or("gone")?;
    let path = format!("/rules/{rule}/edit");
    let page = h.page(Method::GET, &path, None).await?.ok()?;
    let answer = h
        .press(&path, &form_of(&page.text)?, "save_shadow")
        .await?
        .ok()?;
    assert!(
        answer
            .text
            .contains("The rule is suspended by the plan; its status cannot change."),
        "{}",
        answer.text
    );
    assert_eq!(h.store.rule(h.tenant, rule).await?, Some(suspended));
    Ok(())
}

#[tokio::test]
async fn the_editor_shows_a_dry_runs_problems_in_their_sections() -> TestResult {
    let h = harness_with(false, Limits::default()).await?;
    let page = h.page(Method::GET, "/rules/new", None).await?.ok()?;
    let mut form = form_of(&page.text)?;
    form.set("name", "Whales");
    form.0
        .retain(|(name, _)| !matches!(name.as_str(), "source" | "event_kinds"));
    form.set("tw_mode", "json");
    form.set("trigger_json", r#"{"kind": "trade", "markets": "any"}"#);
    form.set(
        "where_json",
        r#"{"field": "trade.notional_usd", "op": "gt", "value": "10"}"#,
    );
    let tested = h.press("/rules/new", &form, "dry_run").await?.ok()?;
    assert!(
        tested.text.contains("Coverage: <strong>none</strong>"),
        "{}",
        tested.text
    );
    assert!(tested.text.contains("no stored data, try shadow"));

    form.set(
        "trigger_json",
        r#"{"kind": "connector", "sources": {"ids": ["nope"]}}"#,
    );
    let refused = h.press("/rules/new", &form, "dry_run").await?.ok()?;
    assert!(refused.text.contains("<code>/trigger"), "{}", refused.text);
    assert!(!refused.text.contains("<code>/rule/"));
    assert!(!refused.text.contains("Tested against"));
    Ok(())
}

#[tokio::test]
async fn a_shadow_rule_without_matches_says_zero_and_offers_promote() -> TestResult {
    let h = harness().await?;
    let owner = h
        .key(h.tenant, &[ApiScope::RulesRead, ApiScope::RulesWrite], None)
        .await?;
    let (source, _) = h.writer("app").await?;
    let mut body = connector_rule(source, &json!({}));
    body["enabled"] = json!(false);
    let rule = h.rule(&owner, &body).await?;
    h.set_status(&owner, rule, "shadow").await?.ok()?;
    let page = h
        .page(Method::GET, &format!("/rules/{rule}/edit"), None)
        .await?
        .ok()?;
    assert!(page.text.contains("It matched 0 times in the last hour"));
    assert!(page.text.contains("value=\"promote\""));
    Ok(())
}

// --- Fix round 1: the engine's order, routes, explain of public events, shadow lookups ----------

/// The decision a dry run's answer predicts for `event`: its trace, when it matched.
fn predicted(answer: &Value, event: EventId) -> Option<&Value> {
    answer["results"]
        .as_array()?
        .iter()
        .find(|result| result["event_id"] == event.to_string())
        .map(|result| &result["trace"])
}

/// The destination and outcome of each route a trace predicts.
fn route_outcomes(trace: &Value) -> TestResult<Vec<(String, &str)>> {
    Ok(trace["routes"]
        .as_array()
        .ok_or("no routes")?
        .iter()
        .map(|route| {
            (
                route["destination_id"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
                route["outcome"].as_str().unwrap_or_default(),
            )
        })
        .collect())
}

/// A route outcome's name as delivery rows and dry runs both spell it.
const fn status_name(status: &DeliveryStatus) -> &'static str {
    match status {
        DeliveryStatus::Filtered => "filtered",
        DeliveryStatus::Skipped(_) => "skipped",
        DeliveryStatus::Held(_) => "held",
        DeliveryStatus::Muted(_) => "muted",
        DeliveryStatus::QuietSkipped => "quiet_skipped",
        DeliveryStatus::Digested { .. } => "digested",
        DeliveryStatus::Pending
        | DeliveryStatus::Leased
        | DeliveryStatus::Retrying(_)
        | DeliveryStatus::Sent
        | DeliveryStatus::Failed(_)
        | DeliveryStatus::Expired => "pending",
    }
}

/// A trade rule on any market above 10 dollars.
fn trade_rule() -> Value {
    json!({
        "schema": SCHEMA,
        "name": "Whales",
        "trigger": {"kind": "trade", "markets": "any"},
        "where": {"field": "trade.notional_usd", "op": "gt", "value": "10"},
        "routes": [],
    })
}

/// `event`'s public row, as the engine stores it.
fn public_row(event: &Envelope) -> TestResult<BatchItem> {
    let payload = event_v1(event)?;
    Ok(BatchItem::Event(NewEvent {
        id: event.id,
        origin: EventOrigin::Public,
        fact_key: event.fact_key.clone(),
        revision: event.revision,
        kind: event.kind.type_name().to_owned(),
        occurred_at: event.occurred_at,
        observed_at: event.observed_at,
        content_hash: ContentHash::of_json(&payload["payload"]),
        payload,
    }))
}

/// The alert `rule` of `tenant` raised on `event`, its fired transition naming the row.
fn public_alert(tenant: TenantId, rule: RuleId, event: &Envelope) -> TestResult<BatchItem> {
    let id = alert_id(tenant, rule, &event.fact_key);
    Ok(BatchItem::Alert(NewAlert {
        tenant,
        fact_key: event.fact_key.clone(),
        fact_revision: event.revision,
        content_hash: ContentHash::of_json(&event_v1(event)?["payload"]),
        finality: event.finality,
        origin: AlertOrigin::Rule,
        fired: AlertTransition {
            alert_id: id,
            id: transition_id(id, NonZeroU32::MIN),
            n: NonZeroU32::MIN,
            kind: TransitionKind::Fired,
            at: event.observed_at,
            rule_id: rule,
            rule_version: RuleVersion::FIRST,
            severity: Severity::Info,
            facts: Map::new(),
            corrects: None,
        },
        event: Some(event.id),
        deliveries: Vec::new(),
    }))
}

impl Harness {
    async fn commit(&self, items: Vec<BatchItem>) -> TestResult {
        self.store
            .commit_batch(Batch {
                items,
                lane: BatchLane::Facts,
            })
            .await?;
        Ok(())
    }
}

#[tokio::test]
async fn a_backdated_event_is_decided_in_commit_order_like_the_engine() -> TestResult {
    let h = harness().await?;
    let owner = h
        .key(h.tenant, &[ApiScope::RulesRead, ApiScope::RulesWrite], None)
        .await?;
    let (source, writer) = h.writer("app").await?;
    let rule = connector_rule(
        source,
        &json!({"frequency": {"mode": "cooldown", "window": "1h"}}),
    );
    let id = h.rule(&owner, &rule).await?;
    let first = h
        .ingest(&writer, &json!({"kind": "app.deploy", "title": "First"}))
        .await?;
    // Sent second, but it says it happened an hour before the first.
    let earlier = format_rfc3339(SystemClock.now().saturating_sub(Duration::from_secs(3_600)))?;
    let second = h
        .ingest(
            &writer,
            &json!({"kind": "app.deploy", "title": "Second", "occurred_at": earlier}),
        )
        .await?;
    let fact = async |event: EventId| -> TestResult<FactKey> {
        Ok(h.store
            .event(h.tenant, event)
            .await?
            .ok_or("gone")?
            .fact_key)
    };
    let fired = h
        .store
        .alert_for_fact(h.tenant, id, &fact(first).await?)
        .await?;
    let stopped = h
        .store
        .suppressions_for_fact(h.tenant, id, &fact(second).await?)
        .await?;
    assert!(
        fired.is_some(),
        "the engine fired on the event it took first"
    );
    assert_eq!(
        stopped.iter().map(|row| row.reason).collect::<Vec<_>>(),
        [Suppression::Cooldown]
    );

    let answer = h.dry_run(&owner, &json!({"rule": rule})).await?.ok()?;
    let first = predicted(&answer.json, first).ok_or("first not matched")?;
    let second = predicted(&answer.json, second).ok_or("second not matched")?;
    assert_eq!(first["decision"], "fires", "{}", answer.json);
    assert_eq!(second["decision"], "suppressed", "{}", answer.json);
    assert_eq!(second["reason"], "cooldown");
    Ok(())
}

#[tokio::test]
async fn omitted_routes_go_to_the_auto_route_destinations_like_the_engines() -> TestResult {
    let h = harness().await?;
    let owner = h
        .key(h.tenant, &[ApiScope::RulesRead, ApiScope::RulesWrite], None)
        .await?;
    let auto = h.destination(DestinationKind::Webhook, true).await?;
    h.webhook().await?;
    let (source, writer) = h.writer("app").await?;
    let mut rule = connector_rule(source, &json!({}));
    rule.as_object_mut()
        .ok_or("not an object")?
        .remove("routes");
    let id = h.rule(&owner, &rule).await?;
    let event = h
        .ingest(&writer, &json!({"kind": "app.deploy", "title": "Deployed"}))
        .await?;
    let fact = h
        .store
        .event(h.tenant, event)
        .await?
        .ok_or("gone")?
        .fact_key;
    let stored = h
        .store
        .alert_for_fact(h.tenant, id, &fact)
        .await?
        .ok_or("no alert")?;
    let engine: Vec<String> = stored
        .deliveries
        .iter()
        .map(|row| row.destination.to_string())
        .collect();
    assert_eq!(engine, [auto.to_string()]);

    let answer = h.dry_run(&owner, &json!({"rule": rule})).await?.ok()?;
    let trace = predicted(&answer.json, event).ok_or("not matched")?;
    let routes = trace["routes"].as_array().ok_or("no routes")?;
    let predicted: Vec<&str> = routes
        .iter()
        .filter_map(|route| route["destination_id"].as_str())
        .collect();
    assert_eq!(predicted, engine);
    assert_eq!(routes[0]["outcome"], "pending");
    Ok(())
}

#[tokio::test]
async fn predicted_route_outcomes_equal_the_engines_delivery_rows() -> TestResult {
    let limits = Limits {
        deliveries_per_day: Cap::AtMost(3),
        ..Limits::default()
    };
    let h = harness_with(true, limits).await?;
    let owner = h
        .key(h.tenant, &[ApiScope::RulesRead, ApiScope::RulesWrite], None)
        .await?;
    let hook = h.webhook().await?;
    let chat = h
        .destination(DestinationKind::DiscordWebhook, false)
        .await?;
    let pinged = h
        .destination_with(
            DestinationKind::DiscordWebhook,
            false,
            AllowedMentions::new(vec![ROLE.parse()?], Vec::new())?,
            " pinged",
        )
        .await?;
    let (source, writer) = h.writer("app").await?;
    let rule = connector_rule(
        source,
        &json!({
            "severity": "from_event",
            "routes": [
                {"destination": chat.to_string(), "silent_below": "error"},
                {"destination": hook.to_string()},
                {
                    "destination": pinged.to_string(),
                    "silent_below": "error",
                    "mention": {"roles": [ROLE]},
                },
            ],
        }),
    );
    let id = h.rule(&owner, &rule).await?;
    let mut sent = Vec::new();
    for (title, level) in [("One", "info"), ("Two", "error")] {
        let body = json!({"kind": "app.deploy", "title": title, "severity": level});
        sent.push(h.ingest(&writer, &body).await?);
    }
    let answer = h.dry_run(&owner, &json!({"rule": rule})).await?.ok()?;
    for event in &sent {
        let fact = h
            .store
            .event(h.tenant, *event)
            .await?
            .ok_or("gone")?
            .fact_key;
        let stored = h
            .store
            .alert_for_fact(h.tenant, id, &fact)
            .await?
            .ok_or("no alert")?;
        let mut engine: Vec<(String, &str)> = stored
            .deliveries
            .iter()
            .map(|row| (row.destination.to_string(), status_name(&row.status)))
            .collect();
        let trace = predicted(&answer.json, *event).ok_or("not matched")?;
        let mut routes = route_outcomes(trace)?;
        engine.sort();
        routes.sort();
        assert_eq!(routes, engine, "{event}: {}", answer.json);
    }
    // Spelled out: the first event's three deliveries use up the day, so the second's are held;
    // the info alert is silent on the chat route below error, but never on one that pings.
    let first = predicted(&answer.json, sent[0]).ok_or("not matched")?;
    let reasons: Vec<(&Value, &Value, &Value)> = first["routes"]
        .as_array()
        .ok_or("no routes")?
        .iter()
        .map(|route| {
            (
                &route["destination_id"],
                &route["outcome"],
                &route["reason"],
            )
        })
        .collect();
    assert_eq!(
        reasons,
        [
            (
                &json!(chat.to_string()),
                &json!("pending"),
                &json!("silent")
            ),
            (&json!(hook.to_string()), &json!("pending"), &Value::Null),
            (&json!(pinged.to_string()), &json!("pending"), &Value::Null),
        ]
    );
    let second = predicted(&answer.json, sent[1]).ok_or("not matched")?;
    for route in second["routes"].as_array().ok_or("no routes")? {
        assert_eq!(route["outcome"], "held", "{route}");
    }
    Ok(())
}

#[tokio::test]
async fn explain_reads_a_public_event_only_for_the_tenant_whose_alert_names_it() -> TestResult {
    let h = harness().await?;
    let owner = h
        .key(
            h.tenant,
            &[
                ApiScope::RulesRead,
                ApiScope::RulesWrite,
                ApiScope::AlertsRead,
            ],
            None,
        )
        .await?;
    let rule = h.rule(&owner, &trade_rule()).await?;
    let leg = trade(1, 900, Duration::from_secs(600))?;
    h.commit(vec![public_row(&leg)?, public_alert(h.tenant, rule, &leg)?])
        .await?;
    h.replay.add(h.tenant, leg.clone());
    h.replay.name(h.tenant, rule, leg.id, leg.fact_key.clone());
    let path = |rule: RuleId| format!("/v1/events/{}/explain?rule={rule}", leg.id);

    let answer = h
        .call(Some(&owner), Method::GET, &path(rule), None)
        .await?
        .ok()?;
    assert_eq!(answer.json["decision"], "recorded", "{}", answer.json);
    assert_eq!(answer.json["event_id"], leg.id.to_string());
    assert_eq!(
        answer.json["recorded"]["alert"]["id"],
        alert_id(h.tenant, rule, &leg.fact_key).to_string()
    );

    // Another tenant, with a rule of its own, cannot read the row.
    let other = h
        .store
        .create_tenant(&TenantSlug::new("other")?, SystemClock.now())
        .await?;
    let theirs = h
        .key(other, &[ApiScope::RulesRead, ApiScope::RulesWrite], None)
        .await?;
    let their_rule = h.rule(&theirs, &trade_rule()).await?;
    let refused = h
        .call(Some(&theirs), Method::GET, &path(their_rule), None)
        .await?;
    assert_eq!(refused.status, StatusCode::NOT_FOUND, "{}", refused.text);
    // A public id the tenant's alerts do not name is not found either.
    let unnamed = trade(2, 900, Duration::from_secs(300))?;
    let refused = h
        .call(
            Some(&owner),
            Method::GET,
            &format!("/v1/events/{}/explain?rule={rule}", unnamed.id),
            None,
        )
        .await?;
    assert_eq!(refused.status, StatusCode::NOT_FOUND, "{}", refused.text);
    Ok(())
}

#[tokio::test]
async fn a_shadow_panel_counts_its_public_matches_and_shows_none_of_them() -> TestResult {
    let h = harness().await?;
    let owner = h
        .key(h.tenant, &[ApiScope::RulesRead, ApiScope::RulesWrite], None)
        .await?;
    let mut body = trade_rule();
    body["enabled"] = json!(false);
    let rule = h.rule(&owner, &body).await?;
    h.set_status(&owner, rule, "shadow").await?.ok()?;
    // More of the tenant's public rows than a window read takes, all ahead of the match.
    for _ in 0..10_001 {
        h.replay
            .add(h.tenant, trade(2, 900, Duration::from_secs(1_800))?);
    }
    let matched = trade(1, 900, Duration::from_secs(600))?;
    h.replay.add(h.tenant, matched.clone());
    // A match with no row the tenant may read: a shadow rule records no alert. Neither is shown:
    // a suppression names only its fact, not which content of it matched.
    let unrecorded = trade(3, 900, Duration::from_secs(300))?;
    let now = SystemClock.now();
    let shadow = |fact: &FactKey, ago: u64| {
        BatchItem::Suppression(NewSuppression {
            tenant: h.tenant,
            rule,
            version: RuleVersion::FIRST,
            fact: fact.clone(),
            reason: Suppression::Shadow,
            at: now.saturating_sub(Duration::from_secs(ago)),
        })
    };
    h.commit(vec![
        shadow(&matched.fact_key, 600),
        shadow(&unrecorded.fact_key, 300),
    ])
    .await?;

    let page = h
        .page(Method::GET, &format!("/rules/{rule}/edit"), None)
        .await?
        .ok()?;
    assert!(
        page.text
            .contains("It matched 2 times in the last hour, before frequency limits."),
        "{}",
        page.text
    );
    assert_eq!(page.text.matches("<pre>").count(), 0, "{}", page.text);
    assert!(
        page.text.contains(&format!("2 {UNSHOWN_PUBLIC}")),
        "{}",
        page.text
    );
    assert!(!page.text.contains("no longer stored"), "{}", page.text);
    Ok(())
}

/// A connector event of `source` that occurred at `occurred`, committed with id minted at
/// `observed`, as the engine stores one.
fn connector_row(
    tenant: TenantId,
    source: SourceId,
    occurred: UtcMillis,
    observed: UtcMillis,
) -> NewEvent {
    let id = EventId::new(observed);
    let payload = json!({"payload": {"kind": "app.deploy", "title": "Deploy"}});
    NewEvent {
        id,
        origin: EventOrigin::Connector {
            tenant,
            source,
            dedup_key: DedupKey::assigned(id),
            severity: Severity::Info,
        },
        fact_key: FactKey::event(id),
        revision: 0,
        kind: "app.deploy".to_owned(),
        occurred_at: occurred,
        observed_at: observed,
        content_hash: ContentHash::of_json(&payload),
        payload,
    }
}

#[tokio::test]
async fn a_full_window_keeps_the_first_committed_events_when_a_backdated_one_arrives_late()
-> TestResult {
    let h = harness().await?;
    let reader = h.key(h.tenant, &[ApiScope::RulesRead], None).await?;
    let (source, _) = h.writer("app").await?;
    let now = SystemClock.now();
    let ago = |seconds: u64| now.saturating_sub(Duration::from_secs(seconds));
    // The first event committed occurred last in the window; more than a full page of others
    // follows it, two past the limit, so ordering by occurrence anywhere before the limit would
    // leave it out; then one backdated to the start of the window.
    let first = connector_row(h.tenant, source, ago(60), ago(60));
    h.commit(vec![BatchItem::Event(first.clone())]).await?;
    let fillers: Vec<BatchItem> = (0..10_000_u64)
        .map(|n| BatchItem::Event(connector_row(h.tenant, source, ago(7_200 + n), ago(50))))
        .collect();
    for chunk in fillers.chunks(1_000) {
        h.commit(chunk.to_vec()).await?;
    }
    let backdated = connector_row(h.tenant, source, ago(23 * 3_600), ago(40));
    h.commit(vec![BatchItem::Event(backdated.clone())]).await?;

    let rule = connector_rule(source, &json!({"frequency": {"mode": "once"}}));
    let answer = h
        .dry_run(&reader, &json!({"rule": rule, "limit": 1}))
        .await?
        .ok()?;
    assert_eq!(answer.json["truncated"], true, "{}", answer.json);
    assert_eq!(answer.json["scanned"], 10_000, "{}", answer.json);
    assert_eq!(answer.json["fires"], 1, "{}", answer.json);
    // The engine's once fire went to the first event committed, and so does the dry run's.
    assert_eq!(
        answer.json["results"][0]["event_id"],
        first.id.to_string(),
        "{}",
        answer.json
    );
    assert_eq!(answer.json["results"][0]["trace"]["decision"], "fires");
    assert!(!answer.text.contains(&backdated.id.to_string()));
    Ok(())
}

/// `event` observed at `observed`, with `occurred` as its block time.
fn seen(mut event: Envelope, occurred: UtcMillis, observed: UtcMillis) -> Envelope {
    event.occurred_at = occurred;
    event.observed_at = observed;
    event
}

/// A trade rule that fires once.
fn once_trade_rule() -> Value {
    let mut rule = trade_rule();
    rule["frequency"] = json!({"mode": "once"});
    rule
}

#[tokio::test]
async fn public_rows_are_decided_in_the_replays_commit_order_not_by_observation_or_block()
-> TestResult {
    let h = harness().await?;
    let reader = h.key(h.tenant, &[ApiScope::RulesRead], None).await?;
    let now = SystemClock.now();
    let ago = |minutes: u64| now.saturating_sub(Duration::from_secs(minutes * 60));
    // The engine committed the newer block first though it was observed later, as a source can
    // stamp an event and hand it over after one it observed later, from an older block.
    let newer_block = seen(trade(1, 900, Duration::ZERO)?, ago(10), ago(5));
    let older_block = seen(trade(2, 900, Duration::ZERO)?, ago(12), ago(15));
    h.replay.add(h.tenant, newer_block.clone());
    h.replay.add(h.tenant, older_block.clone());
    let answer = h
        .dry_run(&reader, &json!({"rule": once_trade_rule()}))
        .await?
        .ok()?;
    let decision =
        |event: &Envelope| predicted(&answer.json, event.id).map(|trace| trace["decision"].clone());
    // The engine took the leg it committed first, so its once fire went there: neither the
    // earlier observation nor the older block takes it.
    assert_eq!(
        decision(&newer_block),
        Some(json!("fires")),
        "{}",
        answer.json
    );
    assert_eq!(
        decision(&older_block),
        Some(json!("suppressed")),
        "{}",
        answer.json
    );
    assert_eq!(
        predicted(&answer.json, older_block.id).map(|trace| trace["reason"].clone()),
        Some(json!("once")),
        "{}",
        answer.json
    );
    Ok(())
}

#[tokio::test]
async fn rows_observed_at_the_same_time_keep_the_replays_commit_order_not_their_ids() -> TestResult
{
    let h = harness().await?;
    let reader = h.key(h.tenant, &[ApiScope::RulesRead], None).await?;
    let at = SystemClock.now().saturating_sub(Duration::from_secs(600));
    let mut ids = [EventId::new(at), EventId::new(at)];
    ids.sort_unstable();
    // Committed first, with the larger id.
    let mut first = seen(trade(1, 900, Duration::ZERO)?, at, at);
    first.id = ids[1];
    let mut second = seen(trade(2, 900, Duration::ZERO)?, at, at);
    second.id = ids[0];
    h.replay.add(h.tenant, first.clone());
    h.replay.add(h.tenant, second.clone());
    let answer = h
        .dry_run(&reader, &json!({"rule": once_trade_rule()}))
        .await?
        .ok()?;
    let decision =
        |event: &Envelope| predicted(&answer.json, event.id).map(|trace| trace["decision"].clone());
    assert_eq!(decision(&first), Some(json!("fires")), "{}", answer.json);
    assert_eq!(
        decision(&second),
        Some(json!("suppressed")),
        "{}",
        answer.json
    );
    Ok(())
}

#[tokio::test]
async fn a_shadow_match_is_never_shown_with_a_later_content_of_its_fact() -> TestResult {
    let h = harness().await?;
    let owner = h
        .key(h.tenant, &[ApiScope::RulesRead, ApiScope::RulesWrite], None)
        .await?;
    let mut body = trade_rule();
    body["enabled"] = json!(false);
    let rule = h.rule(&owner, &body).await?;
    h.set_status(&owner, rule, "shadow").await?.ok()?;
    let now = SystemClock.now();
    let matched_at = now.saturating_sub(Duration::from_secs(600));
    // The content the shadow rule matched was never recorded; a later content of the same fact,
    // with another payload, was, by an alert of the tenant.
    let later = trade(1, 950, Duration::from_secs(300))?;
    h.replay.add(h.tenant, later.clone());
    h.commit(vec![BatchItem::Suppression(NewSuppression {
        tenant: h.tenant,
        rule,
        version: RuleVersion::FIRST,
        fact: later.fact_key.clone(),
        reason: Suppression::Shadow,
        at: matched_at,
    })])
    .await?;

    let page = h
        .page(Method::GET, &format!("/rules/{rule}/edit"), None)
        .await?
        .ok()?;
    assert!(
        page.text
            .contains("It matched 1 times in the last hour, before frequency limits."),
        "{}",
        page.text
    );
    assert_eq!(page.text.matches("<pre>").count(), 0, "{}", page.text);
    assert!(page.text.contains(UNSHOWN_PUBLIC), "{}", page.text);
    Ok(())
}

#[tokio::test]
async fn explain_reports_only_the_decision_recorded_on_the_very_content_asked_about() -> TestResult
{
    let h = harness().await?;
    let owner = h
        .key(
            h.tenant,
            &[
                ApiScope::RulesRead,
                ApiScope::RulesWrite,
                ApiScope::AlertsRead,
            ],
            None,
        )
        .await?;
    let [a, b, c] = [
        h.rule(&owner, &trade_rule()).await?,
        h.rule(&owner, &trade_rule()).await?,
        h.rule(&owner, &trade_rule()).await?,
    ];
    // Two contents of one fact: rule A alerted on the first, rule B on the second, and rule C
    // recorded only a suppression on the fact.
    let first = trade(1, 900, Duration::from_secs(600))?;
    let second = trade(1, 950, Duration::from_secs(300))?;
    assert_eq!(first.fact_key, second.fact_key);
    h.commit(vec![
        public_row(&first)?,
        public_row(&second)?,
        public_alert(h.tenant, a, &first)?,
        public_alert(h.tenant, b, &second)?,
        BatchItem::Suppression(NewSuppression {
            tenant: h.tenant,
            rule: c,
            version: RuleVersion::FIRST,
            fact: first.fact_key.clone(),
            reason: Suppression::Cooldown,
            at: second.observed_at,
        }),
    ])
    .await?;
    for event in [&first, &second] {
        h.replay.add(h.tenant, event.clone());
    }
    h.replay.name(h.tenant, a, first.id, first.fact_key.clone());
    h.replay
        .name(h.tenant, b, second.id, second.fact_key.clone());
    let explain = async |event: &Envelope, rule: RuleId| {
        h.call(
            Some(&owner),
            Method::GET,
            &format!("/v1/events/{}/explain?rule={rule}", event.id),
            None,
        )
        .await?
        .ok()
    };

    let answer = explain(&first, a).await?;
    assert_eq!(answer.json["decision"], "recorded", "{}", answer.json);
    assert_eq!(
        answer.json["recorded"]["alert"]["id"],
        alert_id(h.tenant, a, &first.fact_key).to_string()
    );
    let answer = explain(&second, b).await?;
    assert_eq!(answer.json["decision"], "recorded", "{}", answer.json);
    // B's alert is on the fact, but on the other content: not this event's decision.
    let answer = explain(&first, b).await?;
    assert_eq!(answer.json["decision"], "simulated", "{}", answer.json);
    assert_eq!(answer.json["recorded"], Value::Null, "{}", answer.json);
    // A suppression names only the fact, so it is not this content's decision for certain.
    let answer = explain(&first, c).await?;
    assert_eq!(answer.json["decision"], "ambiguous", "{}", answer.json);
    assert_eq!(
        answer.json["recorded"]["alert"],
        Value::Null,
        "{}",
        answer.json
    );
    assert_eq!(
        answer.json["recorded"]["suppressions"][0]["reason"], "cooldown",
        "{}",
        answer.json
    );
    assert_eq!(answer.json["simulation"]["version"], 1, "{}", answer.json);
    Ok(())
}

#[tokio::test]
async fn explain_returns_the_decision_recorded_on_a_public_row_that_does_not_replay() -> TestResult
{
    let h = harness().await?;
    let owner = h
        .key(h.tenant, &[ApiScope::RulesRead, ApiScope::RulesWrite], None)
        .await?;
    let rule = h.rule(&owner, &trade_rule()).await?;
    let quiet = h.rule(&owner, &trade_rule()).await?;
    // A market stage the rule alerted on: its stored payload leaves out fields rules read, so it
    // is never replayed, but its recorded decision needs no replay.
    let mut stage = trade(9, 900, Duration::from_secs(600))?;
    stage.fact_key = "mkt:9:closed:0".parse()?;
    let BatchItem::Event(mut row) = public_row(&stage)? else {
        return Err("public_row makes an event item".into());
    };
    row.kind = "market_lifecycle".to_owned();
    h.commit(vec![
        BatchItem::Event(row),
        public_alert(h.tenant, rule, &stage)?,
    ])
    .await?;
    h.replay
        .add_opaque(h.tenant, stage.id, stage.fact_key.clone());
    h.replay
        .name(h.tenant, rule, stage.id, stage.fact_key.clone());
    let path = |rule: RuleId| format!("/v1/events/{}/explain?rule={rule}", stage.id);

    let answer = h
        .call(Some(&owner), Method::GET, &path(rule), None)
        .await?
        .ok()?;
    assert_eq!(answer.json["decision"], "recorded", "{}", answer.json);
    assert_eq!(answer.json["fact_key"], "mkt:9:closed:0", "{}", answer.json);
    assert_eq!(
        answer.json["recorded"]["alert"]["id"],
        alert_id(h.tenant, rule, &stage.fact_key).to_string()
    );
    // Another rule recorded nothing on it, and it cannot be simulated.
    let answer = h
        .call(Some(&owner), Method::GET, &path(quiet), None)
        .await?
        .ok()?;
    assert_eq!(answer.json["decision"], "not_recorded", "{}", answer.json);
    assert_eq!(answer.json["simulation"], Value::Null, "{}", answer.json);
    // Another tenant cannot read the row.
    let other = h
        .store
        .create_tenant(&TenantSlug::new("other")?, SystemClock.now())
        .await?;
    let theirs = h
        .key(other, &[ApiScope::RulesRead, ApiScope::RulesWrite], None)
        .await?;
    let their_rule = h.rule(&theirs, &trade_rule()).await?;
    let refused = h
        .call(Some(&theirs), Method::GET, &path(their_rule), None)
        .await?;
    assert_eq!(refused.status, StatusCode::NOT_FOUND, "{}", refused.text);
    Ok(())
}

// --- Fix round 4: engine order, shadow evidence, explain metadata -------------------------------

impl Harness {
    /// Waits until `rule` has an alert on `event`'s fact: the engine committed the batch.
    async fn alerted(&self, rule: RuleId, event: &Envelope) -> TestResult {
        self.alerted_in(self.tenant, rule, event).await
    }

    /// [`Self::alerted`] for a rule of `tenant`.
    async fn alerted_in(&self, tenant: TenantId, rule: RuleId, event: &Envelope) -> TestResult {
        let deadline = SystemClock.now().saturating_add(Duration::from_secs(30));
        while self
            .store
            .alert_for_fact(tenant, rule, &event.fact_key)
            .await?
            .is_none()
        {
            if SystemClock.now() > deadline {
                return Err(format!("no alert of {rule} on {}", event.fact_key).into());
            }
            SystemClock
                .sleep_until(SystemClock.now().saturating_add(Duration::from_millis(20)))
                .await;
        }
        Ok(())
    }

    /// The shadow panel of `rule`'s editor.
    async fn shadow_panel(&self, rule: RuleId) -> TestResult<String> {
        let page = self
            .page(Method::GET, &format!("/rules/{rule}/edit"), None)
            .await?
            .ok()?;
        Ok(between(&page.text, "<section id=\"shadow\"", "</section>")
            .ok_or_else(|| page.text.clone())?
            .to_owned())
    }
}

#[tokio::test]
async fn a_dry_run_gives_a_once_fire_to_the_leg_the_engine_took_first_not_the_one_observed_first()
-> TestResult {
    let h = harness_over(Replay::Stored, Limits::default()).await?;
    let owner = h
        .key(h.tenant, &[ApiScope::RulesRead, ApiScope::RulesWrite], None)
        .await?;
    // Every leg alerts, so the tenant records both rows; the once rule fires on the first taken.
    let every = h.rule(&owner, &trade_rule()).await?;
    let once = h.rule(&owner, &once_trade_rule()).await?;
    // Chain facts older than a rule's first activation are recorded, not alerted: both legs come
    // after it.
    SystemClock
        .sleep_until(
            SystemClock
                .now()
                .saturating_add(Duration::from_millis(1_500)),
        )
        .await;
    // A source stamped the first leg, then handed it over after a leg it observed earlier.
    let taken_first = trade(1, 900, Duration::ZERO)?;
    let mut observed_first = trade(2, 900, Duration::ZERO)?;
    observed_first.observed_at = taken_first
        .observed_at
        .saturating_sub(Duration::from_secs(1));
    for leg in [&taken_first, &observed_first] {
        h.facts.send(FactsItem::Fact(Box::new(leg.clone()))).await?;
        h.alerted(every, leg).await?;
    }
    let engine_fired = |leg: &Envelope| {
        let fact = leg.fact_key.clone();
        let store = h.store.clone();
        let tenant = h.tenant;
        async move { store.alert_for_fact(tenant, once, &fact).await }
    };
    assert!(engine_fired(&taken_first).await?.is_some());
    assert!(engine_fired(&observed_first).await?.is_none());

    let answer = h
        .dry_run(&owner, &json!({"rule": once_trade_rule()}))
        .await?
        .ok()?;
    let decision =
        |event: &Envelope| predicted(&answer.json, event.id).map(|trace| trace["decision"].clone());
    assert_eq!(
        decision(&taken_first),
        Some(json!("fires")),
        "{}",
        answer.json
    );
    assert_eq!(
        decision(&observed_first),
        Some(json!("suppressed")),
        "{}",
        answer.json
    );
    Ok(())
}

#[tokio::test]
async fn a_shadow_match_is_not_shown_as_the_content_another_rule_alerted_on_in_its_batch()
-> TestResult {
    let h = harness().await?;
    let owner = h
        .key(h.tenant, &[ApiScope::RulesRead, ApiScope::RulesWrite], None)
        .await?;
    let mut body = trade_rule();
    body["enabled"] = json!(false);
    let shadow = h.rule(&owner, &body).await?;
    h.set_status(&owner, shadow, "shadow").await?.ok()?;
    let alerting = h.rule(&owner, &trade_rule()).await?;
    // One batch: the shadow rule matched X, and the active rule alerted on Y, another content of
    // the same fact. Both were observed before the batch's time, and only Y has a row.
    let now = SystemClock.now();
    let x = trade(1, 900, Duration::from_secs(120))?;
    let y = trade(1, 950, Duration::from_secs(60))?;
    assert_eq!(x.fact_key, y.fact_key);
    h.commit(vec![
        public_row(&y)?,
        public_alert(h.tenant, alerting, &y)?,
        BatchItem::Suppression(NewSuppression {
            tenant: h.tenant,
            rule: shadow,
            version: RuleVersion::FIRST,
            fact: x.fact_key.clone(),
            reason: Suppression::Shadow,
            at: now,
        }),
    ])
    .await?;
    h.replay.add(h.tenant, y.clone());
    h.replay.name(h.tenant, alerting, y.id, y.fact_key.clone());

    let panel = h.shadow_panel(shadow).await?;
    assert!(panel.contains("It matched 1 times"), "{panel}");
    assert_eq!(panel.matches("<pre>").count(), 0, "{panel}");
    assert!(panel.contains(&format!("1 {UNSHOWN_PUBLIC}")), "{panel}");

    // A content of the fact that only another tenant recorded changes nothing.
    let other = h
        .store
        .create_tenant(&TenantSlug::new("other")?, now)
        .await?;
    let z = trade(1, 990, Duration::from_secs(30))?;
    h.commit(vec![
        public_row(&z)?,
        public_alert(other, RuleId::new(now), &z)?,
    ])
    .await?;
    h.replay.add(other, z.clone());
    assert_eq!(h.shadow_panel(shadow).await?, panel);
    Ok(())
}

#[tokio::test]
async fn explain_reports_the_version_severity_and_state_of_the_transitions_naming_the_event()
-> TestResult {
    let h = harness().await?;
    let owner = h
        .key(
            h.tenant,
            &[
                ApiScope::RulesRead,
                ApiScope::RulesWrite,
                ApiScope::AlertsRead,
            ],
            None,
        )
        .await?;
    let rule = h.rule(&owner, &trade_rule()).await?;
    // One alert of the rule: fired on X under version 1, updated by Y under version 2, then
    // retracted.
    let x = trade(1, 900, Duration::from_secs(600))?;
    let y = trade(1, 950, Duration::from_secs(300))?;
    let alert = alert_id(h.tenant, rule, &x.fact_key);
    let transition =
        |n: u32, kind: TransitionKind, event: Option<&Envelope>| -> TestResult<BatchItem> {
            let n = NonZeroU32::new(n).ok_or("n")?;
            Ok(BatchItem::Transition(NewTransition {
                tenant: h.tenant,
                fact_revision: 0,
                content_hash: ContentHash::of_json(&event_v1(&y)?["payload"]),
                finality: y.finality,
                transition: AlertTransition {
                    alert_id: alert,
                    id: transition_id(alert, n),
                    n,
                    kind,
                    at: y.observed_at,
                    rule_id: rule,
                    rule_version: RuleVersion::new(2).ok_or("version")?,
                    severity: Severity::Warn,
                    facts: Map::new(),
                    corrects: None,
                },
                event: event.map(|event| event.id),
                deliveries: Vec::new(),
            }))
        };
    h.commit(vec![
        public_row(&x)?,
        public_row(&y)?,
        public_alert(h.tenant, rule, &x)?,
    ])
    .await?;
    h.commit(vec![transition(2, TransitionKind::Updated, Some(&y))?])
        .await?;
    h.commit(vec![transition(3, TransitionKind::Retracted, None)?])
        .await?;
    for event in [&x, &y] {
        h.replay.add(h.tenant, event.clone());
    }
    h.replay.name(h.tenant, rule, x.id, x.fact_key.clone());
    h.replay.name_nth(
        h.tenant,
        rule,
        y.id,
        y.fact_key.clone(),
        NonZeroU32::new(2).ok_or("n")?,
    );
    let explain = async |event: &Envelope| -> TestResult<Value> {
        let answer = h
            .call(
                Some(&owner),
                Method::GET,
                &format!("/v1/events/{}/explain?rule={rule}", event.id),
                None,
            )
            .await?
            .ok()?;
        Ok(answer.json["recorded"]["alert"].clone())
    };

    let on_x = explain(&x).await?;
    assert_eq!(on_x["rule_version"], 1, "{on_x}");
    assert_eq!(on_x["severity"], "info", "{on_x}");
    assert_eq!(on_x["state"], "open", "{on_x}");
    assert_eq!(
        on_x["transitions"].as_array().map(Vec::len),
        Some(1),
        "{on_x}"
    );
    let on_y = explain(&y).await?;
    assert_eq!(on_y["rule_version"], 2, "{on_y}");
    assert_eq!(on_y["severity"], "warn", "{on_y}");
    assert_eq!(on_y["state"], "open", "{on_y}");
    assert_eq!(on_y["transitions"][0]["n"], 2, "{on_y}");
    Ok(())
}

#[tokio::test]
async fn an_editor_form_without_a_readable_version_and_status_is_refused_before_the_rule_is_checked()
-> TestResult {
    let h = harness().await?;
    let owner = h
        .key(h.tenant, &[ApiScope::RulesRead, ApiScope::RulesWrite], None)
        .await?;
    let rule = h.rule(&owner, &trade_rule()).await?;
    let path = format!("/rules/{rule}/edit");
    let mut form = form_of(&h.page(Method::GET, &path, None).await?.ok()?.text)?;
    // A rule with a problem: refused for the form, not checked.
    form.set("name", "");
    for based_on in ["1/promoted", "0/active", "active", ""] {
        form.set("based_on", based_on);
        let answer = h.press(&path, &form, "save_shadow").await?;
        assert_eq!(
            answer.status,
            StatusCode::BAD_REQUEST,
            "{based_on:?}: {}",
            answer.text
        );
    }
    // Malformed, it does not read whatever the button.
    form.set("based_on", "1/promoted");
    let answer = h.press(&path, &form, "validate").await?;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{}", answer.text);
    Ok(())
}

#[tokio::test]
async fn save_as_shadow_shows_a_closed_writer_as_a_notice_and_keeps_the_draft() -> TestResult {
    let h = harness().await?;
    let owner = h
        .key(h.tenant, &[ApiScope::RulesRead, ApiScope::RulesWrite], None)
        .await?;
    let (source, _) = h.writer("app").await?;
    let body = connector_rule(
        source,
        &json!({"where": {"field": "event.kind", "op": "starts_with", "value": "app."}}),
    );
    let rule = h.rule(&owner, &body).await?;
    let path = format!("/rules/{rule}/edit");
    let mut form = form_of(&h.page(Method::GET, &path, None).await?.ok()?.text)?;
    form.set("name", "Edited while the writer was down");
    let mut fresh = form_of(&h.page(Method::GET, "/rules/new", None).await?.ok()?.text)?;
    fresh.set("name", "Created while the writer was down");
    fresh.set("source", &source.to_string());
    fresh.set("event_kinds", "app.*");
    let before = h.store.rule(h.tenant, rule).await?.ok_or("gone")?;

    // A closed writer answers `StoreError::Closed`, the busy-writer refusal a test can bring
    // about without filling the writer's queue.
    h.store.close().await?;
    for (at, form, draft) in [
        (path.as_str(), &form, "Edited while the writer was down"),
        ("/rules/new", &fresh, "Created while the writer was down"),
    ] {
        let refused = h.press(at, form, "save_shadow").await?.ok()?;
        assert!(refused.text.contains(BUSY), "{at}: {}", refused.text);
        assert!(refused.text.contains(draft), "{at}: the draft is kept");
    }
    assert_eq!(h.store.rule(h.tenant, rule).await?, Some(before));
    Ok(())
}

// --- Fix round 5: reused rows, observed days out of order, a rule deleted under the editor ------

/// A reorg's retraction of the public fact `of`.
fn retraction(of: &FactKey) -> TestResult<Envelope> {
    let mut retraction = trade(0xee, 1, Duration::ZERO)?;
    retraction.kind = EventKind::Retraction {
        of: of.clone(),
        reason: RetractReason::Reorg,
    };
    Ok(retraction)
}

#[tokio::test]
async fn a_dry_run_gives_a_once_fire_to_the_leg_this_tenant_took_first_when_another_stored_its_row_first()
-> TestResult {
    let h = harness_over(Replay::Stored, Limits::default()).await?;
    let owner = h
        .key(h.tenant, &[ApiScope::RulesRead, ApiScope::RulesWrite], None)
        .await?;
    let every = h.rule(&owner, &trade_rule()).await?;
    let once = h.rule(&owner, &once_trade_rule()).await?;
    let now = SystemClock.now();
    let other = h
        .store
        .create_tenant(&TenantSlug::new("other")?, now)
        .await?;
    let theirs = h
        .store
        .create_rule(
            other,
            &serde_json::from_value(trade_rule())?,
            RuleStatus::Active,
            &Limits::default(),
            now,
        )
        .await?;
    h.facts.activate(other, theirs.revision).await?;
    // Chain facts older than a rule's first activation are recorded, not alerted: every leg
    // comes after it.
    SystemClock
        .sleep_until(
            SystemClock
                .now()
                .saturating_add(Duration::from_millis(1_500)),
        )
        .await;
    for rule in [every, once] {
        h.set_status(&owner, rule, "paused").await?.ok()?;
    }

    // Only the other tenant records X: its row is stored now, before Y's.
    let x = trade(1, 900, Duration::ZERO)?;
    h.facts.send(FactsItem::Fact(Box::new(x.clone()))).await?;
    h.alerted_in(other, theirs.rule, &x).await?;
    for rule in [every, once] {
        h.set_status(&owner, rule, "active").await?.ok()?;
    }
    // This tenant records Y, and its once rule fires on it.
    let y = trade(2, 900, Duration::ZERO)?;
    h.facts.send(FactsItem::Fact(Box::new(y.clone()))).await?;
    h.alerted(every, &y).await?;
    // X is retracted and seen again with the same content: this tenant records it now, on the
    // row the other tenant's alert stored first, under X's first id.
    let mut again = x.clone();
    again.id = EventId::new(SystemClock.now());
    for fact in [retraction(&x.fact_key)?, again] {
        h.facts.send(FactsItem::Fact(Box::new(fact))).await?;
    }
    h.alerted(every, &x).await?;
    let engine_fired = |leg: &Envelope| {
        let fact = leg.fact_key.clone();
        let store = h.store.clone();
        let tenant = h.tenant;
        async move { store.alert_for_fact(tenant, once, &fact).await }
    };
    assert!(engine_fired(&y).await?.is_some());
    assert!(engine_fired(&x).await?.is_none());

    let answer = h
        .dry_run(&owner, &json!({"rule": once_trade_rule()}))
        .await?
        .ok()?;
    let decision =
        |event: &Envelope| predicted(&answer.json, event.id).map(|trace| trace["decision"].clone());
    assert_eq!(decision(&y), Some(json!("fires")), "{}", answer.json);
    assert_eq!(decision(&x), Some(json!("suppressed")), "{}", answer.json);
    Ok(())
}

/// How "Save as shadow" answers for a rule deleted since its page was read.
const DELETED: &str = "Nothing was saved: this rule was deleted since the page was read";

#[tokio::test]
async fn save_as_shadow_on_a_rule_deleted_since_the_page_was_read_keeps_the_draft() -> TestResult {
    let h = harness().await?;
    let owner = h
        .key(h.tenant, &[ApiScope::RulesRead, ApiScope::RulesWrite], None)
        .await?;
    let (source, _) = h.writer("app").await?;
    let mut body = connector_rule(
        source,
        &json!({"where": {"field": "event.kind", "op": "starts_with", "value": "app."}}),
    );
    body["enabled"] = json!(false);
    let rule = h.rule(&owner, &body).await?;
    h.set_status(&owner, rule, "shadow").await?.ok()?;
    let path = format!("/rules/{rule}/edit");
    let mut form = form_of(&h.page(Method::GET, &path, None).await?.ok()?.text)?;
    form.set("name", "Edited after it was deleted");
    h.call(
        Some(&owner),
        Method::DELETE,
        &format!("/v1/rules/{rule}"),
        None,
    )
    .await?
    .ok()?;

    let refused = h.press(&path, &form, "save_shadow").await?;
    assert_eq!(refused.status, StatusCode::OK, "{}", refused.text);
    assert!(refused.text.contains(DELETED), "{}", refused.text);
    assert!(
        refused.text.contains("Edited after it was deleted"),
        "the draft is kept"
    );
    assert!(
        !refused.text.contains("<section id=\"shadow\""),
        "no shadow panel for a deleted rule"
    );
    assert_eq!(h.store.rule(h.tenant, rule).await?, None);
    // Reading the page, and every other button, still answer 404.
    let read = h.page(Method::GET, &path, None).await?;
    assert_eq!(read.status, StatusCode::NOT_FOUND);
    let checked = h.press(&path, &form, "validate").await?;
    assert_eq!(checked.status, StatusCode::NOT_FOUND);
    Ok(())
}

#[tokio::test]
async fn explain_reports_the_last_transition_naming_a_content_seen_again_after_a_retraction()
-> TestResult {
    let h = harness().await?;
    let owner = h
        .key(
            h.tenant,
            &[
                ApiScope::RulesRead,
                ApiScope::RulesWrite,
                ApiScope::AlertsRead,
            ],
            None,
        )
        .await?;
    let rule = h.rule(&owner, &trade_rule()).await?;
    // Fired on X under version 1, retracted, then reinstated on the same content, X's row,
    // under version 2.
    let x = trade(1, 900, Duration::from_secs(600))?;
    let alert = alert_id(h.tenant, rule, &x.fact_key);
    let transition =
        |n: u32, kind: TransitionKind, event: Option<EventId>| -> TestResult<BatchItem> {
            let n = NonZeroU32::new(n).ok_or("n")?;
            Ok(BatchItem::Transition(NewTransition {
                tenant: h.tenant,
                fact_revision: 0,
                content_hash: ContentHash::of_json(&event_v1(&x)?["payload"]),
                finality: x.finality,
                transition: AlertTransition {
                    alert_id: alert,
                    id: transition_id(alert, n),
                    n,
                    kind,
                    at: x.observed_at,
                    rule_id: rule,
                    rule_version: RuleVersion::new(2).ok_or("version")?,
                    severity: Severity::Warn,
                    facts: Map::new(),
                    corrects: None,
                },
                event,
                deliveries: Vec::new(),
            }))
        };
    h.commit(vec![public_row(&x)?, public_alert(h.tenant, rule, &x)?])
        .await?;
    h.commit(vec![transition(2, TransitionKind::Retracted, None)?])
        .await?;
    h.commit(vec![transition(3, TransitionKind::Updated, Some(x.id))?])
        .await?;
    h.replay.add(h.tenant, x.clone());
    h.replay.name(h.tenant, rule, x.id, x.fact_key.clone());
    h.replay.name_nth(
        h.tenant,
        rule,
        x.id,
        x.fact_key.clone(),
        NonZeroU32::new(3).ok_or("n")?,
    );

    let answer = h
        .call(
            Some(&owner),
            Method::GET,
            &format!("/v1/events/{}/explain?rule={rule}", x.id),
            None,
        )
        .await?
        .ok()?;
    let on_x = &answer.json["recorded"]["alert"];
    assert_eq!(on_x["rule_version"], 2, "{on_x}");
    assert_eq!(on_x["severity"], "warn", "{on_x}");
    assert_eq!(on_x["state"], "open", "{on_x}");
    let named: Vec<&Value> = on_x["transitions"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|transition| &transition["n"])
        .collect();
    assert_eq!(named, [&json!(1), &json!(3)], "{on_x}");
    Ok(())
}

// --- Fix round 6: a rule deleted under the write --------------------------------------------------

#[tokio::test]
async fn save_as_shadow_on_a_rule_deleted_under_its_write_keeps_the_draft() -> TestResult {
    let h = harness_on(Replay::Fake, Limits::default(), Front::Faults).await?;
    let owner = h
        .key(h.tenant, &[ApiScope::RulesRead, ApiScope::RulesWrite], None)
        .await?;
    let (source, _) = h.writer("app").await?;
    let mut body = connector_rule(
        source,
        &json!({"where": {"field": "event.kind", "op": "starts_with", "value": "app."}}),
    );
    body["enabled"] = json!(false);
    let rule = h.rule(&owner, &body).await?;
    h.set_status(&owner, rule, "shadow").await?.ok()?;
    let path = format!("/rules/{rule}/edit");
    let mut form = form_of(&h.page(Method::GET, &path, None).await?.ok()?.text)?;
    form.set("name", "Edited while it was deleted");

    // Both reads of the post find the rule; it is deleted just before the write.
    h.faults.delete_before_save_as.store(true, Ordering::SeqCst);
    let refused = h.press(&path, &form, "save_shadow").await?;
    assert_eq!(refused.status, StatusCode::OK, "{}", refused.text);
    assert!(
        !h.faults.delete_before_save_as.load(Ordering::SeqCst),
        "the write ran"
    );
    assert!(refused.text.contains(DELETED), "{}", refused.text);
    assert!(
        refused.text.contains("Edited while it was deleted"),
        "the draft is kept"
    );
    assert!(
        !refused.text.contains("<section id=\"shadow\""),
        "no shadow panel for a deleted rule"
    );
    assert_eq!(h.store.rule(h.tenant, rule).await?, None);
    Ok(())
}
