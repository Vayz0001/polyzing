//! U11b: security headers, assets, problem bodies, the base layout, the body limits, `/healthz`,
//! `/readyz`, `/metrics` and the OpenAPI files.

use std::error::Error;
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use askama::Template;
use axum::Router;
use axum::body::{Body, Bytes, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, REFERRER_POLICY, RETRY_AFTER,
    STRICT_TRANSPORT_SECURITY, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::routing::post;
use polyzing_core::clock::UtcMillis;
use polyzing_core::crypto::SessionToken;
use polyzing_core::entitlements::{LimitExceeded, LimitKind};
use polyzing_core::seams::{
    HealthView, PartHealth, PartState, SourceHealth, SourcePart, stop_signal,
};
use polyzing_web::assets::ASSETS;
use polyzing_web::ctx::{AppCtx, StorageStatus, StorageView, WebSettings, WriterState};
use polyzing_web::headers::CSP;
use polyzing_web::problem::{FieldError, Problem, ProblemType, about_blank};
use polyzing_web::server::{API_BODY_LIMIT, FORM_BODY_LIMIT, app, serve, with_layers};
use serde_json::Value;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;
use url::Url;

use crate::support::{self, NullStore};

/// The exact Content-Security-Policy every response carries (A §9).
const EXPECTED_CSP: &str = "default-src 'self'; base-uri 'none'; form-action 'self'; \
                            frame-ancestors 'none'; object-src 'none'";

/// The footer every page shows.
const NOT_AFFILIATED: &str = "PolyZing is an independent open-source project, not affiliated with or endorsed by Polymarket.";

/// The crate's root, where templates/, assets/ and the repository's docs/ are found.
fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn ctx() -> TestResult<AppCtx<NullStore>> {
    Ok(support::app_ctx()?)
}

fn web() -> TestResult<Router> {
    Ok(app(ctx()?))
}

/// An answer, read whole.
struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

impl Answer {
    fn json(&self) -> serde_json::Result<Value> {
        serde_json::from_slice(&self.body)
    }

    /// The header's value; None when it is missing or not visible ASCII.
    fn header(&self, name: impl axum::http::header::AsHeaderName) -> Option<&str> {
        self.headers.get(name).and_then(|value| value.to_str().ok())
    }

    /// The body as text; empty when it is not UTF-8.
    fn text(&self) -> &str {
        std::str::from_utf8(&self.body).unwrap_or_default()
    }
}

/// What a helper failed on, outside the assertions.
type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

async fn send(app: &Router, request: Request<Body>) -> TestResult<Answer> {
    let response = app.clone().oneshot(request).await?;
    let status = response.status();
    let headers = response.headers().clone();
    let body = to_bytes(response.into_body(), 4 * 1024 * 1024).await?;
    Ok(Answer {
        status,
        headers,
        body,
    })
}

fn get(path: &str) -> TestResult<Request<Body>> {
    Ok(Request::get(path).body(Body::empty())?)
}

/// `request` as if it came over a connection from `peer`.
fn from(peer: &str, mut request: Request<Body>) -> TestResult<Request<Body>> {
    let address: SocketAddr = peer.parse()?;
    request.extensions_mut().insert(ConnectInfo(address));
    Ok(request)
}

/// Asserts `answer` is a problem of `problem_type` with `status`, and returns its body.
fn assert_problem(answer: &Answer, status: StatusCode, problem_type: &str) -> TestResult<Value> {
    assert_eq!(answer.status, status);
    assert_eq!(
        answer.header(CONTENT_TYPE),
        Some("application/problem+json")
    );
    let body = answer.json()?;
    assert_eq!(body["type"], problem_type);
    assert_eq!(body["status"], status.as_u16());
    assert!(
        body["title"]
            .as_str()
            .is_some_and(|title| !title.is_empty())
    );
    Ok(body)
}

// --- Security headers ----------------------------------------------------------------------------

fn assert_security_headers(answer: &Answer, path: &str) {
    assert_eq!(
        answer.header(CONTENT_SECURITY_POLICY),
        Some(EXPECTED_CSP),
        "{path}"
    );
    assert_eq!(
        answer.header(X_CONTENT_TYPE_OPTIONS),
        Some("nosniff"),
        "{path}"
    );
    assert_eq!(
        answer.header(REFERRER_POLICY),
        Some("no-referrer"),
        "{path}"
    );
}

#[tokio::test]
async fn every_answer_carries_the_security_headers() -> TestResult {
    let app = web()?;
    let htmx = ASSETS[0].url();
    for (method, path, status) in [
        (Method::GET, "/healthz", StatusCode::OK),
        (Method::GET, htmx.as_str(), StatusCode::OK),
        (Method::GET, "/nope", StatusCode::NOT_FOUND),
        (Method::POST, "/healthz", StatusCode::METHOD_NOT_ALLOWED),
        // The 501 example must be an endpoint that is still unbuilt.
        (
            Method::POST,
            "/v1/rules/dry-run",
            StatusCode::NOT_IMPLEMENTED,
        ),
        (Method::GET, "/readyz", StatusCode::SERVICE_UNAVAILABLE),
    ] {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .body(Body::empty())
            .unwrap();
        let answer = send(&app, request).await?;
        assert_eq!(answer.status, status, "{path}");
        assert_security_headers(&answer, path);
        assert_eq!(answer.header(STRICT_TRANSPORT_SECURITY), None, "{path}");
    }
    Ok(())
}

#[test]
fn the_policy_allows_no_inline_script_and_no_framing() -> TestResult {
    assert_eq!(CSP, EXPECTED_CSP);
    assert!(!CSP.contains("unsafe"));
    Ok(())
}

fn app_at(public_url: Option<&str>) -> TestResult<Router> {
    let mut ctx = ctx()?;
    ctx.settings = Arc::new(WebSettings {
        public_url: public_url.map(Url::parse).transpose()?,
        setup_token_path: PathBuf::from("setup-token"),
    });
    Ok(app(ctx))
}

#[tokio::test]
async fn hsts_is_sent_only_when_the_public_url_is_https() -> TestResult {
    let https = send(
        &app_at(Some("https://alerts.example.com/"))?,
        get("/healthz")?,
    )
    .await?;
    assert_eq!(
        https.header(STRICT_TRANSPORT_SECURITY),
        Some("max-age=31536000")
    );
    assert_security_headers(&https, "/healthz");
    let not_found = send(&app_at(Some("https://alerts.example.com/"))?, get("/nope")?).await?;
    assert_eq!(
        not_found.header(STRICT_TRANSPORT_SECURITY),
        Some("max-age=31536000")
    );
    for url in [Some("http://192.0.2.7:18080/"), None] {
        let answer = send(&app_at(url)?, get("/healthz")?).await?;
        assert_eq!(answer.header(STRICT_TRANSPORT_SECURITY), None, "{url:?}");
    }
    Ok(())
}

// --- Assets ---------------------------------------------------------------------------------------

/// The sha256 of `bytes`, computed by the system's sha256sum, independently of the crate.
fn sha256_hex(bytes: &[u8]) -> TestResult<String> {
    let mut child = Command::new("sha256sum")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut stdin = child.stdin.take().ok_or("sha256sum has no stdin")?;
    stdin.write_all(bytes)?;
    drop(stdin);
    let output = child.wait_with_output()?;
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout)?;
    let hex = text
        .split_whitespace()
        .next()
        .ok_or("sha256sum printed nothing")?;
    Ok(hex.to_owned())
}

#[test]
fn asset_names_carry_the_sha256_of_their_bytes() -> TestResult {
    assert_eq!(ASSETS.len(), 3);
    for asset in &ASSETS {
        let sha256 = sha256_hex(asset.body)?;
        assert_eq!(asset.sha256, sha256, "{}", asset.name);
        let mut parts = asset.name.rsplitn(3, '.');
        let extension = parts.next().unwrap();
        assert_eq!(parts.next(), Some(&sha256[..16]), "{}", asset.name);
        assert!(["js", "css"].contains(&extension), "{}", asset.name);
        assert_eq!(asset.url(), format!("/assets/{}", asset.name));
    }
    Ok(())
}

#[test]
fn vendored_assets_match_sources_md_and_the_files_on_disk() -> TestResult {
    let sources = std::fs::read_to_string(crate_dir().join("assets/SOURCES.md")).unwrap();
    for (asset, file) in [
        (&ASSETS[0], "htmx-2.0.11.js"),
        (&ASSETS[1], "htmx-ext-sse-2.2.4.js"),
    ] {
        let row = sources
            .lines()
            .find(|line| line.starts_with(&format!("| `{file}`")))
            .unwrap();
        assert!(row.contains(&format!("`{}`", asset.sha256)), "{row}");
        let on_disk = std::fs::read(crate_dir().join("assets").join(file)).unwrap();
        assert_eq!(on_disk, asset.body, "{file}");
    }
    Ok(())
}

#[tokio::test]
async fn assets_are_served_with_their_type_and_a_long_immutable_cache() -> TestResult {
    let app = web()?;
    for asset in &ASSETS {
        let answer = send(&app, get(&asset.url())?).await?;
        assert_eq!(answer.status, StatusCode::OK, "{}", asset.name);
        assert_eq!(answer.body.as_ref(), asset.body, "{}", asset.name);
        assert_eq!(answer.header(CONTENT_TYPE), Some(asset.content_type));
        assert_eq!(
            answer.header(CACHE_CONTROL),
            Some("public, max-age=31536000, immutable")
        );
    }
    let types: Vec<_> = ASSETS.iter().map(|asset| asset.content_type).collect();
    assert_eq!(
        types,
        [
            "text/javascript; charset=utf-8",
            "text/javascript; charset=utf-8",
            "text/css; charset=utf-8"
        ]
    );
    let head = Request::head(ASSETS[2].url()).body(Body::empty()).unwrap();
    let answer = send(&app, head).await?;
    assert_eq!(answer.status, StatusCode::OK);
    assert!(answer.body.is_empty());
    Ok(())
}

#[tokio::test]
async fn unknown_asset_names_are_not_found_and_malformed_ones_are_refused() -> TestResult {
    let app = web()?;
    let stale = "/assets/htmx-2.0.11.0000000000000000.js";
    let answer = send(&app, get(stale)?).await?;
    assert_eq!(answer.status, StatusCode::NOT_FOUND);
    assert_eq!(answer.header(CACHE_CONTROL), None);
    assert_problem(&answer, StatusCode::NOT_FOUND, "about:blank")?;
    for path in [
        "/assets/x1",
        "/assets/htmx-2.0.11.js",
        "/assets/app.BCE5292285E428B1.css",
        "/assets/app.bce5292285e428b1.html",
        "/assets/..%2F..%2FCargo.toml",
        "/assets/.bce5292285e428b1.css",
    ] {
        let answer = send(&app, get(path)?).await?;
        assert_problem(&answer, StatusCode::BAD_REQUEST, "about:blank")?;
    }
    Ok(())
}

// --- Base layout ----------------------------------------------------------------------------------

#[derive(Template)]
#[template(path = "base.html")]
struct Base;

#[derive(Template)]
#[template(
    source = "{% extends \"base.html\" %}{% block title %}{{ title }}{% endblock %}\
              {% block content %}<p>{{ text }}</p>{% endblock %}",
    ext = "html"
)]
struct Page<'a> {
    title: &'a str,
    text: &'a str,
}

#[test]
fn the_base_layout_loads_every_asset_and_shows_nav_and_footer() -> TestResult {
    let html = Base.render().unwrap();
    for asset in &ASSETS {
        assert!(
            html.contains(&format!("\"{}\"", asset.url())),
            "{}",
            asset.name
        );
    }
    assert!(html.contains(NOT_AFFILIATED));
    for link in [
        "/rules",
        "/lists",
        "/mutes",
        "/destinations",
        "/connector",
        "/health",
    ] {
        assert!(html.contains(&format!("href=\"{link}\"")), "{link}");
    }
    assert!(html.contains("<title>PolyZing</title>"));
    Ok(())
}

#[test]
fn the_base_layout_has_nothing_the_policy_would_block() -> TestResult {
    let html = Base.render().unwrap();
    let lower = html.to_ascii_lowercase();
    assert_eq!(
        lower.matches("<script").count(),
        lower.matches("<script src=\"/assets/").count()
    );
    assert!(!lower.contains("<style"));
    assert!(!lower.contains(" style="));
    assert!(!lower.contains(" on"), "no inline event handlers");
    assert!(!lower.contains("javascript:"));
    assert!(html.contains("\"allowEval\":false"));
    assert!(html.contains("\"includeIndicatorStyles\":false"));
    Ok(())
}

#[test]
fn pages_extending_the_base_escape_market_text() -> TestResult {
    let page = Page {
        title: "Will <b>X</b> win?",
        text: "<script>alert(1)</script> & \"quotes\"",
    };
    let html = page.render().unwrap();
    assert!(
        html.contains("<title>Will &#60;b&#62;X&#60;/b&#62; win?</title>"),
        "{html}"
    );
    assert!(!html.contains("<script>alert"));
    assert!(html.contains("&#60;script&#62;alert(1)&#60;/script&#62; &#38; &#34;quotes&#34;"));
    assert!(html.contains(NOT_AFFILIATED));
    Ok(())
}

#[test]
fn no_template_turns_off_escaping() -> TestResult {
    for entry in std::fs::read_dir(crate_dir().join("templates")).unwrap() {
        let path = entry.unwrap().path();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("|safe"), "{}", path.display());
    }
    Ok(())
}

// --- Problems -------------------------------------------------------------------------------------

#[test]
fn every_problem_type_has_its_status_and_a_distinct_uri() -> TestResult {
    let expected = [
        (ProblemType::Unauthenticated, "/unauthenticated", 401),
        (ProblemType::ForbiddenScope, "/forbidden-scope", 403),
        (ProblemType::LimitExceeded, "/limit-exceeded", 403),
        (ProblemType::TenantSuspended, "/tenant-suspended", 403),
        (ProblemType::Validation, "/validation", 422),
        (ProblemType::Conflict, "/conflict", 409),
        (ProblemType::PayloadTooLarge, "/payload-too-large", 413),
        (ProblemType::RateLimited, "/rate-limited", 429),
        (ProblemType::Unavailable, "/unavailable", 503),
    ];
    assert_eq!(ProblemType::ALL.len(), expected.len());
    for ((problem_type, uri, status), listed) in expected.into_iter().zip(ProblemType::ALL) {
        assert_eq!(problem_type, listed);
        assert_eq!(problem_type.uri(), uri);
        assert_eq!(problem_type.status().as_u16(), status);
        assert!(!problem_type.title().is_empty());
    }
    Ok(())
}

async fn render(problem: Problem, detail: Option<&str>) -> TestResult<Answer> {
    let response = problem.response(detail);
    let status = response.status();
    let headers = response.headers().clone();
    let body = to_bytes(response.into_body(), 64 * 1024).await?;
    Ok(Answer {
        status,
        headers,
        body,
    })
}

#[tokio::test]
async fn problem_bodies_follow_rfc_9457() -> TestResult {
    let simple = [
        (Problem::Unauthenticated, ProblemType::Unauthenticated),
        (Problem::ForbiddenScope, ProblemType::ForbiddenScope),
        (Problem::TenantSuspended, ProblemType::TenantSuspended),
        (Problem::Conflict, ProblemType::Conflict),
        (Problem::PayloadTooLarge, ProblemType::PayloadTooLarge),
    ];
    for (problem, problem_type) in simple {
        assert_eq!(problem.problem_type(), problem_type);
        let answer = render(problem, None).await?;
        let body = assert_problem(&answer, problem_type.status(), problem_type.uri())?;
        assert_eq!(body["title"], problem_type.title());
        let members: Vec<_> = body.as_object().unwrap().keys().cloned().collect();
        assert_eq!(members, ["status", "title", "type"]);
    }
    let answer = render(
        Problem::Conflict,
        Some("dedup_key \"a\" was used for other content"),
    )
    .await?;
    let body = assert_problem(&answer, StatusCode::CONFLICT, "/conflict")?;
    assert_eq!(body["detail"], "dedup_key \"a\" was used for other content");
    Ok(())
}

#[tokio::test]
async fn limit_exceeded_names_the_kind_and_the_max() -> TestResult {
    let cases = [
        (LimitKind::Rules, "rules", 50),
        (LimitKind::AnyRules, "any_rules", 200),
        (LimitKind::InstanceCapacity, "instance_capacity", 0),
        (
            LimitKind::DetectorsPerToken,
            "detectors_per_token",
            u32::MAX,
        ),
    ];
    for (kind, name, max) in cases {
        let answer = render(Problem::LimitExceeded(LimitExceeded { kind, max }), None).await?;
        let body = assert_problem(&answer, StatusCode::FORBIDDEN, "/limit-exceeded")?;
        assert_eq!(body["kind"], name);
        assert_eq!(body["max"], max);
    }
    Ok(())
}

#[tokio::test]
async fn validation_lists_a_pointer_per_error() -> TestResult {
    let errors = vec![
        FieldError {
            pointer: "/events/0/kind".to_owned(),
            detail: "required".to_owned(),
        },
        FieldError {
            pointer: String::new(),
            detail: "not an object".to_owned(),
        },
    ];
    let answer = render(Problem::Validation(errors), Some("2 errors")).await?;
    let body = assert_problem(&answer, StatusCode::UNPROCESSABLE_ENTITY, "/validation")?;
    assert_eq!(
        body["errors"],
        serde_json::json!([
            {"pointer": "/events/0/kind", "detail": "required"},
            {"pointer": "", "detail": "not an object"},
        ])
    );
    assert_eq!(body["detail"], "2 errors");
    let empty = render(Problem::Validation(Vec::new()), None).await?;
    assert_eq!(
        assert_problem(&empty, StatusCode::UNPROCESSABLE_ENTITY, "/validation")?["errors"],
        serde_json::json!([])
    );
    Ok(())
}

#[tokio::test]
async fn retry_after_is_whole_seconds_rounded_up_and_at_least_one() -> TestResult {
    for (wait, seconds) in [
        (Duration::ZERO, "1"),
        (Duration::from_millis(1), "1"),
        (Duration::from_secs(1), "1"),
        (Duration::from_millis(1_500), "2"),
        (Duration::from_secs(60), "60"),
        (Duration::MAX, &u64::MAX.to_string()),
    ] {
        let answer = render(Problem::RateLimited { retry_after: wait }, None).await?;
        assert_problem(&answer, StatusCode::TOO_MANY_REQUESTS, "/rate-limited")?;
        assert_eq!(answer.header(RETRY_AFTER), Some(seconds), "{wait:?}");
    }
    let full = render(
        Problem::Unavailable {
            retry_after: Some(Duration::from_secs(5)),
        },
        None,
    )
    .await?;
    assert_problem(&full, StatusCode::SERVICE_UNAVAILABLE, "/unavailable")?;
    assert_eq!(full.header(RETRY_AFTER), Some("5"));
    let stopped = render(Problem::Unavailable { retry_after: None }, None).await?;
    assert_eq!(stopped.header(RETRY_AFTER), None);
    Ok(())
}

#[tokio::test]
async fn about_blank_takes_its_title_from_the_status() -> TestResult {
    let response = about_blank(StatusCode::NOT_FOUND, Some("no such file"));
    let answer = Answer {
        status: response.status(),
        headers: response.headers().clone(),
        body: to_bytes(response.into_body(), 1024).await.unwrap(),
    };
    let body = assert_problem(&answer, StatusCode::NOT_FOUND, "about:blank")?;
    assert_eq!(body["title"], "Not Found");
    assert_eq!(body["detail"], "no such file");
    Ok(())
}

// --- /healthz and /readyz -------------------------------------------------------------------------

#[tokio::test]
async fn healthz_answers_while_the_process_is_alive() -> TestResult {
    let answer = send(&web()?, get("/healthz")?).await?;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.text(), "ok\n");
    assert_eq!(
        answer.header(CONTENT_TYPE),
        Some("text/plain; charset=utf-8")
    );
    Ok(())
}

struct Storage(WriterState);

impl StorageView for Storage {
    fn status(&self) -> StorageStatus {
        StorageStatus {
            writer: self.0,
            database_bytes: Some(4096),
            last_backup: None,
        }
    }
}

struct Sources(Vec<PartState>);

impl HealthView for Sources {
    fn source_health(&self) -> SourceHealth {
        let parts = self
            .0
            .iter()
            .zip(SourcePart::ALL)
            .map(|(&state, part)| PartHealth {
                part,
                state,
                since: UtcMillis::from_millis(1_700_000_000_000),
                lag: None,
                last_error: None,
                measurements: Vec::new(),
            })
            .collect();
        SourceHealth::Running(parts)
    }
}

fn app_with(writer: WriterState, sources: Option<Vec<PartState>>) -> TestResult<Router> {
    let mut ctx = ctx()?;
    ctx.storage = Arc::new(Storage(writer));
    if let Some(states) = sources {
        ctx.health = Arc::new(Sources(states));
    }
    Ok(app(ctx))
}

#[tokio::test]
async fn readyz_needs_an_accepting_writer() -> TestResult {
    for (writer, ready) in [
        (WriterState::Accepting, true),
        (WriterState::Degraded, true),
        (WriterState::Full, false),
        (WriterState::Stopped, false),
    ] {
        let answer = send(&app_with(writer, None)?, get("/readyz")?).await?;
        if ready {
            assert_eq!(answer.status, StatusCode::OK, "{writer:?}");
            assert_eq!(answer.text(), "ready\n");
        } else {
            let body = assert_problem(&answer, StatusCode::SERVICE_UNAVAILABLE, "/unavailable")?;
            assert!(
                body["detail"].as_str().unwrap().contains("writer"),
                "{body}"
            );
            assert_eq!(answer.header(CACHE_CONTROL), Some("no-store"));
        }
    }
    Ok(())
}

#[tokio::test]
async fn readyz_needs_every_needed_source_part_serving() -> TestResult {
    let ready = [
        vec![],
        vec![
            PartState::Off,
            PartState::Idle,
            PartState::Healthy,
            PartState::Degraded,
        ],
    ];
    for states in ready {
        let answer = send(
            &app_with(WriterState::Accepting, Some(states.clone()))?,
            get("/readyz")?,
        )
        .await?;
        assert_eq!(answer.status, StatusCode::OK, "{states:?}");
    }
    for bad in [PartState::Starting, PartState::Stale, PartState::Down] {
        let states = vec![PartState::Healthy, bad];
        let answer = send(
            &app_with(WriterState::Accepting, Some(states))?,
            get("/readyz")?,
        )
        .await?;
        let body = assert_problem(&answer, StatusCode::SERVICE_UNAVAILABLE, "/unavailable")?;
        assert!(
            body["detail"].as_str().unwrap().contains("source"),
            "{body}"
        );
    }
    let both = send(
        &app_with(WriterState::Stopped, Some(vec![PartState::Down]))?,
        get("/readyz")?,
    )
    .await?;
    let detail =
        assert_problem(&both, StatusCode::SERVICE_UNAVAILABLE, "/unavailable")?["detail"].clone();
    let detail = detail.as_str().unwrap();
    assert!(
        detail.contains("writer") && detail.contains("source"),
        "{detail}"
    );
    Ok(())
}

// --- /metrics -------------------------------------------------------------------------------------

#[tokio::test]
async fn metrics_are_served_to_loopback_clients() -> TestResult {
    let app = web()?;
    for peer in [
        "127.0.0.1:50000",
        "127.9.9.9:1",
        "[::1]:50000",
        "[::ffff:127.0.0.1]:50000",
    ] {
        let answer = send(&app, from(peer, get("/metrics")?)?).await?;
        assert_eq!(answer.status, StatusCode::OK, "{peer}");
        assert_eq!(
            answer.header(CONTENT_TYPE),
            Some("text/plain; version=0.0.4; charset=utf-8")
        );
        assert_eq!(answer.header(CACHE_CONTROL), Some("no-store"));
    }
    Ok(())
}

#[tokio::test]
async fn metrics_are_denied_to_other_clients_without_a_session() -> TestResult {
    let app = web()?;
    let token = SessionToken::generate().unwrap();
    let malformed = [
        "__Host-pz_session=nope".to_owned(),
        "pz_session=".to_owned() + token.expose_secret(),
        format!("__Host-pz_session={}x", token.expose_secret()),
    ];
    let mut requests = vec![
        ("no connection info", get("/metrics")?),
        ("remote v4", from("192.0.2.1:443", get("/metrics")?)?),
        ("remote v6", from("[2001:db8::1]:443", get("/metrics")?)?),
        ("unspecified", from("0.0.0.0:1", get("/metrics")?)?),
    ];
    for (name, value) in [
        ("x-forwarded-for", "198.51.100.4"),
        ("forwarded", "for=198.51.100.4"),
        ("x-real-ip", "198.51.100.4"),
    ] {
        let mut request = from("127.0.0.1:50000", get("/metrics")?)?;
        request.headers_mut().insert(name, value.parse().unwrap());
        requests.push(("proxied through loopback", request));
    }
    for cookie in &malformed {
        let mut request = from("192.0.2.1:443", get("/metrics")?)?;
        request
            .headers_mut()
            .insert(COOKIE, cookie.parse().unwrap());
        requests.push(("malformed session", request));
    }
    for (case, request) in requests {
        let answer = send(&app, request).await?;
        assert_problem(&answer, StatusCode::UNAUTHORIZED, "/unauthenticated")?;
        assert!(!answer.text().contains("# TYPE"), "{case}");
    }
    Ok(())
}

#[tokio::test]
async fn a_session_that_cannot_be_checked_is_an_error_not_a_denial() -> TestResult {
    let token = SessionToken::generate().unwrap();
    let mut request = from("192.0.2.1:443", get("/metrics")?)?;
    let cookie = format!("theme=dark; __Host-pz_session={}", token.expose_secret());
    request
        .headers_mut()
        .insert(COOKIE, cookie.parse().unwrap());
    let answer = send(&web()?, request).await?;
    assert_problem(&answer, StatusCode::SERVICE_UNAVAILABLE, "/unavailable")?;
    Ok(())
}

// --- OpenAPI --------------------------------------------------------------------------------------

/// Every file under `dir`, as paths relative to `root`.
fn files_under(root: &Path, dir: &Path, found: &mut Vec<String>) -> TestResult {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            files_under(root, &path, found)?;
        } else {
            let relative = path.strip_prefix(root)?;
            found.push(
                relative
                    .to_str()
                    .ok_or("a path that is not UTF-8")?
                    .to_owned(),
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn the_openapi_document_and_every_file_it_refers_to_are_served() -> TestResult {
    let app = web()?;
    let answer = send(&app, get("/v1/openapi.yaml")?).await?;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.text(), polyzing_web::openapi::SPEC);
    assert_eq!(answer.header(CONTENT_TYPE), Some("application/yaml"));
    assert_eq!(answer.header(CACHE_CONTROL), Some("no-cache"));

    let root = crate_dir().join("../../docs/openapi");
    let mut files = Vec::new();
    files_under(&root, &root, &mut files)?;
    assert!(files.len() > 2);
    for file in &files {
        let answer = send(&app, get(&format!("/v1/openapi/{file}"))?).await?;
        assert_eq!(answer.status, StatusCode::OK, "{file}");
        assert_eq!(
            answer.body,
            std::fs::read(root.join(file)).unwrap(),
            "{file}"
        );
        assert_eq!(
            answer.header(CONTENT_TYPE),
            Some("application/json"),
            "{file}"
        );
    }

    let spec = polyzing_web::openapi::SPEC;
    let mut referred = 0;
    for (at, _) in spec.match_indices("openapi/") {
        let rest = &spec[at..];
        let end = rest
            .find(|c: char| c.is_whitespace() || ['\'', '"', '#', ','].contains(&c))
            .unwrap_or(rest.len());
        let reference = &rest[..end];
        if !reference.ends_with(".json") {
            continue;
        }
        referred += 1;
        let answer = send(&app, get(&format!("/v1/{reference}"))?).await?;
        assert_eq!(answer.status, StatusCode::OK, "{reference}");
    }
    assert!(referred > 2);
    Ok(())
}

#[tokio::test]
async fn unknown_openapi_files_are_not_found_and_malformed_names_refused() -> TestResult {
    let app = web()?;
    for path in ["/v1/openapi/examples/nope.json", "/v1/openapi/nope.json"] {
        let answer = send(&app, get(path)?).await?;
        assert_problem(&answer, StatusCode::NOT_FOUND, "about:blank")?;
    }
    for path in [
        "/v1/openapi/x1",
        "/v1/openapi/../openapi.yaml",
        "/v1/openapi/examples/..%2F..%2FCargo.toml",
        "/v1/openapi/examples//ping.json",
        "/v1/openapi/Examples/ping.json",
    ] {
        let answer = send(&app, get(path)?).await?;
        assert_ne!(answer.status, StatusCode::OK, "{path}");
        assert_ne!(answer.status, StatusCode::NOT_FOUND, "{path}");
    }
    Ok(())
}

// --- Body limits ----------------------------------------------------------------------------------

fn echo() -> TestResult<Router> {
    let routes = Router::new()
        .route(
            "/v1/echo",
            post(|body: Bytes| async move { body.len().to_string() }),
        )
        .route(
            "/form",
            post(|body: Bytes| async move { body.len().to_string() }),
        );
    let settings = WebSettings {
        public_url: None,
        setup_token_path: PathBuf::from("setup-token"),
    };
    Ok(with_layers(routes, &settings))
}

fn post_bytes(path: &str, len: usize) -> TestResult<Request<Body>> {
    Ok(Request::post(path).body(Body::from(vec![b'a'; len]))?)
}

#[tokio::test]
async fn api_bodies_are_capped_at_256_kib_and_forms_at_64_kib() -> TestResult {
    assert_eq!(API_BODY_LIMIT, 256 * 1024);
    assert_eq!(FORM_BODY_LIMIT, 64 * 1024);
    let app = echo()?;
    for (path, limit) in [("/v1/echo", API_BODY_LIMIT), ("/form", FORM_BODY_LIMIT)] {
        for len in [0, limit] {
            let answer = send(&app, post_bytes(path, len)?).await?;
            assert_eq!(answer.status, StatusCode::OK, "{path} {len}");
            assert_eq!(answer.text(), len.to_string());
        }
        let answer = send(&app, post_bytes(path, limit + 1)?).await?;
        assert_eq!(answer.status, StatusCode::PAYLOAD_TOO_LARGE, "{path}");
        assert_security_headers(&answer, path);
    }
    Ok(())
}

// --- Serving --------------------------------------------------------------------------------------

/// Sends one HTTP/1.1 request over `stream` and reads the whole answer.
async fn raw_get(address: SocketAddr, path: &str) -> TestResult<String> {
    let mut stream = TcpStream::connect(address).await?;
    let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await?;
    Ok(answer)
}

#[tokio::test]
async fn serve_answers_over_tcp_with_the_peer_address_and_stops_on_the_signal() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (trigger, stop) = stop_signal();
    let server = tokio::spawn(serve(listener, web()?, stop));

    let health = raw_get(address, "/healthz").await?;
    assert!(health.starts_with("HTTP/1.1 200 OK\r\n"), "{health}");
    assert!(
        health.contains(&format!("content-security-policy: {EXPECTED_CSP}\r\n")),
        "{health}"
    );
    let metrics = raw_get(address, "/metrics").await?;
    assert!(metrics.starts_with("HTTP/1.1 200 OK\r\n"), "{metrics}");

    trigger.stop();
    let finished = tokio::time::timeout(Duration::from_secs(10), server).await;
    finished.unwrap().unwrap().unwrap();
    Ok(())
}

#[tokio::test]
async fn serve_stops_when_the_trigger_is_dropped() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (trigger, stop) = stop_signal();
    drop(trigger);
    let finished =
        tokio::time::timeout(Duration::from_secs(10), serve(listener, web()?, stop)).await;
    finished.unwrap().unwrap();
    Ok(())
}
