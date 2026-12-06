//! U00b3: every documented operation and every page is routed by the real router, never 404 or
//! 405. A route still answering 501 names the unit that builds it, and the tests print that set.

use std::error::Error;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::header::CONTENT_TYPE;
use axum::http::{Method, Request, StatusCode};
use polyzing_web::openapi::{self, Operation, SpecError};
use serde_json::Value;
use tower::ServiceExt;

use crate::support;

/// The page routes, which the OpenAPI document does not list, with their units.
const PAGES: &[(Method, &str, &str)] = &[
    (Method::GET, "/assets/{file}", "U11b"),
    (Method::GET, "/login", "U11a"),
    (Method::POST, "/login", "U11a"),
    (Method::POST, "/logout", "U11a"),
    (Method::GET, "/setup", "U11a"),
    (Method::POST, "/setup", "U11a"),
    (Method::GET, "/", "U20"),
    (Method::GET, "/alerts/{id}", "U20"),
    (Method::GET, "/inbox/stream", "U20"),
    (Method::GET, "/rules", "U21b"),
    (Method::GET, "/lists", "U21b"),
    (Method::GET, "/lists/{id}", "U21b"),
    (Method::GET, "/rules/new", "U21d"),
    (Method::GET, "/rules/{id}/edit", "U21d"),
    (Method::GET, "/destinations", "U22"),
    (Method::GET, "/destinations/new", "U22"),
    (Method::GET, "/destinations/{id}", "U22"),
    (Method::GET, "/mutes", "U22"),
    (Method::GET, "/connector", "U22"),
    (Method::GET, "/health", "U37"),
    (Method::GET, "/wallets/{wallet}", "U37"),
    (Method::GET, "/discord", "U17b"),
];

/// `template` with every `{param}` replaced by a sample segment.
fn concrete(template: &str) -> String {
    template
        .split('/')
        .map(|segment| {
            if segment.starts_with('{') && segment.ends_with('}') {
                "x1"
            } else {
                segment
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// What a helper failed on, outside the assertions.
type TestResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

/// Sends an empty request and returns the status, content type and JSON body (`Null` when the
/// body is not JSON).
async fn send(app: &Router, method: Method, path: &str) -> TestResult<(StatusCode, String, Value)> {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .body(Body::empty())?;
    let response = app.clone().oneshot(request).await?;
    let status = response.status();
    let content_type = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    // GET /v1/openapi.yaml serves the whole document, about 70 KB, so the cap sits well above it.
    let body = to_bytes(response.into_body(), 1024 * 1024).await?;
    let json = serde_json::from_slice(&body).unwrap_or(Value::Null);
    Ok((status, content_type, json))
}

/// Sends a request for `method template`, asserts it is routed (never 404 or 405) and, when it
/// answers 501, that the problem names `unit`. Returns whether it answered 501.
async fn probe(app: &Router, method: &Method, template: &str, unit: &str) -> TestResult<bool> {
    let path = concrete(template);
    let (status, content_type, body) = send(app, method.clone(), &path).await?;
    assert_ne!(status, StatusCode::NOT_FOUND, "{method} {path}");
    assert_ne!(status, StatusCode::METHOD_NOT_ALLOWED, "{method} {path}");
    if status != StatusCode::NOT_IMPLEMENTED {
        return Ok(false);
    }
    assert_eq!(content_type, "application/problem+json", "{method} {path}");
    assert_eq!(body["unit"], unit, "{method} {path}");
    assert_eq!(body["status"], 501, "{method} {path}");
    assert_eq!(body["type"], "about:blank", "{method} {path}");
    assert_eq!(body["title"], "Not Implemented", "{method} {path}");
    let detail = body["detail"].as_str().unwrap_or_default();
    assert!(detail.contains(unit), "{method} {path}: {detail}");
    Ok(true)
}

fn documented() -> Result<Vec<Operation<'static>>, SpecError> {
    openapi::operations(openapi::SPEC)
}

/// The operations the document declares, counted from its `x-polyzing-unit` lines under `paths`
/// independently of the reader.
fn declared_operations() -> usize {
    openapi::SPEC
        .lines()
        .skip_while(|line| *line != "paths:")
        .skip(1)
        .take_while(|line| line.is_empty() || line.starts_with(' '))
        .filter(|line| line.starts_with("      x-polyzing-unit: "))
        .count()
}

#[tokio::test]
async fn every_documented_operation_is_routed() {
    let app = support::router().unwrap();
    let operations = documented().unwrap();
    assert!(!operations.is_empty());
    assert_eq!(operations.len(), declared_operations());
    let mut unbuilt = Vec::new();
    for operation in &operations {
        let not_implemented = probe(&app, &operation.method, operation.path, operation.unit)
            .await
            .unwrap();
        if not_implemented {
            unbuilt.push(format!(
                "{} {} ({}, milestone {})",
                operation.method, operation.path, operation.unit, operation.milestone
            ));
        }
    }
    println!(
        "{} of {} operations answer 501:",
        unbuilt.len(),
        operations.len()
    );
    for line in &unbuilt {
        println!("  {line}");
    }
}

#[tokio::test]
async fn every_page_is_routed() {
    let app = support::router().unwrap();
    let mut unbuilt = Vec::new();
    for (method, template, unit) in PAGES {
        if probe(&app, method, template, unit).await.unwrap() {
            unbuilt.push(format!("{method} {template} ({unit})"));
        }
    }
    println!("{} of {} pages answer 501:", unbuilt.len(), PAGES.len());
    for line in &unbuilt {
        println!("  {line}");
    }
}

#[tokio::test]
async fn routes_outside_the_documents_are_still_404_and_405() {
    let app = support::router().unwrap();
    for path in ["/nope", "/v1", "/v1/nope", "/v1/alerts/x1/nope", "/assets"] {
        let (status, _, _) = send(&app, Method::GET, path).await.unwrap();
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
    }
    for (method, path) in [
        (Method::DELETE, "/v1/events"),
        (Method::PUT, "/v1/alerts/x1"),
        (Method::POST, "/healthz"),
        (Method::PATCH, "/v1/rules"),
        (Method::DELETE, "/"),
        (Method::POST, "/v1/openapi/examples/ping.json"),
    ] {
        let (status, _, _) = send(&app, method.clone(), path).await.unwrap();
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{method} {path}");
    }
}

#[test]
fn documented_operations_are_milestone_1_or_2_api_paths_with_known_units() {
    let milestone_1 = ["U11b", "U14", "U16", "U18", "U21a", "U21c", "U23"];
    let milestone_2 = ["U17b", "U19b", "U37", "U48"];
    let operations = documented().unwrap();
    for operation in &operations {
        let units = match operation.milestone {
            1 => &milestone_1[..],
            2 => &milestone_2[..],
            _ => &[][..],
        };
        assert!(units.contains(&operation.unit), "{operation:?}");
        let ops_path = ["/healthz", "/readyz", "/metrics"].contains(&operation.path);
        assert!(
            ops_path || operation.path.starts_with("/v1/"),
            "{operation:?}"
        );
    }
    let pages_documented = PAGES.iter().filter(|(method, template, _)| {
        operations
            .iter()
            .any(|op| op.method == method && op.path == *template)
    });
    assert_eq!(pages_documented.count(), 0);
}
