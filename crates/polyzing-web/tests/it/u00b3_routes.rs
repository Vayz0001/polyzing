//! U00b3: every route of the real router answers, never 404 or 405: each documented operation
//! and each page answers 501 naming the unit that builds it until that unit fills its module.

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
    let body = to_bytes(response.into_body(), 64 * 1024).await?;
    let json = serde_json::from_slice(&body).unwrap_or(Value::Null);
    Ok((status, content_type, json))
}

/// Asserts the 501 problem of `unit` for `method path`.
async fn assert_not_implemented(
    app: &Router,
    method: &Method,
    template: &str,
    unit: &str,
) -> TestResult<()> {
    let path = concrete(template);
    let (status, content_type, body) = send(app, method.clone(), &path).await?;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{method} {path}");
    assert_eq!(content_type, "application/problem+json", "{method} {path}");
    assert_eq!(body["unit"], unit, "{method} {path}");
    assert_eq!(body["status"], 501, "{method} {path}");
    assert_eq!(body["type"], "about:blank", "{method} {path}");
    assert_eq!(body["title"], "Not Implemented", "{method} {path}");
    let detail = body["detail"].as_str().unwrap_or_default();
    assert!(detail.contains(unit), "{method} {path}: {detail}");
    Ok(())
}

fn documented() -> Result<Vec<Operation<'static>>, SpecError> {
    openapi::operations(openapi::SPEC)
}

#[tokio::test]
async fn every_documented_operation_answers_501_naming_its_unit() {
    let app = support::router().unwrap();
    let operations = documented().unwrap();
    assert_eq!(operations.len(), 62);
    for operation in &operations {
        assert_not_implemented(&app, &operation.method, operation.path, operation.unit)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn every_page_answers_501_naming_its_unit() {
    let app = support::router().unwrap();
    for (method, template, unit) in PAGES {
        assert_not_implemented(&app, method, template, unit)
            .await
            .unwrap();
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
    ] {
        let (status, _, _) = send(&app, method.clone(), path).await.unwrap();
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{method} {path}");
    }
}

#[test]
fn documented_operations_are_milestone_1_or_2_api_paths_with_known_units() {
    let units = [
        "U11b", "U14", "U16", "U17b", "U18", "U21a", "U21c", "U23", "U37", "U48",
    ];
    let operations = documented().unwrap();
    for operation in &operations {
        assert!(units.contains(&operation.unit), "{operation:?}");
        assert!((1..=2).contains(&operation.milestone), "{operation:?}");
        let ops_path = ["/healthz", "/readyz", "/metrics"].contains(&operation.path);
        assert!(
            ops_path || operation.path.starts_with("/v1/"),
            "{operation:?}"
        );
    }
    let milestone_2 = operations.iter().filter(|op| op.milestone == 2).count();
    assert_eq!(milestone_2, 7);
    let pages_documented = PAGES.iter().filter(|(method, template, _)| {
        operations
            .iter()
            .any(|op| op.method == method && op.path == *template)
    });
    assert_eq!(pages_documented.count(), 0);
}
