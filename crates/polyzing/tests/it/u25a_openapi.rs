//! U25a: a request to every operation of `docs/openapi.yaml` on the real binary: never 404 or
//! 405, and the 501 set printed.

use std::error::Error;
use std::sync::Arc;
use std::time::Duration;

use polyzing_app::config::core::{BIND, DATA_DIR};
use polyzing_core::clock::{Clock, SystemClock};
use polyzing_e2e::app::{Auth, Client, InProcess, operations};
use polyzing_e2e::process::Binary;
use polyzing_testkit::tempdir::TempDir;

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

/// Sends every documented operation to `client` and returns how many there are and those
/// answering 501.
async fn probe(client: &Client) -> TestResult<(usize, Vec<String>)> {
    let documented = operations()?;
    assert!(!documented.is_empty());
    let mut unbuilt = Vec::new();
    for operation in &documented {
        let path = concrete(operation.path);
        let reply = client
            .send(operation.method.clone(), &path, Auth::Anonymous, None)
            .await?;
        let method = &operation.method;
        assert_ne!(reply.status, 404, "{method} {path}: {}", reply.text());
        assert_ne!(reply.status, 405, "{method} {path}: {}", reply.text());
        if reply.status == 501 {
            assert_eq!(reply.json()["unit"], operation.unit, "{method} {path}");
            unbuilt.push(format!(
                "{method} {} ({}, milestone {})",
                operation.path, operation.unit, operation.milestone
            ));
        }
    }
    Ok((documented.len(), unbuilt))
}

#[tokio::test(flavor = "multi_thread")]
async fn every_documented_operation_is_routed_by_the_real_binary() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let mut serve = Binary::new(env!("CARGO_BIN_EXE_polyzing"), dir.path())
        .env(DATA_DIR, data.to_str().unwrap())
        .env(BIND, "127.0.0.1:0")
        .serve("openapi")
        .unwrap();
    let addr = serve.listening(Duration::from_secs(60)).await.unwrap();
    let client = Client::new(addr).unwrap();
    let (documented, unbuilt) = probe(&client).await.unwrap();
    println!("{} of {documented} operations answer 501:", unbuilt.len());
    for line in &unbuilt {
        println!("  {line}");
    }
    serve.terminate().unwrap();
    let status = serve.exited(Duration::from_secs(15)).await.unwrap();
    assert_eq!(status.code(), Some(0), "{}", serve.output().unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn run_with_routes_the_same_operations() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let app = InProcess::start(
        [(DATA_DIR, data.to_str().unwrap()), (BIND, "127.0.0.1:0")],
        clock,
    )
    .await
    .unwrap();
    let client = Client::new(app.addr()).unwrap();
    let (documented, unbuilt) = probe(&client).await.unwrap();
    assert!(documented > 0);
    assert!(
        unbuilt.iter().all(|line| line.contains(" (U")),
        "{unbuilt:?}"
    );
    app.stop().await.unwrap().unwrap();
}
