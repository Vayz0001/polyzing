//! The twilight-http client builds once the ring provider is installed. Construction
//! only; nothing connects. The client spawns its rate limiter, so it needs a runtime.

use std::time::Duration;

use polyzing_net::tls::ensure_provider;

#[tokio::test]
async fn twilight_http_client_builds() {
    ensure_provider().unwrap();
    let client = twilight_http::Client::builder()
        .token(String::from("not-a-real-token"))
        .timeout(Duration::from_secs(10))
        .build();
    assert!(client.token().is_some());
}
