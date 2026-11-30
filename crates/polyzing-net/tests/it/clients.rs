//! Every client kind PolyZing uses builds once the ring provider is installed: the
//! feature set compiles, and the platform verifier finds the OS root store. Construction
//! only; nothing connects.

use std::time::Duration;

use polyzing_net::tls::ensure_provider;

#[test]
fn reqwest_client_builds() {
    ensure_provider().unwrap();
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .https_only(true)
        .build();
    assert!(client.is_ok(), "{client:?}");
}

#[test]
fn tokio_websockets_client_builds() {
    ensure_provider().unwrap();
    let connector = tokio_websockets::Connector::new().unwrap();
    assert!(
        matches!(connector, tokio_websockets::Connector::Rustls(_)),
        "expected a rustls connector, got {connector:?}"
    );
    let _builder = tokio_websockets::ClientBuilder::new()
        .uri("wss://ws.invalid/socket")
        .unwrap()
        .connector(&connector);
}
