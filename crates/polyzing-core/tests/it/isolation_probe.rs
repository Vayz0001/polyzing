//! Proves that the network really is unreachable whenever ./check claims the tests run
//! isolated. Without this, a namespace that still had a route would pass silently.

use std::io::ErrorKind;
use std::net::UdpSocket;

#[test]
fn network_is_unreachable_when_isolation_is_claimed() {
    if std::env::var_os("POLYZING_TEST_ISOLATED").is_none() {
        return;
    }
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    // A UDP connect sends no packet; it only needs a route, so this probes routing alone.
    let err = socket.connect("1.1.1.1:53").unwrap_err();
    assert_eq!(
        err.kind(),
        ErrorKind::NetworkUnreachable,
        "unexpected error: {err}"
    );
}
