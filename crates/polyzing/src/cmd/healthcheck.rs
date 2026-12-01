//! `polyzing healthcheck`: a loopback GET of `/healthz` with a 2 s timeout, for the image
//! `HEALTHCHECK` (A §14).
//!
//! The address is `POLYZING_BIND`'s; one bound to every interface (`0.0.0.0` or `::`) is
//! asked on loopback. Only the status line of the answer is read: `200` exits 0, anything else,
//! no answer within 2 s included, exits 1 with the reason on stderr.
//!
//! Frozen by U00b3: the signatures below.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use polyzing_app::config::Env;
use polyzing_app::config::core::BIND;
use polyzing_core::clock::{Clock as _, SystemClock};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

use super::config::{load, report};
use crate::cli::Exit;

/// How long the whole check may take.
pub const TIMEOUT: Duration = Duration::from_secs(2);

/// The most of the answer read while looking for its status line.
const MAX_HEAD_BYTES: usize = 1_024;

/// Exits 0 when the local server answers, 1 otherwise.
pub async fn run(env: Env) -> Exit {
    let Some(cfg) = load(&env) else {
        return Exit::Failure;
    };
    let Some(target) = target(cfg.core.bind) else {
        report(&format_args!(
            "{BIND} has port 0, so there is no fixed port to check"
        ));
        return Exit::Failure;
    };
    let deadline = SystemClock.now().saturating_add(TIMEOUT);
    let outcome = tokio::select! {
        outcome = probe(target) => outcome,
        () = SystemClock.sleep_until(deadline) => Err(Unhealthy::TimedOut),
    };
    match outcome {
        Ok(()) => Exit::Success,
        Err(error) => {
            report(&format_args!(
                "healthcheck of http://{target}/healthz: {error}"
            ));
            Exit::Failure
        }
    }
}

/// Why the server is taken to be unhealthy.
#[derive(Debug, thiserror::Error)]
enum Unhealthy {
    /// No answer in time.
    #[error("no answer within {} s", TIMEOUT.as_secs())]
    TimedOut,
    /// Connecting, sending or reading failed.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// An answer other than `200`.
    #[error("answered {0:?}")]
    Status(String),
}

/// Where to ask: `bind`, on loopback when it is every interface; `None` for port 0.
fn target(bind: SocketAddr) -> Option<SocketAddr> {
    if bind.port() == 0 {
        return None;
    }
    let ip = match bind.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    Some(SocketAddr::new(ip, bind.port()))
}

/// `GET /healthz` at `target`; `Ok` when the status is 200.
async fn probe(target: SocketAddr) -> Result<(), Unhealthy> {
    let mut stream = TcpStream::connect(target).await?;
    let request = format!("GET /healthz HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    let mut head = Vec::new();
    let mut chunk = [0; 256];
    while !head.windows(2).any(|pair| pair == b"\r\n") && head.len() < MAX_HEAD_BYTES {
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            break;
        }
        head.extend_from_slice(chunk.get(..read).unwrap_or_default());
    }
    let head = String::from_utf8_lossy(&head);
    let status_line = head.lines().next().unwrap_or_default();
    if is_ok(status_line) {
        Ok(())
    } else {
        Err(Unhealthy::Status(status_line.to_owned()))
    }
}

/// Whether `line` is an HTTP/1.x status line with status 200.
fn is_ok(line: &str) -> bool {
    let mut words = line.split(' ');
    matches!(
        (words.next(), words.next()),
        (Some("HTTP/1.1" | "HTTP/1.0"), Some("200"))
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_interface_is_asked_on_loopback_and_port_0_not_at_all() {
        let cases = [
            ("0.0.0.0:18080", Some("127.0.0.1:18080")),
            ("[::]:18080", Some("[::1]:18080")),
            ("127.0.0.1:18081", Some("127.0.0.1:18081")),
            ("[::1]:18080", Some("[::1]:18080")),
            ("192.0.2.7:18080", Some("192.0.2.7:18080")),
            ("127.0.0.1:0", None),
            ("0.0.0.0:0", None),
        ];
        for (bind, wanted) in cases {
            let wanted = wanted.map(|addr| addr.parse().unwrap());
            assert_eq!(target(bind.parse().unwrap()), wanted, "{bind}");
        }
    }

    #[test]
    fn only_a_200_status_line_is_healthy() {
        assert!(is_ok("HTTP/1.1 200 OK"));
        assert!(is_ok("HTTP/1.0 200"));
        for line in [
            "HTTP/1.1 503 Service Unavailable",
            "HTTP/1.1 2000 OK",
            "",
            "200",
            "HTTP/2 200",
        ] {
            assert!(!is_ok(line), "{line:?}");
        }
    }
}
