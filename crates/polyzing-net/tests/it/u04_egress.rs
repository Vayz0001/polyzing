//! U04: the egress policy: every denied range as a literal at admission and at send, DNS answers
//! mixing public and private addresses, redirects, the CIDR allowlist.

use std::collections::HashMap;
use std::fmt::{self, Write as _};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::future::BoxFuture;
use ipnet::IpNet;
use polyzing_core::clock::Clock;
use polyzing_net::egress::{EgressError, EgressPolicy, Lookup};
use polyzing_net::http::{ClientKind, HttpClient, HttpError, Request, TransportError};
use polyzing_testkit::clock::ManualClock;
use reqwest::StatusCode;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpSocket;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};
use url::Url;

use crate::u04_http::{RawServer, START, answer, hear_every_callsite, read_request};

/// Every denied IPv4 range as its first and last address (BUILD-PLAN U04).
const DENIED_V4: [(&str, &str); 14] = [
    ("0.0.0.0", "0.255.255.255"),
    ("10.0.0.0", "10.255.255.255"),
    ("100.64.0.0", "100.127.255.255"),
    ("127.0.0.0", "127.255.255.255"),
    ("169.254.0.0", "169.254.255.255"),
    ("172.16.0.0", "172.31.255.255"),
    ("192.0.0.0", "192.0.0.255"),
    ("192.0.2.0", "192.0.2.255"),
    ("192.168.0.0", "192.168.255.255"),
    ("198.18.0.0", "198.19.255.255"),
    ("198.51.100.0", "198.51.100.255"),
    ("203.0.113.0", "203.0.113.255"),
    ("224.0.0.0", "239.255.255.255"),
    ("240.0.0.0", "255.255.255.255"),
];

/// Every denied IPv6 range as its first and last address (BUILD-PLAN U04, plus RFC 9637's
/// documentation range 3fff::/20).
const DENIED_V6: [(&str, &str); 7] = [
    ("::", "::"),
    ("::1", "::1"),
    ("fc00::", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
    ("fe80::", "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
    ("ff00::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
    ("2001:db8::", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"),
    ("3fff::", "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff"),
];

/// IPv6 forms that reach a denied address without being listed: IPv4-compatible, discard,
/// local-use NAT64, 6to4 around 127.0.0.1 and Teredo.
const DENIED_V6_UNLISTED: [&str; 5] = [
    "::7f00:1",
    "100::1",
    "64:ff9b:1::1",
    "2002:7f00:1::",
    "2001::1",
];

/// Public IPv4 addresses, most of them just outside a denied range.
const PUBLIC_V4: [&str; 23] = [
    "1.0.0.0",
    "8.8.8.8",
    "9.255.255.255",
    "11.0.0.0",
    "100.63.255.255",
    "100.128.0.0",
    "126.255.255.255",
    "128.0.0.0",
    "169.253.255.255",
    "169.255.0.0",
    "172.15.255.255",
    "172.32.0.0",
    "192.0.1.0",
    "192.0.3.0",
    "192.167.255.255",
    "192.169.0.0",
    "198.17.255.255",
    "198.20.0.0",
    "198.51.99.255",
    "198.51.101.0",
    "203.0.112.255",
    "203.0.114.0",
    "223.255.255.255",
];

/// Public IPv6 addresses, some just outside a denied range, and 6to4 around a public IPv4.
const PUBLIC_V6: [&str; 7] = [
    "2606:4700:4700::1111",
    "3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    "3fff:1000::",
    "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff",
    "2001:db9::",
    "2002:808:808::",
    "3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
];

/// A literal host as a URL host: IPv6 in brackets.
fn host(ip: &str) -> String {
    if ip.contains(':') {
        format!("[{ip}]")
    } else {
        ip.to_owned()
    }
}

/// Every literal form of a denied range's ends: IPv4, IPv4-mapped and NAT64 for IPv4 ranges.
fn denied_literals() -> Vec<String> {
    let mut hosts = Vec::new();
    for (first, last) in DENIED_V4 {
        for ip in [first, last] {
            hosts.push(host(ip));
            hosts.push(format!("[::ffff:{ip}]"));
            hosts.push(format!("[64:ff9b::{ip}]"));
        }
    }
    for (first, last) in DENIED_V6 {
        hosts.push(host(first));
        hosts.push(host(last));
    }
    hosts.extend(DENIED_V6_UNLISTED.iter().map(|ip| host(ip)));
    hosts
}

fn public_literals() -> Vec<String> {
    let mut hosts = Vec::new();
    for ip in PUBLIC_V4 {
        hosts.push(host(ip));
        hosts.push(format!("[::ffff:{ip}]"));
        hosts.push(format!("[64:ff9b::{ip}]"));
    }
    hosts.extend(PUBLIC_V6.iter().map(|ip| host(ip)));
    hosts
}

#[cfg(test)]
fn url(text: &str) -> Url {
    Url::parse(text).unwrap()
}

/// What a fake name server answers for one name.
#[derive(Clone, Debug)]
pub(crate) enum Answer {
    Addresses(Vec<IpAddr>),
    Fails(io::ErrorKind),
    Never,
    /// Answers the first address on the first lookup and the rest afterwards: DNS rebinding.
    Rebinds(IpAddr, Vec<IpAddr>),
}

/// A name server with fixed answers that counts its lookups.
#[derive(Debug, Default)]
pub(crate) struct FakeDns {
    answers: HashMap<String, Answer>,
    lookups: AtomicUsize,
}

impl FakeDns {
    pub(crate) fn with(mut self, name: &str, answer: Answer) -> Self {
        self.answers.insert(name.to_owned(), answer);
        self
    }

    /// How many lookups it has answered.
    pub(crate) fn lookups(&self) -> usize {
        self.lookups.load(Ordering::SeqCst)
    }
}

impl Lookup for FakeDns {
    fn lookup(&self, host: &str) -> BoxFuture<'static, io::Result<Vec<IpAddr>>> {
        let count = self.lookups.fetch_add(1, Ordering::SeqCst);
        let answer = self.answers.get(host).cloned();
        Box::pin(async move {
            match answer {
                Some(Answer::Addresses(ips)) => Ok(ips),
                Some(Answer::Fails(kind)) => Err(io::Error::from(kind)),
                Some(Answer::Never) => std::future::pending().await,
                Some(Answer::Rebinds(first, later)) => {
                    Ok(if count == 0 { vec![first] } else { later })
                }
                None => Err(io::Error::from(io::ErrorKind::NotFound)),
            }
        })
    }
}

#[cfg(test)]
pub(crate) fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn clock() -> ManualClock {
    ManualClock::new(START)
}

#[cfg(test)]
pub(crate) fn policy(clock: &ManualClock, allowlist: &[&str], dns: FakeDns) -> EgressPolicy {
    let allowlist: Vec<IpNet> = allowlist.iter().map(|net| net.parse().unwrap()).collect();
    EgressPolicy::with_lookup(allowlist, Arc::new(clock.clone()), Arc::new(dns))
}

fn strict(clock: &ManualClock) -> EgressPolicy {
    policy(clock, &[], FakeDns::default())
}

/// Allows every address, over http too: admits what a strict policy refuses.
fn permissive(clock: &ManualClock) -> EgressPolicy {
    policy(clock, &["0.0.0.0/0", "::/0"], FakeDns::default())
}

#[cfg(test)]
pub(crate) fn egress_client(policy: EgressPolicy, clock: &ManualClock) -> HttpClient {
    HttpClient::new(ClientKind::Egress(policy), Arc::new(clock.clone())).unwrap()
}

#[tokio::test]
async fn every_denied_literal_is_refused_at_admission() {
    let clock = clock();
    let strict = strict(&clock);
    for host in denied_literals() {
        let target = url(&format!("https://{host}/hook"));
        let refused = strict.admit(&target).await;
        assert!(
            matches!(refused, Err(EgressError::DeniedAddress(_))),
            "{host}: {refused:?}"
        );
    }
}

#[tokio::test]
async fn every_denied_literal_is_refused_at_send() {
    let clock = clock();
    let admitting = permissive(&clock);
    let client = egress_client(strict(&clock), &clock);
    for host in denied_literals() {
        for scheme in ["https", "http"] {
            let admitted = admitting
                .admit(&url(&format!("{scheme}://{host}/hook")))
                .await
                .unwrap();
            let refused = client.send(Request::get(admitted.into_url())).await;
            assert!(
                matches!(
                    refused,
                    Err(HttpError::Egress(
                        EgressError::DeniedAddress(_) | EgressError::PlainHttp
                    ))
                ),
                "{scheme}://{host}: {refused:?}"
            );
        }
    }
}

#[tokio::test]
async fn public_literals_are_admitted() {
    let clock = clock();
    let strict = strict(&clock);
    for host in public_literals() {
        let target = url(&format!("https://{host}/hook"));
        let admitted = strict.admit(&target).await;
        assert_eq!(admitted.map(|url| url.into_url()), Ok(target), "{host}");
    }
}

#[tokio::test]
async fn ipv4_spellings_are_normalised_before_the_check() {
    let clock = clock();
    let strict = strict(&clock);
    for spelling in [
        "2130706433",
        "0x7f.1",
        "0177.0.0.1",
        "127.1",
        "127.0.0.1.",
        "[::ffff:7f00:1]",
    ] {
        let refused = strict.admit(&url(&format!("https://{spelling}/"))).await;
        assert!(
            matches!(refused, Err(EgressError::DeniedAddress(_))),
            "{spelling}: {refused:?}"
        );
    }
}

#[tokio::test]
async fn only_https_and_allowlisted_http_are_admitted() {
    let clock = clock();
    let strict = strict(&clock);
    for target in [
        "ftp://8.8.8.8/",
        "ws://8.8.8.8/",
        "file:///etc/passwd",
        "data:text/plain,hi",
    ] {
        assert_eq!(
            strict.admit(&url(target)).await,
            Err(EgressError::Scheme),
            "{target}"
        );
    }
    // With the allowlist unset, plain http and loopback are refused.
    assert_eq!(
        strict.admit(&url("http://8.8.8.8/")).await,
        Err(EgressError::PlainHttp)
    );
    assert_eq!(
        strict.admit(&url("http://127.0.0.1:18090/")).await,
        Err(EgressError::PlainHttp)
    );
    assert_eq!(
        strict.admit(&url("https://127.0.0.1:18090/")).await,
        Err(EgressError::DeniedAddress(ip("127.0.0.1")))
    );
}

#[tokio::test]
async fn the_allowlist_admits_plain_http_inside_it_only() {
    let clock = clock();
    let allowing = policy(&clock, &["127.0.0.1/32"], FakeDns::default());
    let inside = url("http://127.0.0.1:18090/hook");
    assert_eq!(
        allowing.admit(&inside).await.map(|url| url.into_url()),
        Ok(inside)
    );
    assert!(allowing.admit(&url("https://127.0.0.1/")).await.is_ok());
    assert!(
        allowing
            .admit(&url("http://[::ffff:127.0.0.1]/"))
            .await
            .is_ok()
    );
    assert_eq!(
        allowing.admit(&url("http://127.0.0.2/")).await,
        Err(EgressError::PlainHttp)
    );
    assert_eq!(
        allowing.admit(&url("https://127.0.0.2/")).await,
        Err(EgressError::DeniedAddress(ip("127.0.0.2")))
    );
    // Outside the allowlist http stays refused even for a public address.
    assert_eq!(
        allowing.admit(&url("http://8.8.8.8/")).await,
        Err(EgressError::PlainHttp)
    );
    assert!(allowing.admit(&url("https://8.8.8.8/")).await.is_ok());
}

#[tokio::test]
async fn host_names_are_checked_on_every_address_they_resolve_to() {
    let clock = clock();
    let dns = FakeDns::default()
        .with("public.test", Answer::Addresses(vec![ip("93.184.215.14")]))
        .with(
            "mixed.test",
            Answer::Addresses(vec![ip("93.184.215.14"), ip("10.0.0.1")]),
        )
        .with(
            "mixed6.test",
            Answer::Addresses(vec![ip("2606:4700::1"), ip("::ffff:127.0.0.1")]),
        )
        .with(
            "localhost",
            Answer::Addresses(vec![ip("127.0.0.1"), ip("::1")]),
        )
        .with("empty.test", Answer::Addresses(Vec::new()))
        .with(
            "broken.test",
            Answer::Fails(io::ErrorKind::ConnectionRefused),
        );
    let policy = policy(&clock, &[], dns);

    assert!(policy.admit(&url("https://public.test/hook")).await.is_ok());
    for name in ["mixed.test", "mixed6.test", "localhost"] {
        assert_eq!(
            policy.admit(&url(&format!("https://{name}/"))).await,
            Err(EgressError::DeniedHost),
            "{name}"
        );
    }
    assert_eq!(
        policy.admit(&url("https://empty.test/")).await,
        Err(EgressError::NoAddresses)
    );
    assert_eq!(
        policy.admit(&url("https://broken.test/")).await,
        Err(EgressError::Resolve(io::ErrorKind::ConnectionRefused))
    );
    assert_eq!(
        policy.admit(&url("http://public.test/")).await,
        Err(EgressError::PlainHttp)
    );
}

#[tokio::test]
async fn a_lookup_that_never_answers_times_out() {
    let clock = clock();
    let policy = policy(
        &clock,
        &[],
        FakeDns::default().with("slow.test", Answer::Never),
    );
    let task = tokio::spawn(async move { policy.admit(&url("https://slow.test/")).await });
    clock.wait_for_sleepers(1).await;
    clock.advance(Duration::from_secs(5));
    assert_eq!(task.await.unwrap(), Err(EgressError::ResolveTimeout));
}

#[tokio::test]
async fn names_are_resolved_again_at_send_so_rebinding_is_refused() {
    let clock = clock();
    let dns = FakeDns::default()
        .with(
            "rebind.test",
            Answer::Rebinds(ip("93.184.215.14"), vec![ip("169.254.169.254")]),
        )
        .with(
            "mixed.test",
            Answer::Addresses(vec![ip("93.184.215.14"), ip("10.0.0.1")]),
        );
    let policy = policy(&clock, &[], dns);
    let admitted = policy
        .admit(&url("https://rebind.test/hook"))
        .await
        .unwrap();
    let client = egress_client(policy, &clock);

    let refused = client.send(Request::get(admitted.into_url())).await;
    assert!(
        matches!(refused, Err(HttpError::Egress(EgressError::DeniedHost))),
        "{refused:?}"
    );
    let refused = client.send(Request::get(url("https://mixed.test/"))).await;
    assert!(
        matches!(refused, Err(HttpError::Egress(EgressError::DeniedHost))),
        "{refused:?}"
    );
    let refused = client.send(Request::get(url("http://rebind.test/"))).await;
    assert!(
        matches!(refused, Err(HttpError::Egress(EgressError::PlainHttp))),
        "{refused:?}"
    );
}

#[tokio::test]
async fn sends_reach_the_address_the_resolver_allowed() {
    let server = RawServer::spawn(|_, mut stream| async move {
        read_request(&mut stream).await;
        answer(stream, "200 OK", b"hooked").await;
    })
    .await;
    let clock = clock();
    let dns = FakeDns::default().with("hook.test", Answer::Addresses(vec![ip("127.0.0.1")]));
    let policy = policy(&clock, &["127.0.0.1/32"], dns);
    let target = url(&format!("http://hook.test:{}/hook", server.addr().port()));
    let admitted = policy.admit(&target).await.unwrap();
    let client = egress_client(policy, &clock);

    let response = client
        .send(Request::get(admitted.into_url()))
        .await
        .unwrap();

    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.body, b"hooked");
    assert_eq!(server.accepted(), 1);
}

#[tokio::test]
async fn redirects_are_returned_not_followed() {
    let (paths_tx, mut paths) = tokio::sync::mpsc::unbounded_channel();
    let server = RawServer::spawn(move |_, mut stream| {
        let paths_tx = paths_tx.clone();
        async move {
            let request = read_request(&mut stream).await;
            let path = request.head.split(' ').nth(1).unwrap_or_default().to_owned();
            paths_tx.send(path).unwrap();
            let redirect = "HTTP/1.1 302 Found\r\nlocation: /landed\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
            let _ = stream.write_all(redirect.as_bytes()).await;
        }
    })
    .await;
    let clock = clock();
    let allowing = policy(&clock, &["127.0.0.1/32"], FakeDns::default());
    let client = egress_client(allowing, &clock);
    let polymarket = HttpClient::new(ClientKind::Polymarket, Arc::new(clock.clone())).unwrap();

    for client in [client, polymarket] {
        let response = client
            .send(Request::get(server.url("http", "/hook")))
            .await
            .unwrap();
        assert_eq!(response.status, StatusCode::FOUND);
    }

    paths.close();
    let mut seen = Vec::new();
    while let Some(path) = paths.recv().await {
        seen.push(path);
    }
    assert_eq!(seen, ["/hook", "/hook"]);
    assert_eq!(server.accepted(), 2);
}

#[tokio::test]
async fn transport_errors_never_show_the_resolved_peer() {
    // A bound socket that never listens: the kernel refuses every connection to it, and holding
    // it keeps the port from being handed to another test (a freed port could answer 200).
    let refusing = TcpSocket::new_v4().unwrap();
    refusing.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    let closed = refusing.local_addr().unwrap().port();
    let clock = clock();
    let dns = FakeDns::default().with("refused.test", Answer::Addresses(vec![ip("127.0.0.1")]));
    let client = egress_client(policy(&clock, &["127.0.0.1/32"], dns), &clock);
    let target = url(&format!("http://refused.test:{closed}/secret-path"));
    let mut task = tokio::spawn(async move { client.send(Request::get(target)).await });

    let err = loop {
        tokio::select! {
            done = &mut task => break done.unwrap().unwrap_err(),
            () = clock.wait_for_sleepers(2) => clock.advance(Duration::from_millis(1)),
        }
    };

    // Connects keep failing until the deadline, which a last turn can also run into.
    assert!(
        matches!(
            err,
            HttpError::Transport(TransportError::Connect) | HttpError::Timeout(_)
        ),
        "{err:?}"
    );
    let port = closed.to_string();
    drop(refusing);
    for shown in [err.to_string(), format!("{err:?}")] {
        for secret in ["127.0.0.1", port.as_str(), "refused.test", "secret-path"] {
            assert!(!shown.contains(secret), "{secret} in {shown}");
        }
    }
}

/// Collects the warnings logged while it is the default subscriber.
#[derive(Clone)]
struct Warnings(Arc<Mutex<Vec<String>>>);

#[cfg(test)]
impl Default for Warnings {
    fn default() -> Self {
        hear_every_callsite();
        Self(Arc::default())
    }
}

#[cfg(test)]
impl Warnings {
    fn logged(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

struct Fields(String);

#[cfg(test)]
impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        write!(self.0, "{}={value:?} ", field.name()).unwrap();
    }
}

#[cfg(test)]
impl Subscriber for Warnings {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, event: &Event<'_>) {
        if *event.metadata().level() == Level::WARN {
            let mut fields = Fields(String::new());
            event.record(&mut fields);
            self.0.lock().unwrap().push(fields.0);
        }
    }
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

#[test]
fn an_allowlist_logs_a_startup_warning() {
    let clock: Arc<dyn Clock> = Arc::new(clock());
    let warnings = Warnings::default();
    tracing::subscriber::with_default(warnings.clone(), || {
        let _policy = EgressPolicy::new(Vec::new(), Arc::clone(&clock));
    });
    assert_eq!(warnings.logged(), Vec::<String>::new());

    tracing::subscriber::with_default(warnings.clone(), || {
        let _policy = EgressPolicy::new(vec!["127.0.0.1/32".parse().unwrap()], Arc::clone(&clock));
    });
    let logged = warnings.logged();
    assert_eq!(logged.len(), 1, "{logged:?}");
    assert!(logged[0].contains("127.0.0.1/32"), "{logged:?}");
}
