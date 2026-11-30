//! The egress policy for webhooks: https only except inside the admin CIDR allowlist, denied ranges
//! checked at admission and at send through our own resolver, no redirects, 64 KiB responses
//! (A §13).
//!
//! A target is allowed when its address is inside the allowlist (`POLYZING_WEBHOOK_ALLOWED_CIDRS`,
//! admin only), or when the URL is https and the address is in no denied range. Plain http is
//! allowed only inside the allowlist. Every address a host name resolves to must be allowed, or
//! the whole name is refused, so one private answer among public ones cannot slip through.
//!
//! [`EgressPolicy::admit`] checks a URL when a destination is saved. Sending checks again,
//! because DNS answers change (rebinding) and the allowlist may have changed since: the egress
//! [`HttpClient`](crate::http::HttpClient) checks literal addresses before it connects, since
//! reqwest never asks a resolver about them, and resolves names only through [`EgressResolver`].
//! Redirects are never followed and response bodies are cut at 64 KiB (`crate::http`).
//!
//! Denied (BUILD-PLAN U04): 0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12, 192.0.0/24,
//! 192.0.2/24, 192.168/16, 198.18/15, 198.51.100/24, 203.0.113/24, 224/4, 240/4, ::/128, ::1,
//! fc00::/7, fe80::/10, ff00::/8 and 2001:db8::/32. IPv4-mapped (::ffff:0:0/96) and NAT64
//! (64:ff9b::/96) addresses are judged by the IPv4 address they embed. Beyond the list: the
//! second IPv6 documentation range 3fff::/20 (RFC 9637) is denied, and so is IPv6 outside global
//! unicast (2000::/3), which covers the reserved ranges the list leaves out (IPv4-compatible
//! ::/96, discard 100::/64, local NAT64 64:ff9b:1::/48); 6to4 (2002::/16) is judged by its
//! embedded IPv4 and Teredo (2001::/32) is denied.

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::BoxFuture;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use polyzing_core::clock::Clock;
use url::{Host, Url};

/// How long a host name may take to resolve, at admission and at send.
pub const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);

const DENIED_V4: [Ipv4Net; 14] = [
    Ipv4Net::new_assert(Ipv4Addr::new(0, 0, 0, 0), 8),
    Ipv4Net::new_assert(Ipv4Addr::new(10, 0, 0, 0), 8),
    Ipv4Net::new_assert(Ipv4Addr::new(100, 64, 0, 0), 10),
    Ipv4Net::new_assert(Ipv4Addr::new(127, 0, 0, 0), 8),
    Ipv4Net::new_assert(Ipv4Addr::new(169, 254, 0, 0), 16),
    Ipv4Net::new_assert(Ipv4Addr::new(172, 16, 0, 0), 12),
    Ipv4Net::new_assert(Ipv4Addr::new(192, 0, 0, 0), 24),
    Ipv4Net::new_assert(Ipv4Addr::new(192, 0, 2, 0), 24),
    Ipv4Net::new_assert(Ipv4Addr::new(192, 168, 0, 0), 16),
    Ipv4Net::new_assert(Ipv4Addr::new(198, 18, 0, 0), 15),
    Ipv4Net::new_assert(Ipv4Addr::new(198, 51, 100, 0), 24),
    Ipv4Net::new_assert(Ipv4Addr::new(203, 0, 113, 0), 24),
    Ipv4Net::new_assert(Ipv4Addr::new(224, 0, 0, 0), 4),
    Ipv4Net::new_assert(Ipv4Addr::new(240, 0, 0, 0), 4),
];

const DENIED_V6: [Ipv6Net; 7] = [
    Ipv6Net::new_assert(Ipv6Addr::UNSPECIFIED, 128),
    Ipv6Net::new_assert(Ipv6Addr::LOCALHOST, 128),
    Ipv6Net::new_assert(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
    Ipv6Net::new_assert(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
    Ipv6Net::new_assert(Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
    Ipv6Net::new_assert(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32),
    Ipv6Net::new_assert(Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20),
];

const GLOBAL_UNICAST: Ipv6Net = Ipv6Net::new_assert(Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3);
const NAT64: Ipv6Net = Ipv6Net::new_assert(Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0), 96);
const SIX_TO_FOUR: Ipv6Net = Ipv6Net::new_assert(Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16);
const TEREDO: Ipv6Net = Ipv6Net::new_assert(Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 32);

/// Whether `ip` is in a denied range, judged by its embedded IPv4 address where it has one.
fn is_denied(ip: IpAddr) -> bool {
    match canonical(ip) {
        IpAddr::V4(v4) => DENIED_V4.iter().any(|net| net.contains(&v4)),
        IpAddr::V6(v6) => {
            if let Some(v4) = embedded_v4(v6) {
                is_denied(IpAddr::V4(v4))
            } else {
                !GLOBAL_UNICAST.contains(&v6)
                    || TEREDO.contains(&v6)
                    || DENIED_V6.iter().any(|net| net.contains(&v6))
            }
        }
    }
}

/// An IPv4-mapped address as the IPv4 address the kernel connects to; any other unchanged.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

/// The IPv4 address a NAT64 or 6to4 address leads to.
fn embedded_v4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let octets = v6.octets();
    let at = if NAT64.contains(&v6) {
        12
    } else if SIX_TO_FOUR.contains(&v6) {
        2
    } else {
        return None;
    };
    let embedded: [u8; 4] = octets.get(at..at + 4)?.try_into().ok()?;
    Some(Ipv4Addr::from(embedded))
}

/// A URL scheme the egress policy accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Scheme {
    /// https: any allowed address.
    Https,
    /// Plain http: addresses inside the allowlist only.
    Http,
}

/// Why the egress policy refused a target. Messages are for the user who entered the URL and
/// never show what a host name resolved to.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EgressError {
    /// The scheme is neither https nor http.
    #[error("webhook URLs must use https")]
    Scheme,
    /// The URL has no host.
    #[error("the webhook URL has no host")]
    NoHost,
    /// Plain http to an address outside the admin allowlist.
    #[error("webhook URLs must use https; plain http is allowed only inside the admin allowlist")]
    PlainHttp,
    /// A literal address in a denied range.
    #[error("{0} is a private or reserved address")]
    DeniedAddress(IpAddr),
    /// The host name resolves to at least one address in a denied range.
    #[error("the host resolves to a private or reserved address")]
    DeniedHost,
    /// The host name resolved to no address.
    #[error("the host resolves to no address")]
    NoAddresses,
    /// Resolving the host name failed; trying again later may succeed.
    #[error("the host could not be resolved ({0})")]
    Resolve(io::ErrorKind),
    /// Resolving the host name took longer than [`RESOLVE_TIMEOUT`].
    #[error("resolving the host timed out")]
    ResolveTimeout,
}

/// Resolves host names for the egress policy: [`SystemLookup`] in production, a fake in tests.
pub trait Lookup: Send + Sync + fmt::Debug {
    /// Every address `host` resolves to.
    fn lookup(&self, host: &str) -> BoxFuture<'static, io::Result<Vec<IpAddr>>>;
}

/// The system resolver through `tokio::net::lookup_host` (hickory is banned, A §13).
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemLookup;

impl Lookup for SystemLookup {
    fn lookup(&self, host: &str) -> BoxFuture<'static, io::Result<Vec<IpAddr>>> {
        let host = host.to_owned();
        Box::pin(async move {
            let addrs = tokio::net::lookup_host((host.as_str(), 0)).await?;
            Ok(addrs.map(|addr| addr.ip()).collect())
        })
    }
}

/// A URL the egress policy admitted. Sending checks it again. `Debug` shows only its origin
/// ([`masked_url`]).
#[derive(Clone, PartialEq, Eq)]
pub struct AdmittedUrl(Url);

impl fmt::Debug for AdmittedUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("AdmittedUrl")
            .field(&format_args!("{}", masked_url(&self.0)))
            .finish()
    }
}

/// `url` as logs and pages may show it: its origin, `scheme://host[:port]`, then `/…` when it
/// has a path beyond `/` and `?…` when it has a query. A webhook URL can carry its receiver's
/// credential anywhere in the path or query, however short, so neither is ever shown; nor are a
/// user name, a password or the fragment.
#[must_use]
pub fn masked_url(url: &Url) -> String {
    let mut shown = format!("{}://{}", url.scheme(), url.host_str().unwrap_or_default());
    if let Some(port) = url.port() {
        shown.push(':');
        shown.push_str(&port.to_string());
    }
    if !matches!(url.path(), "" | "/") {
        shown.push_str("/\u{2026}");
    }
    if url.query().is_some() {
        shown.push_str("?\u{2026}");
    }
    shown
}

impl AdmittedUrl {
    /// The URL.
    #[must_use]
    pub const fn as_url(&self) -> &Url {
        &self.0
    }

    /// The URL, owned.
    #[must_use]
    pub fn into_url(self) -> Url {
        self.0
    }
}

/// The egress policy: the admin allowlist and the resolver it checks host names with. Clones
/// share one policy.
#[derive(Clone, Debug)]
pub struct EgressPolicy {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    allowlist: Vec<IpNet>,
    lookup: Arc<dyn Lookup>,
    clock: Arc<dyn Clock>,
}

impl EgressPolicy {
    /// The policy with `allowlist` (empty unless the admin set one), resolving through the
    /// system resolver. Logs a warning when the allowlist is not empty, since it opens private
    /// ranges and plain http to webhooks.
    #[must_use]
    pub fn new(allowlist: Vec<IpNet>, clock: Arc<dyn Clock>) -> Self {
        Self::with_lookup(allowlist, clock, Arc::new(SystemLookup))
    }

    /// [`EgressPolicy::new`] resolving through `lookup`.
    #[must_use]
    pub fn with_lookup(
        allowlist: Vec<IpNet>,
        clock: Arc<dyn Clock>,
        lookup: Arc<dyn Lookup>,
    ) -> Self {
        if !allowlist.is_empty() {
            let ranges: Vec<String> = allowlist.iter().map(ToString::to_string).collect();
            tracing::warn!(
                allowlist = %ranges.join(","),
                "the webhook egress allowlist is set: webhooks may reach these ranges, over plain http too; meant for tests and admin use"
            );
        }
        Self {
            inner: Arc::new(Inner {
                allowlist,
                lookup,
                clock,
            }),
        }
    }

    /// The admin allowlist.
    #[must_use]
    pub fn allowlist(&self) -> &[IpNet] {
        &self.inner.allowlist
    }

    /// Checks `url` for saving as a webhook target: its scheme, then its literal address or
    /// every address its host name resolves to.
    ///
    /// # Errors
    ///
    /// [`EgressError`] saying why the target is refused, or that resolving failed.
    pub async fn admit(&self, url: &Url) -> Result<AdmittedUrl, EgressError> {
        let scheme = scheme_of(url)?;
        match target_of(url)? {
            Target::Address(ip) => self.check_address(ip, scheme)?,
            Target::Name(name) => {
                self.resolve(&name, scheme).await?;
            }
        }
        Ok(AdmittedUrl(url.clone()))
    }

    /// The checks before a send: the scheme, and a literal address, which reqwest connects to
    /// without asking the resolver. A host name is checked by [`EgressResolver`].
    pub(crate) fn check_before_send(&self, url: &Url) -> Result<Scheme, EgressError> {
        let scheme = scheme_of(url)?;
        match target_of(url)? {
            Target::Address(ip) => self.check_address(ip, scheme)?,
            Target::Name(_) if scheme == Scheme::Http && self.inner.allowlist.is_empty() => {
                return Err(EgressError::PlainHttp);
            }
            Target::Name(_) => {}
        }
        Ok(scheme)
    }

    /// Resolves `name` and checks every address, within [`RESOLVE_TIMEOUT`].
    async fn resolve(&self, name: &str, scheme: Scheme) -> Result<Vec<IpAddr>, EgressError> {
        let lookup = self.inner.lookup.lookup(name);
        let resolved = tokio::select! {
            biased;
            resolved = lookup => resolved,
            () = self.inner.clock.sleep(RESOLVE_TIMEOUT) => return Err(EgressError::ResolveTimeout),
        };
        let ips = resolved.map_err(|err| EgressError::Resolve(err.kind()))?;
        if ips.is_empty() {
            return Err(EgressError::NoAddresses);
        }
        for ip in &ips {
            self.check_address(*ip, scheme)
                .map_err(|refused| match refused {
                    EgressError::DeniedAddress(_) => EgressError::DeniedHost,
                    other => other,
                })?;
        }
        Ok(ips)
    }

    fn check_address(&self, ip: IpAddr, scheme: Scheme) -> Result<(), EgressError> {
        if self.is_allowlisted(ip) {
            Ok(())
        } else if scheme == Scheme::Http {
            Err(EgressError::PlainHttp)
        } else if is_denied(ip) {
            Err(EgressError::DeniedAddress(ip))
        } else {
            Ok(())
        }
    }

    fn is_allowlisted(&self, ip: IpAddr) -> bool {
        let canonical = canonical(ip);
        self.inner
            .allowlist
            .iter()
            .any(|net| net.contains(&ip) || net.contains(&canonical))
    }
}

enum Target {
    Address(IpAddr),
    Name(String),
}

fn scheme_of(url: &Url) -> Result<Scheme, EgressError> {
    match url.scheme() {
        "https" => Ok(Scheme::Https),
        "http" => Ok(Scheme::Http),
        _ => Err(EgressError::Scheme),
    }
}

fn target_of(url: &Url) -> Result<Target, EgressError> {
    match url.host() {
        Some(Host::Ipv4(v4)) => Ok(Target::Address(IpAddr::V4(v4))),
        Some(Host::Ipv6(v6)) => Ok(Target::Address(IpAddr::V6(v6))),
        // The URL parser already turns every IPv4 spelling into an address; this catches any
        // name the connector would still read as one.
        Some(Host::Domain(name)) => Ok(name
            .parse()
            .map_or_else(|_| Target::Name(name.to_owned()), Target::Address)),
        None => Err(EgressError::NoHost),
    }
}

/// reqwest's resolver for egress clients: resolves through the policy and refuses the whole
/// answer when any address is not allowed for `scheme`.
#[derive(Clone, Debug)]
pub struct EgressResolver {
    policy: EgressPolicy,
    scheme: Scheme,
}

impl EgressResolver {
    /// The resolver for requests with `scheme` under `policy`.
    #[must_use]
    pub const fn new(policy: EgressPolicy, scheme: Scheme) -> Self {
        Self { policy, scheme }
    }
}

impl reqwest::dns::Resolve for EgressResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let policy = self.policy.clone();
        let scheme = self.scheme;
        let name = name.as_str().to_owned();
        Box::pin(async move {
            let ips = policy.resolve(&name, scheme).await?;
            let addrs: reqwest::dns::Addrs =
                Box::new(ips.into_iter().map(|ip| SocketAddr::new(ip, 0)));
            Ok(addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_admitted_url_shows_only_its_origin() {
        let cases = [
            (
                "https://hooks.example.com:8443/services/T0123/hook/a8Qk4Vn2?key=s3cr3t#fragment",
                "https://hooks.example.com:8443/\u{2026}?\u{2026}",
            ),
            (
                "https://hooks.example.com/a",
                "https://hooks.example.com/\u{2026}",
            ),
            (
                "https://hooks.example.com/?k=v",
                "https://hooks.example.com?\u{2026}",
            ),
            (
                "https://user:pw@hooks.example.com/",
                "https://hooks.example.com",
            ),
            ("http://[::1]:8080/x", "http://[::1]:8080/\u{2026}"),
        ];
        for (text, shown) in cases {
            let debug = format!("{:?}", AdmittedUrl(Url::parse(text).unwrap()));
            assert_eq!(debug, format!("AdmittedUrl({shown})"), "{text}");
        }
    }
}
