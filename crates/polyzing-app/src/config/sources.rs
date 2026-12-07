//! The Polymarket sources: `POLYZING_SOURCES` (default `auto`; it can only switch parts off),
//! `POLYZING_RPC_WSS`, `POLYZING_RPC_HTTPS`, `POLYZING_RPC_HOT`, `POLYZING_CONTRACTS_FILE`,
//! `POLYZING_DATA_API_URL`, `POLYZING_GAMMA_URL`, `POLYZING_CLOB_URL` and
//! `POLYZING_CLOB_WS_URL` (A §14, milestone 2).
//!
//! - `POLYZING_SOURCES`: `auto` (or blank) lets every part run when a rule needs it, `none`
//!   lets none run, and a comma-separated list of part names (`gamma_catalogue`,
//!   `clob_lifecycle`, ...; `SourcePart::as_str`) lets only those run. Demand still decides
//!   whether a part runs, so the variable only ever switches parts off. A chain part switched
//!   off takes from the chain task every need it serves: `chain_heads` all of them, and either
//!   of `chain_wallet_fills` and `chain_wallet_transfers` the followed wallets, S2 and S3
//!   together (`crate::interest::served`).
//! - `POLYZING_RPC_WSS` and `POLYZING_RPC_HTTPS`: comma-separated endpoints, one of each per
//!   provider, paired by position; publicnode then dRPC's keyless endpoint by default. An
//!   endpoint is `wss` and `https`; `ws` and `http` are refused unless the host is a
//!   loopback address, because a keyed URL carries its key. The two lists are set together or
//!   not at all. A URL carries a key only in user info, a non-empty path segment or a query
//!   parameter with a non-empty value, and a provider is keyed only when both its URLs carry
//!   one: when a key cannot be established, as in a pair mixing a keyed and a keyless URL or an
//!   empty `?dkey=`, the provider is keyless, which keeps a dRPC endpoint's free plan limits
//!   rather than drop them on a guess. A
//!   keyless dRPC endpoint bills compute units, so it gets dRPC's free plan, which the CU governor
//!   watches, and its 100-block log range.
//! - `POLYZING_RPC_HOT`: how many providers, from the first, run hot (default 1).
//! - `POLYZING_CONTRACTS_FILE`: a JSON registry replacing the built-in one
//!   (`ContractRegistry::from_json`); read once at startup. It must list an exchange of each
//!   protocol, since Data API legs name one, so `config check` refuses what serve would.
//! - The four Polymarket URLs: the Data API, Gamma and CLOB REST origins, and the CLOB market
//!   socket. Each is `https` or `wss` off loopback, with no user info or query; a REST URL is
//!   an origin.
//! - No URL has a fragment.
//!
//! `Debug` and `polyzing config check` show an RPC endpoint only as its provider's label
//! (`publicnode`, `drpc`, `rpc-<position>`) and its scheme, never its host, path or query,
//! since some providers put the key in the host name. No error echoes a URL. `ProviderConfig`'s
//! own `Debug` shows each endpoint the same way, as its provider's name and scheme.
//!
//! Frozen by U00b3: the names, and the signatures of `from_env` and `redacted`.

use std::collections::BTreeSet;
use std::fmt;
use std::io::Read as _;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};

use polyzing_core::ids::ProtocolVersion;
use polyzing_core::seams::SourcePart;
use polyzing_sources::chain::ProviderName;
use polyzing_sources::chain::contracts::{ContractRegistry, ContractRole};
use polyzing_sources::chain::governor::DRPC_FREE;
use polyzing_sources::chain::provider::{
    Access, DRPC_FREE_LOG_RANGE, ProviderConfig, ProviderRole,
};
use url::{Host, Url};

use super::{ConfigError, ConfigLine, Env};

/// Whether this section is built: it is parsed only while true.
pub const BUILT: bool = true;

/// The variable that switches source parts off.
pub const SOURCES: &str = "POLYZING_SOURCES";
/// The variable listing the RPC providers' socket endpoints.
pub const RPC_WSS: &str = "POLYZING_RPC_WSS";
/// The variable listing the RPC providers' HTTP endpoints.
pub const RPC_HTTPS: &str = "POLYZING_RPC_HTTPS";
/// The variable giving how many providers run hot.
pub const RPC_HOT: &str = "POLYZING_RPC_HOT";
/// The variable naming the contracts file.
pub const CONTRACTS_FILE: &str = "POLYZING_CONTRACTS_FILE";
/// The variable giving the Data API's origin.
pub const DATA_API_URL: &str = "POLYZING_DATA_API_URL";
/// The variable giving Gamma's origin.
pub const GAMMA_URL: &str = "POLYZING_GAMMA_URL";
/// The variable giving the CLOB's REST origin.
pub const CLOB_URL: &str = "POLYZING_CLOB_URL";
/// The variable giving the CLOB market socket's URL.
pub const CLOB_WS_URL: &str = "POLYZING_CLOB_WS_URL";

/// The default socket endpoints: publicnode (hot), then dRPC's keyless endpoint (A §3.3).
pub const DEFAULT_RPC_WSS: &str = "wss://polygon-bor-rpc.publicnode.com,wss://polygon.drpc.org";
/// The default HTTP endpoints, paired with [`DEFAULT_RPC_WSS`].
pub const DEFAULT_RPC_HTTPS: &str =
    "https://polygon-bor-rpc.publicnode.com,https://polygon.drpc.org";
/// The default Data API origin.
pub const DEFAULT_DATA_API_URL: &str = "https://data-api.polymarket.com";
/// The default Gamma origin.
pub const DEFAULT_GAMMA_URL: &str = "https://gamma-api.polymarket.com";
/// The default CLOB REST origin.
pub const DEFAULT_CLOB_URL: &str = "https://clob.polymarket.com";
/// The default CLOB market socket.
pub const DEFAULT_CLOB_WS_URL: &str = "wss://ws-subscriptions-clob.polymarket.com/ws/market";

/// The most RPC providers.
pub const MAX_PROVIDERS: usize = 8;

/// A contracts file is never longer than this: the registry lists about a dozen contracts.
pub const MAX_CONTRACTS_FILE_BYTES: usize = 1 << 20;

/// The Polymarket sources. `Debug` shows RPC providers by label, never their URLs.
#[derive(Clone)]
pub struct SourcesConfig {
    /// The parts `POLYZING_SOURCES` switched off.
    pub off: BTreeSet<SourcePart>,
    /// The RPC providers, hot ones first.
    pub providers: Vec<ProviderConfig>,
    /// The contract registry.
    pub contracts: ContractRegistry,
    /// The contracts file it was read from; `None` for the built-in registry.
    pub contracts_file: Option<PathBuf>,
    /// The Data API's origin.
    pub data_api_url: Url,
    /// Gamma's origin.
    pub gamma_url: Url,
    /// The CLOB's REST origin.
    pub clob_url: Url,
    /// The CLOB market socket.
    pub clob_ws_url: Url,
    /// `POLYZING_RPC_WSS` and `_RPC_HTTPS` as `config check` shows them: each provider's label
    /// and scheme.
    rpc_shown: [String; 2],
}

impl fmt::Debug for SourcesConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let providers: Vec<String> = self
            .providers
            .iter()
            .map(|provider| {
                format!(
                    "{} {:?} {:?}",
                    provider.name().as_str(),
                    provider.role(),
                    provider.access()
                )
            })
            .collect();
        f.debug_struct("SourcesConfig")
            .field("off", &self.off)
            .field("providers", &providers)
            .field("rpc_shown", &self.rpc_shown)
            .field("contracts_file", &self.contracts_file)
            .field("data_api_url", &self.data_api_url.as_str())
            .field("gamma_url", &self.gamma_url.as_str())
            .field("clob_url", &self.clob_url.as_str())
            .field("clob_ws_url", &self.clob_ws_url.as_str())
            .finish_non_exhaustive()
    }
}

impl SourcesConfig {
    /// Parses the section from `env`.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] naming the first invalid variable.
    pub fn from_env(env: &Env) -> Result<Self, ConfigError> {
        let off = parse_off(value(env, SOURCES).unwrap_or("auto"))?;
        let (providers, rpc_shown) = parse_providers(env)?;
        let contracts_file = value(env, CONTRACTS_FILE).map(PathBuf::from);
        let contracts = match &contracts_file {
            Some(path) => read_contracts(path)?,
            None => ContractRegistry::polygon(),
        };
        Ok(Self {
            off,
            providers,
            contracts,
            contracts_file,
            data_api_url: origin(env, DATA_API_URL, DEFAULT_DATA_API_URL)?,
            gamma_url: origin(env, GAMMA_URL, DEFAULT_GAMMA_URL)?,
            clob_url: origin(env, CLOB_URL, DEFAULT_CLOB_URL)?,
            clob_ws_url: socket(env, CLOB_WS_URL, DEFAULT_CLOB_WS_URL)?,
            rpc_shown,
        })
    }

    /// The section's variables for `polyzing config check`, secrets redacted: RPC endpoints as
    /// their providers' labels and schemes, since a key can be in any part of a URL.
    #[must_use]
    pub fn redacted(&self) -> Vec<ConfigLine> {
        let hot = self
            .providers
            .iter()
            .filter(|provider| provider.role() == ProviderRole::Hot)
            .count();
        let line = |variable, value: String| ConfigLine { variable, value };
        vec![
            line(SOURCES, self.sources_value()),
            line(RPC_WSS, self.rpc_shown[0].clone()),
            line(RPC_HTTPS, self.rpc_shown[1].clone()),
            line(RPC_HOT, hot.to_string()),
            line(
                CONTRACTS_FILE,
                self.contracts_file
                    .as_ref()
                    .map(|path| path.display().to_string())
                    .unwrap_or_default(),
            ),
            line(DATA_API_URL, self.data_api_url.to_string()),
            line(GAMMA_URL, self.gamma_url.to_string()),
            line(CLOB_URL, self.clob_url.to_string()),
            line(CLOB_WS_URL, self.clob_ws_url.to_string()),
        ]
    }

    /// `POLYZING_SOURCES` as it takes effect.
    fn sources_value(&self) -> String {
        if self.off.is_empty() {
            return "auto".to_owned();
        }
        let allowed: Vec<&str> = SourcePart::ALL
            .iter()
            .filter(|part| !self.off.contains(part))
            .map(|part| part.as_str())
            .collect();
        if allowed.is_empty() {
            "none".to_owned()
        } else {
            allowed.join(",")
        }
    }
}

/// The trimmed value of `name`; `None` when unset or blank.
fn value<'a>(env: &'a Env, name: &str) -> Option<&'a str> {
    env.get(name).map(str::trim).filter(|text| !text.is_empty())
}

fn invalid(variable: &'static str, reason: impl Into<String>) -> ConfigError {
    ConfigError::Invalid {
        variable,
        reason: reason.into(),
    }
}

/// The parts `text` switches off.
fn parse_off(text: &str) -> Result<BTreeSet<SourcePart>, ConfigError> {
    let allowed: BTreeSet<SourcePart> = match text {
        "auto" => return Ok(BTreeSet::new()),
        "none" => BTreeSet::new(),
        list => list
            .split(',')
            .map(|name| {
                let name = name.trim();
                name.parse::<SourcePart>().map_err(|_| {
                    let names: Vec<&str> =
                        SourcePart::ALL.iter().map(|part| part.as_str()).collect();
                    invalid(
                        SOURCES,
                        format!(
                            "{name:?} is not a source part; use auto, none or names from {}",
                            names.join(", ")
                        ),
                    )
                })
            })
            .collect::<Result<_, _>>()?,
    };
    Ok(SourcePart::ALL
        .into_iter()
        .filter(|part| !allowed.contains(part))
        .collect())
}

/// Whether `url`'s host is a loopback address. Names are not resolved, so `localhost` is not.
fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(address)) => address.is_loopback(),
        Some(Host::Ipv6(address)) => address.is_loopback(),
        Some(Host::Domain(_)) | None => false,
    }
}

/// `text` as a URL of `secure` scheme, or of `plain` scheme on a loopback host, with a host.
/// Errors name the entry, never the URL, which may carry a key.
fn endpoint(
    variable: &'static str,
    entry: &str,
    text: &str,
    (secure, plain): (&str, &str),
) -> Result<Url, ConfigError> {
    let url = Url::parse(text).map_err(|error| invalid(variable, format!("{entry}: {error}")))?;
    if url.host_str().is_none() {
        return Err(invalid(variable, format!("{entry}: names no host")));
    }
    if url.fragment().is_some() {
        return Err(invalid(variable, format!("{entry}: no fragment")));
    }
    let scheme = url.scheme();
    if scheme == plain && !is_loopback(&url) {
        return Err(invalid(
            variable,
            format!(
                "{entry}: {plain}:// is allowed only for a loopback address, since a keyed URL \
                 carries its key; use {secure}://"
            ),
        ));
    }
    if scheme != secure && scheme != plain {
        return Err(invalid(variable, format!("{entry}: use {secure}://")));
    }
    Ok(url)
}

/// The comma-separated entries of `variable`, or of `default` when it is unset or blank.
fn entries<'a>(env: &'a Env, variable: &str, default: &'a str) -> Vec<&'a str> {
    value(env, variable)
        .unwrap_or(default)
        .split(',')
        .map(str::trim)
        .collect()
}

/// The RPC providers of `POLYZING_RPC_WSS`, `_RPC_HTTPS` and `_RPC_HOT`, and both lists as
/// `config check` shows them.
fn parse_providers(env: &Env) -> Result<(Vec<ProviderConfig>, [String; 2]), ConfigError> {
    // One list alone would pair with the other's defaults: a keyed socket with a public endpoint.
    match (value(env, RPC_WSS), value(env, RPC_HTTPS)) {
        (Some(_), None) => return Err(alone(RPC_WSS, RPC_HTTPS)),
        (None, Some(_)) => return Err(alone(RPC_HTTPS, RPC_WSS)),
        _ => {}
    }
    let sockets = entries(env, RPC_WSS, DEFAULT_RPC_WSS);
    let https = entries(env, RPC_HTTPS, DEFAULT_RPC_HTTPS);
    if sockets.len() > MAX_PROVIDERS {
        return Err(invalid(
            RPC_WSS,
            format!("at most {MAX_PROVIDERS} providers"),
        ));
    }
    if sockets.len() != https.len() {
        return Err(invalid(
            RPC_HTTPS,
            format!(
                "lists {} endpoints and {RPC_WSS} {}; give one of each per provider",
                https.len(),
                sockets.len()
            ),
        ));
    }
    let hot = match value(env, RPC_HOT) {
        None => NonZeroUsize::MIN,
        Some(text) => text
            .parse::<NonZeroUsize>()
            .ok()
            .filter(|hot| hot.get() <= sockets.len())
            .ok_or_else(|| {
                invalid(
                    RPC_HOT,
                    format!(
                        "a whole number from 1 to {}, the providers listed",
                        sockets.len()
                    ),
                )
            })?,
    };
    // The chain feed fails over to one standby; a second would stop it on its first demand.
    let standbys = sockets.len().saturating_sub(hot.get());
    if standbys > 1 {
        return Err(invalid(
            RPC_HOT,
            format!(
                "leaves {standbys} of the {} providers in {RPC_WSS} and {RPC_HTTPS} standing by; \
                 at most one may, so make it at least {}",
                sockets.len(),
                sockets.len().saturating_sub(1)
            ),
        ));
    }
    let mut providers: Vec<ProviderConfig> = Vec::with_capacity(sockets.len());
    let mut shown: [Vec<String>; 2] = [Vec::new(), Vec::new()];
    for (index, (socket, http)) in sockets.iter().zip(&https).enumerate() {
        let entry = format!("entry {}", index.saturating_add(1));
        let wss = endpoint(RPC_WSS, &entry, socket, ("wss", "ws"))?;
        let https = endpoint(RPC_HTTPS, &entry, http, ("https", "http"))?;
        let taken: Vec<&str> = providers
            .iter()
            .map(|known| known.name().as_str())
            .collect();
        let name = provider_name(&wss, index, &taken)
            .map_err(|_| invalid(RPC_WSS, format!("{entry}: cannot name the provider")))?;
        let role = if index < hot.get() {
            ProviderRole::Hot
        } else {
            ProviderRole::Standby
        };
        shown[0].push(format!("{} ({})", name.as_str(), wss.scheme()));
        shown[1].push(format!("{} ({})", name.as_str(), https.scheme()));
        let keyed = carries_key(&wss) && carries_key(&https);
        let drpc = is_drpc(&wss) || is_drpc(&https);
        let config = ProviderConfig::new(name, role, wss, https)
            .map_err(|error| invalid(RPC_WSS, format!("{entry}: {error}")))?;
        let config = if keyed {
            config.with_access(Access::Keyed)
        } else if drpc {
            config
                .with_compute_units(DRPC_FREE)
                .with_log_range(DRPC_FREE_LOG_RANGE)
        } else {
            config
        };
        providers.push(config);
    }
    Ok((providers, shown.map(|origins| origins.join(","))))
}

/// `set`, set without `unset`.
fn alone(set: &'static str, unset: &str) -> ConfigError {
    invalid(
        set,
        format!(
            "set without {unset}; set both lists, one endpoint of each per provider, or neither"
        ),
    )
}

/// Whether `url` carries a key where one can be established: user info, a non-empty path
/// segment, or a query parameter with a non-empty value.
fn carries_key(url: &Url) -> bool {
    !url.username().is_empty()
        || url.password().is_some_and(|password| !password.is_empty())
        || url
            .path_segments()
            .is_some_and(|mut segments| segments.any(|segment| !segment.is_empty()))
        || url.query_pairs().any(|(_, value)| !value.is_empty())
}

/// Whether `url` is dRPC's.
fn is_drpc(url: &Url) -> bool {
    url.host_str()
        .is_some_and(|host| host == "drpc.org" || host.ends_with(".drpc.org"))
}

/// A provider's name for logs and the health page: `publicnode` and `drpc` by host, otherwise
/// `rpc-<position>`, never the host itself, which some providers make from the key; a name taken
/// already gets its position appended.
fn provider_name(
    url: &Url,
    index: usize,
    taken: &[&str],
) -> Result<ProviderName, polyzing_sources::chain::InvalidProviderName> {
    let position = index.saturating_add(1);
    let host = url.host_str().unwrap_or_default();
    let known = [("publicnode.com", "publicnode"), ("drpc.org", "drpc")]
        .into_iter()
        .find(|(domain, _)| host == *domain || host.ends_with(&format!(".{domain}")))
        .map(|(_, label)| label);
    let name = match known {
        Some(label) if !taken.contains(&label) => label.to_owned(),
        Some(label) => format!("{label}-{position}"),
        None => format!("rpc-{position}"),
    };
    ProviderName::new(&name)
}

/// `variable`'s URL as an http(s) origin, `https` off loopback.
fn origin(env: &Env, variable: &'static str, default: &str) -> Result<Url, ConfigError> {
    let url = endpoint(
        variable,
        "the URL",
        value(env, variable).unwrap_or(default),
        ("https", "http"),
    )?;
    let bare = url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && matches!(url.path(), "" | "/");
    if !bare {
        return Err(invalid(
            variable,
            "an origin only: no path, query or user info",
        ));
    }
    Ok(url)
}

/// `variable`'s socket URL, `wss` off loopback, with no query or user info.
fn socket(env: &Env, variable: &'static str, default: &str) -> Result<Url, ConfigError> {
    let url = endpoint(
        variable,
        "the URL",
        value(env, variable).unwrap_or(default),
        ("wss", "ws"),
    )?;
    if !url.username().is_empty() || url.password().is_some() || url.query().is_some() {
        return Err(invalid(variable, "no query or user info"));
    }
    Ok(url)
}

/// The registry in the file at `path`. Blocking: config is read once at startup.
fn read_contracts(path: &Path) -> Result<ContractRegistry, ConfigError> {
    let unreadable = |source| ConfigError::Unreadable {
        variable: CONTRACTS_FILE,
        source,
    };
    // Checked before the open, which would block on a FIFO.
    if !std::fs::metadata(path).map_err(unreadable)?.is_file() {
        return Err(invalid(CONTRACTS_FILE, "not a regular file"));
    }
    let mut text = String::new();
    let limit = u64::try_from(MAX_CONTRACTS_FILE_BYTES.saturating_add(1)).unwrap_or(u64::MAX);
    std::fs::File::open(path)
        .map_err(unreadable)?
        .take(limit)
        .read_to_string(&mut text)
        .map_err(unreadable)?;
    if text.len() > MAX_CONTRACTS_FILE_BYTES {
        return Err(invalid(
            CONTRACTS_FILE,
            format!("the file is longer than {MAX_CONTRACTS_FILE_BYTES} bytes"),
        ));
    }
    let registry = ContractRegistry::from_json(&text)
        .map_err(|error| invalid(CONTRACTS_FILE, error.to_string()))?;
    // The Data API failover and reconciler stand an exchange of each protocol in for a row's
    // leg, so serve refuses a registry without one, even with every part switched off.
    for protocol in [ProtocolVersion::CtfV1, ProtocolVersion::PmV2] {
        let role = ContractRole::Exchange(protocol);
        if !registry
            .contracts()
            .iter()
            .any(|contract| contract.role == role)
        {
            let name = protocol_name(protocol);
            return Err(invalid(
                CONTRACTS_FILE,
                format!("no exchange with protocol {name}; list one of each, ctf_v1 and pm_v2"),
            ));
        }
    }
    Ok(registry)
}

/// `protocol` as the contracts file writes it.
const fn protocol_name(protocol: ProtocolVersion) -> &'static str {
    match protocol {
        ProtocolVersion::CtfV1 => "ctf_v1",
        ProtocolVersion::PmV2 => "pm_v2",
    }
}

#[cfg(test)]
mod tests {
    use polyzing_testkit::tempdir::TempDir;

    use super::*;

    fn parse(pairs: &[(&str, &str)]) -> Result<SourcesConfig, ConfigError> {
        SourcesConfig::from_env(&Env::from_pairs(pairs.iter().copied()))
    }

    fn refused(pairs: &[(&str, &str)]) -> String {
        parse(pairs).unwrap_err().to_string()
    }

    fn shown(config: &SourcesConfig, variable: &str) -> String {
        config
            .redacted()
            .into_iter()
            .find(|line| line.variable == variable)
            .unwrap()
            .value
    }

    #[test]
    fn defaults_are_polymarket_publicnode_and_drpc_with_every_part_allowed() {
        let config = parse(&[]).unwrap();
        assert!(config.off.is_empty());
        assert_eq!(
            config.data_api_url.as_str(),
            "https://data-api.polymarket.com/"
        );
        assert_eq!(config.clob_ws_url.as_str(), DEFAULT_CLOB_WS_URL);
        assert_eq!(config.contracts, ContractRegistry::polygon());
        assert_eq!(shown(&config, SOURCES), "auto");
        assert_eq!(shown(&config, RPC_HOT), "1");
        // Blank is unset.
        let blank = parse(&[(SOURCES, " "), (RPC_WSS, ""), (RPC_HOT, "")]).unwrap();
        assert!(blank.off.is_empty());
        assert_eq!(blank.providers.len(), 2);
    }

    #[test]
    fn sources_can_only_switch_parts_off() {
        let none = parse(&[(SOURCES, "none")]).unwrap();
        assert_eq!(none.off, SourcePart::ALL.into_iter().collect());
        assert_eq!(shown(&none, SOURCES), "none");
        let some = parse(&[(SOURCES, "clob_lifecycle, gamma_catalogue,clob_lifecycle")]).unwrap();
        assert_eq!(some.off.len(), SourcePart::ALL.len() - 2);
        assert!(!some.off.contains(&SourcePart::GammaCatalogue));
        assert!(!some.off.contains(&SourcePart::ClobLifecycle));
        assert_eq!(shown(&some, SOURCES), "gamma_catalogue,clob_lifecycle");
        for bad in ["chain", "auto,none", "gamma_catalogue,", "ALL"] {
            assert!(refused(&[(SOURCES, bad)]).starts_with(SOURCES), "{bad}");
        }
    }

    #[test]
    fn rpc_lists_pair_up_and_never_show_their_keys() {
        let keyed = parse(&[
            (
                RPC_WSS,
                "wss://polygon.example.com/v2/k3y,wss://polygon.drpc.org",
            ),
            (
                RPC_HTTPS,
                "https://polygon.example.com/v2/k3y,https://polygon.drpc.org",
            ),
        ])
        .unwrap();
        let names: Vec<&str> = keyed
            .providers
            .iter()
            .map(|provider| provider.name().as_str())
            .collect();
        assert_eq!(names, ["rpc-1", "drpc"]);
        assert_eq!(keyed.providers[0].access(), Access::Keyed);
        let shown_wss = shown(&keyed, RPC_WSS);
        assert_eq!(shown_wss, "rpc-1 (wss),drpc (wss)");
        let debug = format!("{keyed:?}");
        assert!(!debug.contains("k3y"), "{debug}");
        assert!(!debug.contains("example.com"), "{debug}");
        // A second keyless dRPC endpoint gets its own name and the plan too.
        let twice = parse(&[
            (RPC_WSS, "wss://polygon.drpc.org,wss://polygon.drpc.org"),
            (
                RPC_HTTPS,
                "https://polygon.drpc.org,https://polygon.drpc.org",
            ),
        ])
        .unwrap();
        let names: Vec<&str> = twice
            .providers
            .iter()
            .map(|provider| provider.name().as_str())
            .collect();
        assert_eq!(names, ["drpc", "drpc-2"]);
        assert!(
            twice
                .providers
                .iter()
                .all(|provider| provider.compute_units() == Some(DRPC_FREE))
        );
        let short = refused(&[
            (RPC_WSS, "wss://a.example.com"),
            (RPC_HTTPS, "https://a.example.com,https://b.example.com"),
        ]);
        assert!(short.starts_with(RPC_HTTPS), "{short}");
        let many = ["wss://a.example.com"; MAX_PROVIDERS + 1].join(",");
        assert!(refused(&[(RPC_WSS, many.as_str())]).starts_with(RPC_WSS));
        for bad in ["not a url", "ftp://a.example.com", "wss://"] {
            let text = refused(&[(RPC_WSS, bad), (RPC_HTTPS, "https://a.example.com")]);
            assert!(text.starts_with(RPC_WSS), "{bad}: {text}");
        }
    }

    #[test]
    fn at_most_one_provider_stands_by() {
        let three_wss = "wss://a.example.com,wss://b.example.com,wss://c.example.com";
        let three_https = "https://a.example.com,https://b.example.com,https://c.example.com";
        let three = [(RPC_WSS, three_wss), (RPC_HTTPS, three_https)];
        let text = refused(&three);
        assert!(text.starts_with(RPC_HOT), "{text}");
        assert!(text.contains(RPC_WSS) && text.contains(RPC_HTTPS), "{text}");
        assert!(!text.contains("example.com"), "{text}");
        for (hot, standbys) in [("2", 1), ("3", 0)] {
            let config = parse(&[three[0], three[1], (RPC_HOT, hot)]).unwrap();
            let standing_by = config
                .providers
                .iter()
                .filter(|provider| provider.role() == ProviderRole::Standby)
                .count();
            assert_eq!(standing_by, standbys, "{hot}");
        }
    }

    #[test]
    fn polymarket_urls_are_secure_origins_off_loopback() {
        let fakes = parse(&[
            (DATA_API_URL, "http://127.0.0.1:18001"),
            (CLOB_WS_URL, "ws://127.0.0.1:18002/ws/market"),
        ])
        .unwrap();
        assert_eq!(fakes.data_api_url.as_str(), "http://127.0.0.1:18001/");
        for (variable, bad) in [
            (DATA_API_URL, "http://data-api.polymarket.com"),
            (GAMMA_URL, "https://gamma-api.polymarket.com/markets"),
            (CLOB_URL, "https://user:pw@clob.polymarket.com"),
            (
                CLOB_WS_URL,
                "ws://ws-subscriptions-clob.polymarket.com/ws/market",
            ),
            (
                CLOB_WS_URL,
                "wss://ws-subscriptions-clob.polymarket.com/ws/market?k=1",
            ),
            (GAMMA_URL, "wss://gamma-api.polymarket.com"),
        ] {
            let text = refused(&[(variable, bad)]);
            assert!(text.starts_with(variable), "{bad}: {text}");
            assert!(!text.contains("pw@"), "{text}");
        }
    }

    #[test]
    fn a_contracts_file_needs_an_exchange_of_each_protocol() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("contracts.json");
        let path_text = path.to_str().unwrap();
        let ctf = r#"{"name": "CTF Exchange", "address": "0xE111180000d2663C0091e4f400237545B87B996B", "role": "exchange", "protocol": "ctf_v1"}"#;
        let v3 = r#"{"name": "ExchangeV3", "address": "0xe3333700cA9d93003F00f0F71f8515005F6c00Aa", "role": "exchange", "protocol": "pm_v2"}"#;
        // A ledger of the protocol is no exchange of it.
        let ledger = r#"{"name": "PositionManager", "address": "0x006F54F7f9A22e0000CC2AB60031000000ae9fEF", "role": "ledger", "protocol": "pm_v2"}"#;
        for (missing, entries) in [
            ("pm_v2", vec![ctf]),
            ("pm_v2", vec![ctf, ledger]),
            ("ctf_v1", vec![v3]),
        ] {
            let file = format!(r#"{{"contracts": [{}]}}"#, entries.join(","));
            std::fs::write(&path, &file).unwrap();
            let text = refused(&[(CONTRACTS_FILE, path_text)]);
            assert!(text.starts_with(CONTRACTS_FILE), "{file}: {text}");
            assert!(text.contains(missing), "{file}: {text}");
        }
        std::fs::write(&path, format!(r#"{{"contracts": [{v3}, {ctf}]}}"#)).unwrap();
        assert!(parse(&[(CONTRACTS_FILE, path_text)]).is_ok());
    }

    #[test]
    fn a_contracts_file_replaces_the_registry_or_is_refused() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("contracts.json");
        let text = r#"{"contracts": [{"name": "CTF Exchange", "address": "0xE111180000d2663C0091e4f400237545B87B996B", "role": "exchange", "protocol": "ctf_v1"}, {"name": "ExchangeV3", "address": "0xe3333700cA9d93003F00f0F71f8515005F6c00Aa", "role": "exchange", "protocol": "pm_v2"}]}"#;
        std::fs::write(&path, text).unwrap();
        let path_text = path.to_str().unwrap();
        let config = parse(&[(CONTRACTS_FILE, path_text)]).unwrap();
        assert_eq!(config.contracts.contracts().len(), 2);
        assert_eq!(shown(&config, CONTRACTS_FILE), path_text);
        std::fs::write(&path, r#"{"contracts": []}"#).unwrap();
        assert!(refused(&[(CONTRACTS_FILE, path_text)]).starts_with(CONTRACTS_FILE));
        std::fs::write(&path, vec![b' '; MAX_CONTRACTS_FILE_BYTES + 1]).unwrap();
        assert!(refused(&[(CONTRACTS_FILE, path_text)]).contains("longer than"));
        let missing = dir.path().join("absent.json");
        assert!(matches!(
            parse(&[(CONTRACTS_FILE, missing.to_str().unwrap())]),
            Err(ConfigError::Unreadable {
                variable: CONTRACTS_FILE,
                ..
            })
        ));
        assert!(
            refused(&[(CONTRACTS_FILE, dir.path().to_str().unwrap())]).contains("regular file")
        );
    }
}
