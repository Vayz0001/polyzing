//! Webhook egress: `POLYZING_WEBHOOK_ALLOWED_CIDRS`, the admin-only CIDR allowlist inside which
//! webhooks may use plain http, with a startup warning; tests point at loopback through it
//! (A §13).
//!
//! The value is a comma-separated list of blocks such as `127.0.0.1/32,fd00::/8`; spaces around an
//! entry are ignored, and an unset or blank variable is an empty allowlist. Every entry needs its
//! prefix length and no bits set past it, so a slip such as `10.0.0.1/8` is refused rather than
//! read as `10.0.0.0/8`. A block listed twice counts once. The egress policy built from it logs
//! the startup warning (`polyzing_net::egress`).
//!
//! Frozen by U00b3: the names, and the signatures of `from_env` and `redacted`.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use super::{ConfigError, ConfigLine, Env};

/// Whether this section is built: it is parsed only while true.
pub const BUILT: bool = true;

/// The variable naming the allowlist.
pub const ALLOWED_CIDRS: &str = "POLYZING_WEBHOOK_ALLOWED_CIDRS";

/// Webhook egress.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WebhooksConfig {
    /// The blocks inside which webhooks may use plain http and reach private addresses, in the
    /// order given; empty unless the admin set some.
    pub allowed_cidrs: Vec<Cidr>,
}

/// An IP block: a network address with no bits set past its prefix length.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Cidr {
    network: IpAddr,
    prefix_len: u8,
}

impl Cidr {
    /// The network address.
    #[must_use]
    pub const fn network(self) -> IpAddr {
        self.network
    }

    /// The prefix length: 0 to 32 for IPv4, 0 to 128 for IPv6.
    #[must_use]
    pub const fn prefix_len(self) -> u8 {
        self.prefix_len
    }
}

/// Why a block was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CidrError {
    /// Not an address, a `/` and a prefix length.
    #[error("expected an address and a prefix length, such as 10.0.0.0/8")]
    Form,
    /// The address part is not an IPv4 or IPv6 address.
    #[error("not an IP address")]
    Address,
    /// The prefix length is not a plain decimal within the address's bits.
    #[error("the prefix length is not a number from 0 to {max}")]
    PrefixLen {
        /// The address's bits.
        max: u8,
    },
    /// Bits are set past the prefix length.
    #[error("bits are set past the prefix length")]
    HostBits,
}

impl FromStr for Cidr {
    type Err = CidrError;

    fn from_str(text: &str) -> Result<Self, CidrError> {
        let (address, prefix_len) = text.split_once('/').ok_or(CidrError::Form)?;
        let network: IpAddr = address.parse().map_err(|_| CidrError::Address)?;
        let (bits, max) = match network {
            IpAddr::V4(v4) => (u128::from(u32::from(v4)), 32),
            IpAddr::V6(v6) => (u128::from(v6), 128),
        };
        let canonical = !prefix_len.is_empty()
            && prefix_len.bytes().all(|byte| byte.is_ascii_digit())
            && (prefix_len == "0" || !prefix_len.starts_with('0'));
        let prefix_len = prefix_len
            .parse::<u8>()
            .ok()
            .filter(|len| canonical && *len <= max)
            .ok_or(CidrError::PrefixLen { max })?;
        let host_bits = u128::MAX
            .checked_shr(u32::from(prefix_len) + 128 - u32::from(max))
            .unwrap_or(0);
        if bits & host_bits != 0 {
            return Err(CidrError::HostBits);
        }
        Ok(Self {
            network,
            prefix_len,
        })
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

impl WebhooksConfig {
    /// Parses the section from `env`.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] naming the first invalid variable.
    pub fn from_env(env: &Env) -> Result<Self, ConfigError> {
        let value = env.get(ALLOWED_CIDRS).unwrap_or_default();
        if value.trim().is_empty() {
            return Ok(Self::default());
        }
        let mut allowed_cidrs: Vec<Cidr> = Vec::new();
        for entry in value.split(',').map(str::trim) {
            let cidr = entry.parse().map_err(|error| ConfigError::Invalid {
                variable: ALLOWED_CIDRS,
                reason: if entry.is_empty() {
                    "an entry is empty".to_owned()
                } else {
                    format!("{entry:?}: {error}")
                },
            })?;
            if !allowed_cidrs.contains(&cidr) {
                allowed_cidrs.push(cidr);
            }
        }
        Ok(Self { allowed_cidrs })
    }

    /// The section's variables for `polyzing config check`, secrets redacted: the allowlist,
    /// which is no secret, comma-separated, and empty when unset.
    #[must_use]
    pub fn redacted(&self) -> Vec<ConfigLine> {
        let blocks: Vec<String> = self.allowed_cidrs.iter().map(ToString::to_string).collect();
        vec![ConfigLine {
            variable: ALLOWED_CIDRS,
            value: blocks.join(","),
        }]
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    fn parsed(value: &str) -> Result<WebhooksConfig, ConfigError> {
        WebhooksConfig::from_env(&Env::from_pairs([(ALLOWED_CIDRS, value)]))
    }

    fn shown(config: &WebhooksConfig) -> Vec<String> {
        config
            .allowed_cidrs
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    #[test]
    fn unset_or_blank_is_an_empty_allowlist() {
        let unset = WebhooksConfig::from_env(&Env::default()).unwrap();
        assert!(unset.allowed_cidrs.is_empty());
        for blank in ["", "  ", "\t"] {
            assert!(parsed(blank).unwrap().allowed_cidrs.is_empty(), "{blank:?}");
        }
    }

    #[test]
    fn a_list_of_blocks_parses_in_order_with_duplicates_once() {
        let config =
            parsed(" 127.0.0.1/32, fd00::/8,10.0.0.0/8 ,127.0.0.1/32,::/0,0.0.0.0/0").unwrap();
        assert_eq!(
            shown(&config),
            [
                "127.0.0.1/32",
                "fd00::/8",
                "10.0.0.0/8",
                "::/0",
                "0.0.0.0/0"
            ]
        );
        let first = config.allowed_cidrs[0];
        assert_eq!(first.network(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(first.prefix_len(), 32);
        let mapped = parsed("::ffff:127.0.0.1/128").unwrap();
        assert_eq!(
            mapped.allowed_cidrs[0].network(),
            IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped())
        );
        assert_eq!(shown(&parsed("::1/128").unwrap()), ["::1/128"]);
        assert_eq!(
            parsed("2001:DB8::/32").unwrap().allowed_cidrs[0].network(),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0))
        );
    }

    #[test]
    fn malformed_blocks_are_refused_naming_the_variable() {
        let bad = [
            "127.0.0.1",
            "127.0.0.1/",
            "/8",
            "10.0.0.0/33",
            "::/129",
            "10.0.0.0/08",
            "10.0.0.0/-8",
            "10.0.0.0/+8",
            "10.0.0.0/ 8",
            "10.0.0.1/8",
            "fd00::1/8",
            "010.0.0.0/8",
            "10.0.0/8",
            "fe80::1%eth0/64",
            "localhost/32",
            "10.0.0.0/8/8",
            "10.0.0.0/8,",
            ",10.0.0.0/8",
            "10.0.0.0/8,,127.0.0.1/32",
            "10.0.0.0/8;127.0.0.1/32",
        ];
        for value in bad {
            let error = parsed(value).unwrap_err();
            assert!(
                matches!(
                    error,
                    ConfigError::Invalid {
                        variable: ALLOWED_CIDRS,
                        ..
                    }
                ),
                "{value:?}: {error:?}"
            );
            assert!(error.to_string().starts_with(ALLOWED_CIDRS), "{error}");
        }
    }

    #[test]
    fn config_check_shows_the_effective_allowlist() {
        let config = parsed("127.0.0.1/32, fd00::/8").unwrap();
        assert_eq!(
            config.redacted(),
            [ConfigLine {
                variable: ALLOWED_CIDRS,
                value: "127.0.0.1/32,fd00::/8".to_owned(),
            }]
        );
        assert_eq!(
            WebhooksConfig::default().redacted(),
            [ConfigLine {
                variable: ALLOWED_CIDRS,
                value: String::new(),
            }]
        );
    }
}
