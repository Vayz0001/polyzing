//! The contract registry: the official contracts with their roles (the research list plus both
//! collateral adapters), a JSON override (`POLYZING_CONTRACTS_FILE`), and the diff against the
//! recorded contracts page that ./check runs (A §3.3).
//!
//! Frozen by U2C: the names and [`ContractRole`]'s variants, which positions (U33) classify by.

use std::str::FromStr;

use polyzing_core::ids::{ProtocolVersion, Wallet};
use serde::Deserialize;

/// Every contract PolyZing reads, by address, with its role.
///
/// Addresses are unique. Lookups scan the list: it holds a dozen contracts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContractRegistry {
    contracts: Vec<Contract>,
}

/// What a registry contract is, for subscriptions and position classification (A §3.3, §5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ContractRole {
    /// An exchange that emits `OrderFilled`: CTF and NegRisk CTF (`CtfV1`), ExchangeV3
    /// (`PmV2`). As a transfer's operator or counterparty it makes the transfer a trade.
    Exchange(ProtocolVersion),
    /// An ERC-1155 ledger: Conditional Tokens (`CtfV1`) or the PositionManager (`PmV2`).
    Ledger(ProtocolVersion),
    /// A V2 module (binary, neg-risk, combinatorial): mints and resolutions.
    Module,
    /// The AutoRedeemer: a transfer to it is a redeem.
    Redeemer,
    /// The Neg Risk Adapter and the two collateral adapters: redeem, merge, split or convert,
    /// settled from the transaction's receipt.
    Adapter,
    /// The V2 Router: routed splits, merges and redeems.
    Router,
}

/// One registry contract.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contract {
    /// Its name for people, as on the contracts page: 1 to 64 characters, no control
    /// characters.
    pub name: String,
    /// Its address (the proxy, for a proxied contract).
    pub address: Wallet,
    /// What it is.
    pub role: ContractRole,
}

/// The longest contract name, in characters.
const MAX_NAME_CHARS: usize = 64;

/// The default registry: [oc §A1] and both collateral adapters [rel2 Q4], as on
/// docs.polymarket.com/resources/contracts.
const POLYGON: [(&str, &str, ContractRole); 13] = [
    (
        "CTF Exchange",
        "0xE111180000d2663C0091e4f400237545B87B996B",
        ContractRole::Exchange(ProtocolVersion::CtfV1),
    ),
    (
        "Neg Risk CTF Exchange",
        "0xe2222d279d744050d28e00520010520000310F59",
        ContractRole::Exchange(ProtocolVersion::CtfV1),
    ),
    (
        "ExchangeV3",
        "0xe3333700cA9d93003F00f0F71f8515005F6c00Aa",
        ContractRole::Exchange(ProtocolVersion::PmV2),
    ),
    (
        "Conditional Tokens",
        "0x4D97DCd97eC945f40cF65F87097ACe5EA0476045",
        ContractRole::Ledger(ProtocolVersion::CtfV1),
    ),
    (
        "PositionManager",
        "0x006F54F7f9A22e0000CC2AB60031000000ae9fEF",
        ContractRole::Ledger(ProtocolVersion::PmV2),
    ),
    (
        "BinaryModule",
        "0x1000008dD9001B968442c1000017eaE6E0dA00Ba",
        ContractRole::Module,
    ),
    (
        "NegRiskModule",
        "0x200000900045e3B6259600682756002200028933",
        ContractRole::Module,
    ),
    (
        "CombinatorialModule",
        "0x30000034706C7d8e12009DAB006Be20000c031A8",
        ContractRole::Module,
    ),
    (
        "AutoRedeemer",
        "0xa1200000d0002264C9a1698e001292D00E1b00af",
        ContractRole::Redeemer,
    ),
    (
        "Neg Risk Adapter",
        "0xd91E80cF2E7be2e162c6513ceD06f1dD0dA35296",
        ContractRole::Adapter,
    ),
    (
        "CtfCollateralAdapter",
        "0xAdA100Db00Ca00073811820692005400218FcE1f",
        ContractRole::Adapter,
    ),
    (
        "NegRiskCtfCollateralAdapter",
        "0xadA2005600Dec949baf300f4C6120000bDB6eAab",
        ContractRole::Adapter,
    ),
    (
        "Router",
        "0x12121212006e4CD160D18e3f00711DA5c3372600",
        ContractRole::Router,
    ),
];

/// Contracts on the page that PolyZing deliberately does not read, with the reason. The diff
/// reports any other page contract missing from the registry, so a new exchange, ledger or module
/// on the page fails ./check until it is added here or to the registry.
pub const NOT_READ: [(&str, &str); 16] = [
    (
        "0xC011a7E12a19f7B1f670d46F03B03f3342E82DFB",
        "pUSD: collateral, not positions",
    ),
    (
        "0xCe84E053301A82937F90ee2C2c1889cAb1db25dE",
        "pUSD implementation",
    ),
    (
        "0x93070a847efEf7F70739046A929D47a521F5B8ee",
        "CollateralOnramp: collateral",
    ),
    (
        "0x2957922Eb93258b93368531d39fAcCA3B4dC5854",
        "CollateralOfframp: collateral",
    ),
    (
        "0xebC2459Ec962869ca4c0bd1E06368272732BCb08",
        "PermissionedRamp: collateral",
    ),
    (
        "0x00000000000Fb5C9ADea0298D729A0CB3823Cc07",
        "Deposit Wallet Factory: wallet creation",
    ),
    (
        "0x7A18EDfe055488A3128f01F563e5B479D92ffc3a",
        "Deposit Wallet Beacon: wallet creation",
    ),
    (
        "0xaacfeea03eb1561c4e67d661e40682bd20e3541b",
        "Gnosis Safe Factory: wallet creation",
    ),
    (
        "0xaB45c5A4B0c941a2F231C04C3f49182e1A254052",
        "Proxy Factory: wallet creation",
    ),
    (
        "0x6A9D222616C90FcA5754cd1333cFD9b7fb6a4F74",
        "UMA adapter: CTF resolutions arrive as Conditional Tokens events",
    ),
    (
        "0xCB1822859cEF82Cd2Eb4E6276C7916e692995130",
        "UMA adapter v1: CTF resolutions arrive as Conditional Tokens events",
    ),
    (
        "0x157Ce2d672854c848c9b79C49a8Cc6cc89176a49",
        "UMA adapter v3.1: CTF resolutions arrive as Conditional Tokens events",
    ),
    (
        "0x0A0a0A0A8B00C51b7D810501b03F230028C04a87",
        "OracleAggregator: V2 resolutions arrive as module events",
    ),
    (
        "0x000012e0009c84078c4924fba808A41b9f67527f",
        "OOReporterModule: reports to the OracleAggregator",
    ),
    (
        "0xc12EC12E0000326890Ca5560dEf5EB5C22b16814",
        "ChainlinkReporterModule: reports to the OracleAggregator",
    ),
    (
        "0x8Ef9D6d668798b1f363b305D916F30739d2b0419",
        "EOAReporterModule: reports to the OracleAggregator",
    ),
];

/// Why a contracts file was refused.
#[derive(Debug, thiserror::Error)]
pub enum RegistryError {
    /// Not JSON of the expected shape: unknown fields, a bad address, role or protocol.
    #[error("contracts file: {0}")]
    Json(#[from] serde_json::Error),
    /// The file lists no contracts.
    #[error("contracts file lists no contracts")]
    Empty,
    /// A name that is empty, too long or has a control character.
    #[error("contract {index}: a name is 1 to 64 characters without control characters")]
    BadName {
        /// The entry's position in the file, from 0.
        index: usize,
    },
    /// An exchange or ledger without its protocol.
    #[error("contract {name}: an exchange or ledger needs a protocol")]
    MissingProtocol {
        /// The entry's name.
        name: String,
    },
    /// A protocol on a role that has none.
    #[error("contract {name}: only exchanges and ledgers have a protocol")]
    UnexpectedProtocol {
        /// The entry's name.
        name: String,
    },
    /// Two entries with one address.
    #[error("contract address {0} is listed twice")]
    DuplicateAddress(Wallet),
}

/// The contracts file: `{"contracts": [{"name", "address", "role", "protocol"?}]}`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContractsFile {
    contracts: Vec<ContractEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContractEntry {
    name: String,
    address: Wallet,
    role: RoleName,
    protocol: Option<ProtocolName>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RoleName {
    Exchange,
    Ledger,
    Module,
    Redeemer,
    Adapter,
    Router,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ProtocolName {
    CtfV1,
    PmV2,
}

impl ContractRegistry {
    /// The default registry for Polygon PoS.
    #[must_use]
    pub fn polygon() -> Self {
        let contracts = POLYGON
            .iter()
            .filter_map(|(name, address, role)| {
                Wallet::from_str(address).ok().map(|address| Contract {
                    name: (*name).to_owned(),
                    address,
                    role: *role,
                })
            })
            .collect();
        Self { contracts }
    }

    /// The registry a contracts file describes. The file replaces the defaults whole, so it
    /// lists every contract to read. Roles are `exchange`, `ledger`, `module`, `redeemer`,
    /// `adapter` and `router`; exchanges and ledgers also name their `protocol`, `ctf_v1` or
    /// `pm_v2`.
    ///
    /// # Errors
    ///
    /// [`RegistryError`] naming the first problem.
    pub fn from_json(text: &str) -> Result<Self, RegistryError> {
        let file: ContractsFile = serde_json::from_str(text)?;
        if file.contracts.is_empty() {
            return Err(RegistryError::Empty);
        }
        let mut contracts: Vec<Contract> = Vec::with_capacity(file.contracts.len());
        for (index, entry) in file.contracts.into_iter().enumerate() {
            let contract = entry.into_contract(index)?;
            if contracts
                .iter()
                .any(|known| known.address == contract.address)
            {
                return Err(RegistryError::DuplicateAddress(contract.address));
            }
            contracts.push(contract);
        }
        Ok(Self { contracts })
    }

    /// The role of the contract at `address`, if it is in the registry.
    #[must_use]
    pub fn role(&self, address: &Wallet) -> Option<ContractRole> {
        self.contracts
            .iter()
            .find(|contract| contract.address == *address)
            .map(|contract| contract.role)
    }

    /// Every contract, in registry order.
    #[must_use]
    pub fn contracts(&self) -> &[Contract] {
        &self.contracts
    }

    /// The differences between this registry and the contracts page `page` (the Markdown of
    /// docs.polymarket.com/resources/contracts): registry contracts the page no longer lists, and
    /// page contracts that are neither in the registry nor in [`NOT_READ`].
    #[must_use]
    pub fn diff_against_page(&self, page: &str) -> RegistryDiff {
        let listed = page_contracts(page);
        let not_read: Vec<Wallet> = NOT_READ
            .iter()
            .filter_map(|(address, _)| Wallet::from_str(address).ok())
            .collect();
        let missing_from_page = self
            .contracts
            .iter()
            .filter(|contract| !listed.iter().any(|row| row.address == contract.address))
            .cloned()
            .collect();
        let unreviewed = listed
            .into_iter()
            .filter(|row| self.role(&row.address).is_none() && !not_read.contains(&row.address))
            .collect();
        RegistryDiff {
            missing_from_page,
            unreviewed,
        }
    }
}

impl ContractEntry {
    fn into_contract(self, index: usize) -> Result<Contract, RegistryError> {
        let name_ok = !self.name.is_empty()
            && self.name.chars().count() <= MAX_NAME_CHARS
            && !self.name.chars().any(char::is_control);
        if !name_ok {
            return Err(RegistryError::BadName { index });
        }
        let protocol = self.protocol.map(|protocol| match protocol {
            ProtocolName::CtfV1 => ProtocolVersion::CtfV1,
            ProtocolName::PmV2 => ProtocolVersion::PmV2,
        });
        let role = match (self.role, protocol) {
            (RoleName::Exchange, Some(protocol)) => ContractRole::Exchange(protocol),
            (RoleName::Ledger, Some(protocol)) => ContractRole::Ledger(protocol),
            (RoleName::Exchange | RoleName::Ledger, None) => {
                return Err(RegistryError::MissingProtocol { name: self.name });
            }
            (_, Some(_)) => return Err(RegistryError::UnexpectedProtocol { name: self.name }),
            (RoleName::Module, None) => ContractRole::Module,
            (RoleName::Redeemer, None) => ContractRole::Redeemer,
            (RoleName::Adapter, None) => ContractRole::Adapter,
            (RoleName::Router, None) => ContractRole::Router,
        };
        Ok(Contract {
            name: self.name,
            address: self.address,
            role,
        })
    }
}

/// A contract row of the contracts page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PageContract {
    /// The row's first cell.
    pub name: String,
    /// The row's first address: the proxy where the row also lists an implementation.
    pub address: Wallet,
}

/// What [`ContractRegistry::diff_against_page`] found. Empty when the two agree.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RegistryDiff {
    /// Registry contracts the page does not list.
    pub missing_from_page: Vec<Contract>,
    /// Page contracts in neither the registry nor [`NOT_READ`].
    pub unreviewed: Vec<PageContract>,
}

impl RegistryDiff {
    /// Whether the registry and the page agree.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.missing_from_page.is_empty() && self.unreviewed.is_empty()
    }
}

/// The contract rows of the contracts page's Markdown tables, one per address: a table row (a
/// line starting with `|`) whose first address in backticks is the contract's.
#[must_use]
pub fn page_contracts(page: &str) -> Vec<PageContract> {
    let mut rows: Vec<PageContract> = Vec::new();
    for line in page.lines().map(str::trim) {
        let Some(cells) = line.strip_prefix('|') else {
            continue;
        };
        let Some(address) = first_address(cells) else {
            continue;
        };
        if rows.iter().any(|row| row.address == address) {
            continue;
        }
        let name = cells
            .split('|')
            .next()
            .unwrap_or_default()
            .trim()
            .to_owned();
        rows.push(PageContract { name, address });
    }
    rows
}

/// The first backticked address (`0x` and 40 hex digits) in `text`.
fn first_address(text: &str) -> Option<Wallet> {
    text.split('`').find_map(|part| {
        let digits = part.strip_prefix("0x")?;
        (digits.len() == 40)
            .then(|| Wallet::from_str(part).ok())
            .flatten()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_default_address_parses() {
        assert_eq!(ContractRegistry::polygon().contracts().len(), POLYGON.len());
        for (address, _) in NOT_READ {
            assert!(Wallet::from_str(address).is_ok(), "{address}");
        }
    }

    #[test]
    fn page_rows_take_the_first_backticked_address() {
        let page = "| Contract | Proxy | Implementation |\n| - | - | - |\n\
            | Exchange | [`0xe3333700cA9d93003F00f0F71f8515005F6c00Aa`](https://x) | \
            [`0x641b40ec414a076b9e79E703Fc7BF4EBEC248Bb7`](https://x) |\n\
            Text mentioning `0xd91E80cF2E7be2e162c6513ceD06f1dD0dA35296` outside a table.\n\
            | Exchange again | `0xE3333700cA9d93003F00f0F71f8515005F6c00Aa` |";
        let rows = page_contracts(page);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, "Exchange");
        assert_eq!(
            rows[0].address,
            Wallet::from_str("0xe3333700ca9d93003f00f0f71f8515005f6c00aa").unwrap()
        );
    }
}
