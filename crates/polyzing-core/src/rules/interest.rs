//! What compiled rule sets need from sources (A §3.12).
//!
//! Each Polymarket source part runs only while an active or shadow rule needs it: taker trades
//! (S1) for trade rules on markets, tokens, tags or `any`; wallet activity (S2, S3, seeding,
//! audits and the wallet reconciler) for rules on followed wallets; resolutions (S4) for
//! position and resolution rules; CLOB book shards for detector rules and the token-less
//! lifecycle socket for market rules; the Gamma catalogue for every Polymarket rule. Connector
//! and system rules need none, so a connector-only install opens no Polymarket connection.

use std::collections::{BTreeMap, BTreeSet};

use crate::ids::{ConditionId, TokenId, Wallet};
use crate::rules::compile::{CompiledTrigger, Selector};
use crate::rules::index::{CompiledSet, Member};

/// The wallets, tokens and markets that active and shadow rules need, with refcounts, and the
/// source parts that must run for them. Empty for an empty set.
///
/// A refcount is the number of the set's rules that select the subject, by id or through a
/// list. The engine adds the sets of every tenant into the instance's interest (U13).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SourceInterest {
    /// The source parts that must run.
    pub parts: BTreeSet<SourcePart>,
    /// The followed wallets whose fills and transfers wallet activity watches.
    pub wallets: BTreeMap<Wallet, u32>,
    /// The tokens whose books detector rules watch.
    pub tokens: BTreeMap<TokenId, u32>,
    /// The markets whose resolution stages resolution rules watch.
    pub markets: BTreeMap<ConditionId, u32>,
}

/// A part of the Polymarket sources that runs on demand (A §3.12).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SourcePart {
    /// Chain subscription S1: every taker leg, for trade rules not narrowed to wallets.
    TakerTrades,
    /// S2 and S3, seeding, audits and the wallet reconciler, for the followed wallets.
    WalletActivity,
    /// S4 and the Data API resolutions poller.
    Resolutions,
    /// CLOB book shards, for the detector tokens.
    BookShards,
    /// The token-less CLOB lifecycle socket: new markets and resolutions.
    Lifecycle,
    /// The Gamma market catalogue.
    Catalogue,
}

impl SourceInterest {
    fn count<T: Member>(counts: &mut BTreeMap<T, u32>, set: &CompiledSet, selector: &Selector<T>) {
        for value in set.values(selector) {
            let count = counts.entry(value).or_default();
            *count = count.saturating_add(1);
        }
    }
}

impl CompiledSet {
    /// What the set's rules, active and shadow alike, need from sources (A §3.12).
    #[must_use]
    pub fn interest(&self) -> SourceInterest {
        let mut interest = SourceInterest::default();
        for rule in self.rules() {
            let parts: &[SourcePart] = match &rule.rule.trigger {
                CompiledTrigger::Trade { wallets, .. } => match wallets {
                    Some(wallets @ (Selector::Ids(_) | Selector::List(_))) => {
                        SourceInterest::count(&mut interest.wallets, self, wallets);
                        &[SourcePart::WalletActivity, SourcePart::Catalogue]
                    }
                    None | Some(Selector::Any) => &[SourcePart::TakerTrades, SourcePart::Catalogue],
                },
                CompiledTrigger::PositionChanged { wallets, .. } => {
                    SourceInterest::count(&mut interest.wallets, self, wallets);
                    &[
                        SourcePart::WalletActivity,
                        SourcePart::Resolutions,
                        SourcePart::Catalogue,
                    ]
                }
                CompiledTrigger::BookPriceMove { tokens, .. }
                | CompiledTrigger::BookDepthChange { tokens, .. } => {
                    SourceInterest::count(&mut interest.tokens, self, tokens);
                    &[SourcePart::BookShards, SourcePart::Catalogue]
                }
                CompiledTrigger::MarketCreated { .. } => {
                    &[SourcePart::Lifecycle, SourcePart::Catalogue]
                }
                CompiledTrigger::MarketResolution { markets, .. } => {
                    if let Some(markets) = markets {
                        SourceInterest::count(&mut interest.markets, self, markets);
                    }
                    &[
                        SourcePart::Lifecycle,
                        SourcePart::Resolutions,
                        SourcePart::Catalogue,
                    ]
                }
                CompiledTrigger::Connector { .. } | CompiledTrigger::System { .. } => &[],
            };
            interest.parts.extend(parts.iter().copied());
        }
        interest
    }
}
