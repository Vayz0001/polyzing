//! What compiled rule sets need from sources (A §3.12).
//!
//! Each Polymarket source part runs only while an active or shadow rule needs it: taker trades
//! (S1) for trade rules on markets, tokens, tags or `any`; wallet activity (S2, S3, seeding,
//! audits and the wallet reconciler) for rules on followed wallets; resolutions (S4) for
//! position and resolution rules; CLOB book shards for detector rules and the token-less
//! lifecycle socket for market rules; the Gamma catalogue for every Polymarket rule. Connector
//! and system rules need none, so a connector-only install opens no Polymarket connection.
//!
//! Book shards also need each detector rule version's [`Registration`]s, one per watched token,
//! which carry the tenant whose limits apply: [`CompiledSet::detector_registrations`] makes them,
//! and the engine adds them for every installed tenant (U45f).

use std::collections::{BTreeMap, BTreeSet};

use crate::detect::registry::{DetectorSpec, Registration};
use crate::ids::{ConditionId, TenantId, TokenId, Wallet};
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
    /// The detector registrations book shards hold, one per rule version and token, sorted by
    /// tenant, rule, version and token. [`CompiledSet::interest`] leaves it empty, since a set does
    /// not know its tenant; see [`CompiledSet::detector_registrations`].
    pub detectors: Vec<Registration>,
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

    /// The detector registrations of the set's `book.*` rules, active and shadow alike, for
    /// `tenant`: one per rule version and token its selector picks, by id or through a list,
    /// sorted by tenant, rule, version and token.
    #[must_use]
    pub fn detector_registrations(&self, tenant: TenantId) -> Vec<Registration> {
        let mut registrations = Vec::new();
        for rule in self.rules() {
            let tokens = match &rule.rule.trigger {
                CompiledTrigger::BookPriceMove { tokens, .. }
                | CompiledTrigger::BookDepthChange { tokens, .. } => tokens,
                _ => continue,
            };
            // Compile gives every book rule a window of the fixed set and a rearm, so this only
            // skips a rule built by hand; core has no log to report it to.
            let Ok(spec) = DetectorSpec::from_rule(&rule.rule) else {
                continue;
            };
            registrations.extend(self.values(tokens).into_iter().map(|token| Registration {
                tenant,
                rule_id: rule.id,
                rule_version: rule.version,
                token,
                spec,
            }));
        }
        registrations
            .sort_unstable_by_key(|one| (one.tenant, one.rule_id, one.rule_version, one.token));
        registrations
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use uuid::Uuid;

    use super::*;
    use crate::detect::price_move::PriceMove;
    use crate::detect::registry::Detector;
    use crate::detect::window::DetectorWindow;
    use crate::ids::{ConfigRevision, ListId, RuleId, RuleVersion, StateGeneration};
    use crate::money::Price;
    use crate::rules::ast::{BookPrice, ListItem, OnUnknown};
    use crate::rules::compile::{
        CompiledFrequency, CompiledRule, CompiledSeverity, FireMode, MoveDirection, Rearm,
    };
    use crate::rules::index::{ListMembers, RuleMode, SetRule};
    use crate::rules::policy::PolicySnapshot;
    use crate::severity::Severity;

    fn tenant(n: u128) -> TenantId {
        TenantId::from_uuid(Uuid::from_u128(0x7e00 + n))
    }

    fn rule_id(n: u128) -> RuleId {
        RuleId::from_uuid(Uuid::from_u128(0x5100 + n))
    }

    fn version(n: u32) -> RuleVersion {
        RuleVersion::new(n).unwrap()
    }

    fn token(n: u32) -> TokenId {
        n.to_string().parse().unwrap()
    }

    fn list(n: u128) -> ListId {
        ListId::from_uuid(Uuid::from_u128(0x7000 + n))
    }

    fn rearm() -> Rearm {
        Rearm {
            clear_after: Duration::from_secs(30),
            clear_ratio: "0.8".parse().unwrap(),
        }
    }

    fn compiled(trigger: CompiledTrigger, rearm: Option<Rearm>) -> CompiledRule {
        CompiledRule {
            any_subject: trigger.any_subject(),
            trigger,
            condition: None,
            notional_floor: None,
            frequency: CompiledFrequency {
                mode: FireMode::EveryTime,
                max_fires: None,
                max_age: None,
                rearm,
            },
            severity: CompiledSeverity::Fixed(Severity::Info),
            on_unknown: OnUnknown::Skip,
            expires_at: None,
            routes: Vec::new(),
            labels: Vec::new(),
        }
    }

    /// A best bid falling 0.05 within a minute on `tokens`.
    fn bid_falls(tokens: Selector<TokenId>) -> CompiledRule {
        compiled(
            CompiledTrigger::BookPriceMove {
                tokens,
                price: BookPrice::BestBid,
                direction: MoveDirection::Down,
                delta: Price::from_micros(50_000).unwrap(),
                window: Duration::from_secs(60),
            },
            Some(rearm()),
        )
    }

    fn spec() -> DetectorSpec {
        DetectorSpec {
            detector: Detector::PriceMove(PriceMove {
                price: BookPrice::BestBid,
                direction: MoveDirection::Down,
                delta: Price::from_micros(50_000).unwrap(),
            }),
            window: DetectorWindow::OneMinute,
            rearm: rearm(),
        }
    }

    fn set_rule(n: u128, at: u32, mode: RuleMode, rule: CompiledRule) -> SetRule {
        SetRule {
            id: rule_id(n),
            version: version(at),
            generation: StateGeneration::FIRST,
            mode,
            rule,
        }
    }

    fn set(rules: Vec<SetRule>) -> CompiledSet {
        let lists = vec![
            ListMembers {
                id: list(1),
                items: vec![ListItem::Token(token(40)), ListItem::Token(token(30))],
            },
            ListMembers {
                id: list(2),
                items: Vec::new(),
            },
        ];
        CompiledSet::build(
            ConfigRevision::new(1),
            rules,
            lists,
            PolicySnapshot::default(),
        )
        .unwrap()
    }

    /// The (rule, version, token) of each registration, in order.
    fn keys(registrations: &[Registration]) -> Vec<(RuleId, RuleVersion, TokenId)> {
        registrations
            .iter()
            .map(|one| (one.rule_id, one.rule_version, one.token))
            .collect()
    }

    #[test]
    fn an_id_selector_registers_each_token_for_the_tenant_sorted() {
        let rules = vec![set_rule(
            1,
            3,
            RuleMode::Active,
            bid_falls(Selector::Ids(vec![token(2), token(1)])),
        )];
        let registrations = set(rules).detector_registrations(tenant(1));
        let expected: Vec<Registration> = [token(1), token(2)]
            .into_iter()
            .map(|token| Registration {
                tenant: tenant(1),
                rule_id: rule_id(1),
                rule_version: version(3),
                token,
                spec: spec(),
            })
            .collect();
        assert_eq!(registrations, expected);
    }

    #[test]
    fn a_list_selector_registers_its_members() {
        let rules = vec![set_rule(
            1,
            1,
            RuleMode::Active,
            bid_falls(Selector::List(list(1))),
        )];
        assert_eq!(
            keys(&set(rules).detector_registrations(tenant(1))),
            [
                (rule_id(1), version(1), token(30)),
                (rule_id(1), version(1), token(40)),
            ]
        );
        // An empty list selects nothing.
        let empty = vec![set_rule(
            1,
            1,
            RuleMode::Active,
            bid_falls(Selector::List(list(2))),
        )];
        assert!(set(empty).detector_registrations(tenant(1)).is_empty());
    }

    #[test]
    fn shadow_rules_register_like_active_ones_in_rule_order() {
        let rules = vec![
            set_rule(
                2,
                1,
                RuleMode::Active,
                bid_falls(Selector::Ids(vec![token(1)])),
            ),
            set_rule(
                1,
                2,
                RuleMode::Shadow,
                bid_falls(Selector::Ids(vec![token(5)])),
            ),
        ];
        assert_eq!(
            keys(&set(rules).detector_registrations(tenant(1))),
            [
                (rule_id(1), version(2), token(5)),
                (rule_id(2), version(1), token(1)),
            ]
        );
    }

    #[test]
    fn rules_without_a_detector_register_nothing() {
        let created = compiled(CompiledTrigger::MarketCreated { tags: None }, None);
        // Compile always gives a detector rule its rearm; one without it has no detector.
        let no_rearm = compiled(
            CompiledTrigger::BookPriceMove {
                tokens: Selector::Ids(vec![token(1)]),
                price: BookPrice::BestBid,
                direction: MoveDirection::Down,
                delta: Price::from_micros(50_000).unwrap(),
                window: Duration::from_secs(60),
            },
            None,
        );
        let rules = vec![
            set_rule(1, 1, RuleMode::Active, created),
            set_rule(2, 1, RuleMode::Active, no_rearm),
        ];
        assert!(set(rules).detector_registrations(tenant(1)).is_empty());
        assert!(set(Vec::new()).detector_registrations(tenant(1)).is_empty());
    }

    #[test]
    fn interest_is_unchanged_and_leaves_the_registrations_out() {
        let rules = vec![
            set_rule(1, 1, RuleMode::Active, bid_falls(Selector::List(list(1)))),
            set_rule(
                2,
                1,
                RuleMode::Shadow,
                bid_falls(Selector::Ids(vec![token(30)])),
            ),
        ];
        let set = set(rules);
        let interest = set.interest();
        assert!(interest.detectors.is_empty());
        assert_eq!(
            interest,
            SourceInterest {
                parts: BTreeSet::from([SourcePart::BookShards, SourcePart::Catalogue]),
                tokens: BTreeMap::from([(token(30), 2), (token(40), 1)]),
                ..SourceInterest::default()
            }
        );
        assert_eq!(set.detector_registrations(tenant(1)).len(), 3);
    }
}
