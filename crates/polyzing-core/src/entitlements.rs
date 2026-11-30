//! Plan limits and entitlements (A §11).
//!
//! The `Entitlements` trait gives a tenant's `Limits` (self-host: one implementation from config,
//! unlimited by default), and the pure [`check`] runs inside the writer transaction of each
//! mutating action. Frozen by U00b2: the names `Cap`, `Limits`, `DestinationKinds`, `Retention`,
//! `ApiRate`, `LimitKind` and `LimitExceeded`, and the fields of `Limits` and `LimitExceeded`.

use std::num::NonZeroU32;
use std::time::Duration;

use crate::destination::DestinationKind;
use crate::ids::TenantId;

/// A count limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Cap {
    /// No limit: the self-host default.
    Unlimited,
    /// At most this many.
    AtMost(u32),
}

/// A tenant's plan limits. Self-host gets unlimited values unless the operator sets
/// `POLYZING_LIMIT_*`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Rules, whatever their status.
    pub rules: Cap,
    /// Rules with an `any` subject (self-host default 200, A §6.5). The instance-wide operator
    /// cap is separate and refuses with `LimitKind::InstanceCapacity`.
    pub any_rules: Cap,
    /// Distinct followed wallets.
    pub wallets: Cap,
    /// Distinct watched markets.
    pub markets: Cap,
    /// Distinct book tokens with detectors.
    pub book_tokens: Cap,
    /// Distinct detector keys per token (default 16); identical keys are shared and free
    /// (A §6.5).
    pub detectors_per_token: Cap,
    /// Destinations.
    pub destinations: Cap,
    /// The destination kinds the plan allows.
    pub destination_kinds: DestinationKinds,
    /// Connector sources.
    pub sources: Cap,
    /// Members of the tenant.
    pub members: Cap,
    /// How long the tenant's rows are kept.
    pub retention: Retention,
    /// Requests per second and burst per API key (A §8.4: 50 and 100).
    pub api_rate: ApiRate,
    /// Deliveries per day; past it deliveries are `held`, never dropped (A §7.1).
    pub deliveries_per_day: Cap,
}

impl Default for Limits {
    /// The self-host defaults: unlimited, except `any_rules` (200), `detectors_per_token` (16),
    /// the API rate (A §8.4) and the retention periods (A §10.4).
    fn default() -> Self {
        Self {
            rules: Cap::Unlimited,
            any_rules: Cap::AtMost(200),
            wallets: Cap::Unlimited,
            markets: Cap::Unlimited,
            book_tokens: Cap::Unlimited,
            detectors_per_token: Cap::AtMost(16),
            destinations: Cap::Unlimited,
            destination_kinds: DestinationKinds::all(),
            sources: Cap::Unlimited,
            members: Cap::Unlimited,
            retention: Retention::default(),
            api_rate: ApiRate::default(),
            deliveries_per_day: Cap::Unlimited,
        }
    }
}

/// The set of destination kinds a plan allows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DestinationKinds {
    /// One bit per kind, from [`kind_bit`].
    bits: u8,
}

const fn kind_bit(kind: DestinationKind) -> u8 {
    match kind {
        DestinationKind::Webhook => 1,
        DestinationKind::DiscordWebhook => 1 << 1,
        DestinationKind::DiscordBotChannel => 1 << 2,
    }
}

impl DestinationKinds {
    /// Every kind.
    #[must_use]
    pub const fn all() -> Self {
        Self::none()
            .with(DestinationKind::Webhook)
            .with(DestinationKind::DiscordWebhook)
            .with(DestinationKind::DiscordBotChannel)
    }

    /// No kind.
    #[must_use]
    pub const fn none() -> Self {
        Self { bits: 0 }
    }

    /// This set with `kind` added.
    #[must_use]
    pub const fn with(self, kind: DestinationKind) -> Self {
        Self {
            bits: self.bits | kind_bit(kind),
        }
    }

    /// Whether the set holds `kind`.
    #[must_use]
    pub const fn allows(&self, kind: DestinationKind) -> bool {
        self.bits & kind_bit(kind) != 0
    }
}

/// How long a plan keeps a tenant's rows (A §10.4). Rows referenced by open alerts or pending
/// deliveries are kept regardless.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Retention {
    /// Alerts and their transitions.
    pub alerts: Duration,
    /// Connector events.
    pub events: Duration,
    /// Delivery rows.
    pub deliveries: Duration,
    /// The audit log.
    pub audit_log: Duration,
}

const DAY: Duration = Duration::from_secs(86_400);

impl Default for Retention {
    /// A §10.4: alerts 90 days, events and deliveries 30, the audit log 365.
    fn default() -> Self {
        Self {
            alerts: DAY.saturating_mul(90),
            events: DAY.saturating_mul(30),
            deliveries: DAY.saturating_mul(30),
            audit_log: DAY.saturating_mul(365),
        }
    }
}

/// The per-key API request rate and burst of a plan: a token bucket refilled with `per_second`
/// tokens a second, holding at most `burst`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiRate {
    /// Sustained requests per second.
    pub per_second: NonZeroU32,
    /// Requests allowed at once after an idle spell.
    pub burst: NonZeroU32,
}

impl Default for ApiRate {
    /// A §8.4: 50 requests a second, burst 100.
    fn default() -> Self {
        Self {
            per_second: NonZeroU32::new(50).unwrap_or(NonZeroU32::MIN),
            burst: NonZeroU32::new(100).unwrap_or(NonZeroU32::MIN),
        }
    }
}

/// The limit an action or a delivery ran into: the `kind` of a `limit-exceeded` problem
/// (A §8.4) and the payload of `RouteOutcome::Held`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LimitKind {
    /// `Limits::rules`.
    Rules,
    /// `Limits::any_rules`.
    AnyRules,
    /// `Limits::wallets`.
    Wallets,
    /// `Limits::markets`.
    Markets,
    /// `Limits::book_tokens`.
    BookTokens,
    /// `Limits::detectors_per_token`.
    DetectorsPerToken,
    /// `Limits::destinations`.
    Destinations,
    /// A destination kind the plan does not allow.
    DestinationKind(DestinationKind),
    /// `Limits::sources`.
    Sources,
    /// `Limits::members`.
    Members,
    /// `Limits::deliveries_per_day`.
    DeliveriesPerDay,
    /// The instance-wide operator cap on `any` rules; the error never names other tenants
    /// (A §6.5).
    InstanceCapacity,
}

/// An action refused by a limit (A §8.4: `limit-exceeded` with `kind` and `max`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LimitExceeded {
    /// Which limit.
    pub kind: LimitKind,
    /// Its value.
    pub max: u32,
}

/// Where a tenant's [`Limits`] come from: the operator's config on self-host, a plan table when
/// hosted (A §11).
pub trait Entitlements: Send + Sync {
    /// The limits of `tenant`.
    fn limits(&self, tenant: TenantId) -> Limits;
}

/// The self-host entitlements: the same configured limits for every tenant.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConfigEntitlements {
    limits: Limits,
}

impl ConfigEntitlements {
    /// Entitlements that give every tenant `limits`.
    #[must_use]
    pub const fn new(limits: Limits) -> Self {
        Self { limits }
    }
}

impl Entitlements for ConfigEntitlements {
    fn limits(&self, _tenant: TenantId) -> Limits {
        self.limits.clone()
    }
}

/// How much a counted resource would grow: `existing` now, `adding` more.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Growth {
    /// The count before the action, read in the same transaction.
    pub existing: u32,
    /// How many the action adds.
    pub adding: u32,
}

/// A mutating action that a plan limits. An `any` rule is checked as both `AddRules` and
/// `AddAnyRules`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Action {
    /// Create rules ([`Limits::rules`]).
    AddRules(Growth),
    /// Create rules with an `any` subject ([`Limits::any_rules`]).
    AddAnyRules(Growth),
    /// Follow wallets ([`Limits::wallets`]).
    AddWallets(Growth),
    /// Watch markets ([`Limits::markets`]).
    AddMarkets(Growth),
    /// Put detectors on book tokens not yet watched ([`Limits::book_tokens`]).
    AddBookTokens(Growth),
    /// Add distinct detector keys to one token ([`Limits::detectors_per_token`]).
    AddDetectorsToToken(Growth),
    /// Create a destination of `kind` ([`Limits::destinations`],
    /// [`Limits::destination_kinds`]).
    AddDestination {
        /// The kind of the new destination.
        kind: DestinationKind,
        /// The tenant's destinations before it.
        existing: u32,
    },
    /// Create connector sources ([`Limits::sources`]).
    AddSources(Growth),
    /// Add members ([`Limits::members`]).
    AddMembers(Growth),
    /// Assign deliveries today ([`Limits::deliveries_per_day`]); refused ones are held, never
    /// dropped (A §7.1).
    Deliver(Growth),
}

/// Whether `limits` allow `action`. Pure: the caller reads the counts in the writer transaction
/// that performs the action.
///
/// An action that adds nothing always passes, so a tenant over its plan after a downgrade keeps
/// what it has (A §11).
///
/// # Errors
///
/// The [`LimitExceeded`] the action ran into. A destination kind outside the plan reports
/// `max: 0`.
pub fn check(limits: &Limits, action: Action) -> Result<(), LimitExceeded> {
    let (kind, cap, growth) = match action {
        Action::AddRules(growth) => (LimitKind::Rules, limits.rules, growth),
        Action::AddAnyRules(growth) => (LimitKind::AnyRules, limits.any_rules, growth),
        Action::AddWallets(growth) => (LimitKind::Wallets, limits.wallets, growth),
        Action::AddMarkets(growth) => (LimitKind::Markets, limits.markets, growth),
        Action::AddBookTokens(growth) => (LimitKind::BookTokens, limits.book_tokens, growth),
        Action::AddDetectorsToToken(growth) => (
            LimitKind::DetectorsPerToken,
            limits.detectors_per_token,
            growth,
        ),
        Action::AddDestination { kind, existing } => {
            if !limits.destination_kinds.allows(kind) {
                return Err(LimitExceeded {
                    kind: LimitKind::DestinationKind(kind),
                    max: 0,
                });
            }
            let growth = Growth {
                existing,
                adding: 1,
            };
            (LimitKind::Destinations, limits.destinations, growth)
        }
        Action::AddSources(growth) => (LimitKind::Sources, limits.sources, growth),
        Action::AddMembers(growth) => (LimitKind::Members, limits.members, growth),
        Action::Deliver(growth) => (
            LimitKind::DeliveriesPerDay,
            limits.deliveries_per_day,
            growth,
        ),
    };
    match cap {
        Cap::AtMost(max)
            if growth.adding > 0
                && u64::from(growth.existing) + u64::from(growth.adding) > u64::from(max) =>
        {
            Err(LimitExceeded { kind, max })
        }
        Cap::AtMost(_) | Cap::Unlimited => Ok(()),
    }
}
