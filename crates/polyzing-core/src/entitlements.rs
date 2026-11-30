//! Plan limits and entitlements (A §11).
//!
//! Stub: U01 fills this module: the `Entitlements` trait (one implementation from config,
//! unlimited by default), `Action`, and the pure `check` that runs inside the writer
//! transaction of each mutating action. Frozen by U00b2: the names below and the fields of
//! `Limits` and `LimitExceeded`.

use crate::destination::DestinationKind;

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

/// The set of destination kinds a plan allows. Representation: U01.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DestinationKinds {}

/// The retention periods of a plan (A §10.4). Representation: U01.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Retention {}

/// The per-key API request rate and burst of a plan. Representation: U01.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiRate {}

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
