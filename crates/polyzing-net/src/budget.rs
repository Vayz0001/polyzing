//! Rate budgets per (host, route family) at 25% of documented limits, in requests or CU
//! (A §3.10).
//!
//! Each family is a token bucket on the caller's `Clock`. A request waits in
//! [`Budget::acquire`] until its family has room. What a provider bills without being asked,
//! such as the compute units of an RPC subscription's notifications, is recorded with
//! [`Budget::charge`]: it never waits and may take the bucket below zero, and that debt ages
//! like any other level, so idle time pays it before the bucket's cap applies.
//!
//! The arithmetic mirrors `polyzing_core::ratelimit::TokenBucket` (the level in tokens times
//! the period in milliseconds, so rates like 75 per 10 s lose nothing to rounding, and a clock
//! stepping back adds nothing) with one difference that bucket cannot express: the level can be
//! negative. The clock is read under the budget's lock, so samples apply in the order they are
//! taken and no refill is counted twice.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use polyzing_core::clock::{Clock, UtcMillis};

/// What a family's budget counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Unit {
    /// Requests, or pages for paged HTTP APIs.
    Requests,
    /// A provider's compute units, billed per call and per subscription notification.
    ComputeUnits,
}

/// A route family on one host and its budget: `amount` units per `per`, spread evenly, of
/// which a fresh budget may spend `amount` at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Family {
    name: &'static str,
    unit: Unit,
    amount: u32,
    per: Duration,
}

impl Family {
    /// A family called `name` (unique within a [`Budget`], shown in errors) allowing `amount`
    /// `unit`s per `per`. [`Budget::new`] refuses a family that allows nothing.
    #[must_use]
    pub const fn new(name: &'static str, unit: Unit, amount: u32, per: Duration) -> Self {
        Self {
            name,
            unit,
            amount,
            per,
        }
    }

    /// The family's name.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// What the family counts.
    #[must_use]
    pub const fn unit(&self) -> Unit {
        self.unit
    }
}

const TEN_SECONDS: Duration = Duration::from_secs(10);

/// Every Data API `/v2` route together: 800 per 10 s documented, budget 200 pages.
pub const DATA_API: Family = Family::new("data_api", Unit::Requests, 200, TEN_SECONDS);
/// Data API `/v2/trades`: 300 per 10 s documented, budget 75 pages.
pub const DATA_API_TRADES: Family = Family::new("data_api_trades", Unit::Requests, 75, TEN_SECONDS);
/// Data API `/v2/positions`: 200 per 10 s documented, budget 50 pages.
pub const DATA_API_POSITIONS: Family =
    Family::new("data_api_positions", Unit::Requests, 50, TEN_SECONDS);
/// Gamma `/markets`: 300 per 10 s documented, budget 75 pages.
pub const GAMMA_MARKETS: Family = Family::new("gamma_markets", Unit::Requests, 75, TEN_SECONDS);
/// CLOB `/books`: 500 per 10 s documented, budget 125 requests.
pub const CLOB_BOOKS: Family = Family::new("clob_books", Unit::Requests, 125, TEN_SECONDS);

/// Why a budget refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BudgetError {
    /// The budget holds no family by this name and unit: a wiring bug.
    #[error("the budget has no family {0}")]
    UnknownFamily(&'static str),
    /// Two families share a name.
    #[error("the family {0} is given twice")]
    DuplicateFamily(&'static str),
    /// The family allows nothing: a zero amount or a period under a millisecond.
    #[error("the family {0} allows nothing")]
    Empty(&'static str),
    /// More than the family can ever hold at once, so waiting would never end.
    #[error("a cost of {cost} is more than the family {family} ever holds")]
    OverCapacity {
        /// The family.
        family: &'static str,
        /// The cost asked for.
        cost: u32,
    },
}

/// The budgets of a set of families, shared by every task that calls their hosts.
#[derive(Debug)]
pub struct Budget {
    clock: Arc<dyn Clock>,
    accounts: Mutex<HashMap<&'static str, Account>>,
}

impl Budget {
    /// A budget with every family full.
    ///
    /// # Errors
    ///
    /// [`BudgetError::DuplicateFamily`] when two families share a name, and
    /// [`BudgetError::Empty`] for a family that allows nothing.
    pub fn new(
        clock: Arc<dyn Clock>,
        families: impl IntoIterator<Item = Family>,
    ) -> Result<Self, BudgetError> {
        let now = clock.now();
        let mut accounts = HashMap::new();
        for family in families {
            let account = Account::new(family, now)?;
            match accounts.entry(family.name) {
                Entry::Occupied(_) => return Err(BudgetError::DuplicateFamily(family.name)),
                Entry::Vacant(slot) => {
                    slot.insert(account);
                }
            }
        }
        Ok(Self {
            clock,
            accounts: Mutex::new(accounts),
        })
    }

    /// Waits until `family` has `cost` units, after any debt, and takes them. A zero cost
    /// returns at once.
    ///
    /// # Errors
    ///
    /// [`BudgetError::UnknownFamily`] for a family this budget does not hold, and
    /// [`BudgetError::OverCapacity`] for a cost above the family's amount.
    pub async fn acquire(&self, family: &Family, cost: u32) -> Result<(), BudgetError> {
        loop {
            let wait = match self.account(family, |account, now| account.take(now, cost))? {
                Ok(()) => return Ok(()),
                Err(wait) => wait,
            };
            self.clock.sleep(wait).await;
        }
    }

    /// Records `cost` units the provider billed without being asked, such as a subscription's
    /// notifications. Never waits: what the family cannot cover now is a debt that refills pay
    /// before anything else.
    ///
    /// # Errors
    ///
    /// [`BudgetError::UnknownFamily`] for a family this budget does not hold.
    pub fn charge(&self, family: &Family, cost: u32) -> Result<(), BudgetError> {
        self.account(family, |account, now| {
            account.charge(now, cost);
            Ok(())
        })
    }

    /// Every unit `family` has taken or been charged since the budget was made.
    ///
    /// # Errors
    ///
    /// [`BudgetError::UnknownFamily`] for a family this budget does not hold.
    pub fn spent(&self, family: &Family) -> Result<u64, BudgetError> {
        self.account(family, |account, _| Ok(account.spent))
    }

    /// Runs `with` on `family`'s account and the clock's time, read under the lock.
    fn account<T>(
        &self,
        family: &Family,
        with: impl FnOnce(&mut Account, UtcMillis) -> Result<T, BudgetError>,
    ) -> Result<T, BudgetError> {
        let mut accounts = self.lock();
        let now = self.clock.now();
        match accounts.get_mut(family.name) {
            Some(account) if account.family == *family => with(account, now),
            _ => Err(BudgetError::UnknownFamily(family.name)),
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<&'static str, Account>> {
        // Every update leaves an account consistent, so a poisoned lock is still safe to use.
        self.accounts.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// One family's bucket.
#[derive(Debug)]
struct Account {
    family: Family,
    /// The period in whole milliseconds, at least one.
    period_ms: u64,
    /// Tokens times `period_ms`; below zero while charged units are owed.
    level: i128,
    last: UtcMillis,
    spent: u64,
}

impl Account {
    fn new(family: Family, now: UtcMillis) -> Result<Self, BudgetError> {
        let period_ms = u64::try_from(family.per.as_millis()).unwrap_or(u64::MAX);
        if family.amount == 0 || period_ms == 0 {
            return Err(BudgetError::Empty(family.name));
        }
        let mut account = Self {
            family,
            period_ms,
            level: 0,
            last: now,
            spent: 0,
        };
        account.level = account.units(family.amount);
        Ok(account)
    }

    /// `tokens` in the level's unit.
    fn units(&self, tokens: u32) -> i128 {
        i128::from(tokens) * i128::from(self.period_ms)
    }

    /// Adds the refill since the last sample, debt first, then caps the level at a full bucket.
    /// A clock that went back adds nothing, and later refills count from its earlier time.
    fn refill(&mut self, now: UtcMillis) {
        let elapsed = now.saturating_duration_since(self.last).as_millis();
        let added = elapsed.saturating_mul(u128::from(self.family.amount));
        let added = i128::try_from(added).unwrap_or(i128::MAX);
        self.level = self
            .level
            .saturating_add(added)
            .min(self.units(self.family.amount));
        self.last = now;
    }

    /// Takes `cost`, or says how long until the family holds it.
    fn take(&mut self, now: UtcMillis, cost: u32) -> Result<Result<(), Duration>, BudgetError> {
        if cost == 0 {
            return Ok(Ok(()));
        }
        if cost > self.family.amount {
            return Err(BudgetError::OverCapacity {
                family: self.family.name,
                cost,
            });
        }
        self.refill(now);
        let need = self.units(cost);
        let missing = need.saturating_sub(self.level);
        if missing <= 0 {
            self.level -= need;
            self.spent = self.spent.saturating_add(u64::from(cost));
            return Ok(Ok(()));
        }
        // One millisecond refills `amount` units.
        let missing = u128::try_from(missing).unwrap_or(u128::MAX);
        let wait_ms = missing.div_ceil(u128::from(self.family.amount));
        Ok(Err(Duration::from_millis(
            u64::try_from(wait_ms).unwrap_or(u64::MAX),
        )))
    }

    fn charge(&mut self, now: UtcMillis, cost: u32) {
        self.refill(now);
        self.level = self.level.saturating_sub(self.units(cost));
        self.spent = self.spent.saturating_add(u64::from(cost));
    }
}
