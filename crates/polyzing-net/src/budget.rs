//! Rate budgets per (host, route family) at 25% of documented limits, in requests or CU
//! (A §3.10).
//!
//! Each family is a `TokenBucket` from `polyzing-core` on the caller's `Clock`. A request
//! waits in [`Budget::acquire`] until its family has room. What a provider bills without being
//! asked, such as the compute units of an RPC subscription's notifications, is recorded with
//! [`Budget::charge`]: it never waits, and what the bucket cannot cover becomes a debt that the
//! family's next acquires pay first.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::ratelimit::{Denied, TokenBucket};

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
            let now = self.clock.now();
            let wait = match self.account(family, |account| account.take(now, cost))? {
                Ok(()) => return Ok(()),
                Err(wait) => wait,
            };
            self.clock.sleep(wait).await;
        }
    }

    /// Records `cost` units the provider billed without being asked, such as a subscription's
    /// notifications. Never waits: what the family cannot cover now is a debt its next
    /// acquires pay first.
    ///
    /// # Errors
    ///
    /// [`BudgetError::UnknownFamily`] for a family this budget does not hold.
    pub fn charge(&self, family: &Family, cost: u32) -> Result<(), BudgetError> {
        let now = self.clock.now();
        self.account(family, |account| {
            account.owed = account.owed.saturating_add(u64::from(cost));
            account.spent = account.spent.saturating_add(u64::from(cost));
            // What the bucket holds now pays the debt; a remainder waits for the next acquire.
            match account.settle(now) {
                Ok(()) | Err(_) => Ok(()),
            }
        })
    }

    /// Every unit `family` has taken or been charged since the budget was made.
    ///
    /// # Errors
    ///
    /// [`BudgetError::UnknownFamily`] for a family this budget does not hold.
    pub fn spent(&self, family: &Family) -> Result<u64, BudgetError> {
        self.account(family, |account| Ok(account.spent))
    }

    fn account<T>(
        &self,
        family: &Family,
        with: impl FnOnce(&mut Account) -> Result<T, BudgetError>,
    ) -> Result<T, BudgetError> {
        let mut accounts = self.lock();
        match accounts.get_mut(family.name) {
            Some(account) if account.family == *family => with(account),
            _ => Err(BudgetError::UnknownFamily(family.name)),
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<&'static str, Account>> {
        // Every update leaves an account consistent, so a poisoned lock is still safe to use.
        self.accounts.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// One family's bucket and what it owes.
#[derive(Debug)]
struct Account {
    family: Family,
    bucket: TokenBucket,
    capacity: u32,
    /// Charged units the bucket has not covered yet.
    owed: u64,
    spent: u64,
}

impl Account {
    fn new(family: Family, now: UtcMillis) -> Result<Self, BudgetError> {
        let amount = NonZeroU32::new(family.amount)
            .filter(|_| family.per.as_millis() > 0)
            .ok_or(BudgetError::Empty(family.name))?;
        Ok(Self {
            family,
            bucket: TokenBucket::new(amount, amount, family.per, now),
            capacity: amount.get(),
            owed: 0,
            spent: 0,
        })
    }

    /// Takes `cost` after paying the debt, or says how long to wait before trying again.
    fn take(&mut self, now: UtcMillis, cost: u32) -> Result<Result<(), Duration>, BudgetError> {
        if cost == 0 {
            return Ok(Ok(()));
        }
        if cost > self.capacity {
            return Err(self.over_capacity(cost));
        }
        if let Err(wait) = self.settle(now) {
            return Ok(Err(wait));
        }
        match self.bucket.try_take(now, cost) {
            Ok(()) => {
                self.spent = self.spent.saturating_add(u64::from(cost));
                Ok(Ok(()))
            }
            Err(Denied::RetryAfter(wait)) => Ok(Err(wait)),
            Err(Denied::OverCapacity) => Err(self.over_capacity(cost)),
        }
    }

    /// Pays the debt from the bucket, a bucketful at a time, or says how long until the next
    /// part can be paid.
    fn settle(&mut self, now: UtcMillis) -> Result<(), Duration> {
        while self.owed > 0 {
            let part =
                u32::try_from(self.owed.min(u64::from(self.capacity))).unwrap_or(self.capacity);
            match self.bucket.try_take(now, part) {
                Ok(()) => self.owed = self.owed.saturating_sub(u64::from(part)),
                Err(Denied::RetryAfter(wait)) => return Err(wait),
                // `part` never exceeds the capacity; waiting a whole period is the safe answer.
                Err(Denied::OverCapacity) => return Err(self.family.per),
            }
        }
        Ok(())
    }

    const fn over_capacity(&self, cost: u32) -> BudgetError {
        BudgetError::OverCapacity {
            family: self.family.name,
            cost,
        }
    }
}
