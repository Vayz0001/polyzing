//! Token refcounts across rules and tenants, shard rebalancing above 300 tokens, and the lifecycle
//! socket only while lifecycle rules exist (A §3.6, §3.12).
//!
//! [`Subscriptions`] is the bookkeeping of the market-state task, without I/O: which rule versions
//! hold each token, and which shard reads it. A token is subscribed while any rule version holds
//! it, across rules and tenants, and released by the last one. Shards hold at most
//! [`MAX_TOKENS_PER_SHARD`] tokens: a new token joins the shard of its market's other tokens when
//! that shard has room, since one `price_change` frame covers both outcomes of a market, else the
//! first shard with room, else a new shard; so past 300 tokens the load spreads over more sockets.
//! A shard whose last token is released closes. Tokens never move between live shards: a move
//! would cost the token its book and windows. The lifecycle socket subscribes no token and is not
//! counted here: the market-state task opens it only while lifecycle rules exist.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use polyzing_core::ids::{ConditionId, RuleId, RuleVersion, TokenId};

/// The most tokens one socket subscribes (A §3.6).
pub const MAX_TOKENS_PER_SHARD: usize = 300;

/// A book shard: one socket and the task reading it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ShardId(u32);

/// A rule version holding a token.
pub type Holder = (RuleId, RuleVersion);

/// What [`Subscriptions::acquire` did.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Acquired {
    /// The token was not subscribed: it now is, in this shard.
    New(ShardId),
    /// The token was already subscribed in this shard; one more holder.
    Shared(ShardId),
    /// This holder already holds the token; nothing changed.
    Duplicate(ShardId),
}

/// What [`Subscriptions::release` did.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Released {
    /// Other holders keep the token.
    Kept(ShardId),
    /// The last holder let go: the token leaves its shard, and the shard is `empty` when it
    /// was the shard's last token.
    Unsubscribed {
        /// The shard the token left.
        shard: ShardId,
        /// Whether the shard has no token left.
        empty: bool,
    },
    /// The holder did not hold the token.
    NotHeld,
}

/// Token refcounts and shard placement.
#[derive(Debug, Default)]
pub struct Subscriptions {
    tokens: HashMap<TokenId, Subscribed>,
    shards: BTreeMap<ShardId, BTreeSet<TokenId>>,
    next_shard: u32,
}

#[derive(Debug)]
struct Subscribed {
    shard: ShardId,
    market: Option<ConditionId>,
    holders: BTreeSet<Holder>,
}

impl Subscriptions {
    /// No token subscribed.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// `holder` holds `token` of `market` (when known), subscribing it if it is new.
    pub fn acquire(
        &mut self,
        token: TokenId,
        market: Option<ConditionId>,
        holder: Holder,
    ) -> Acquired {
        if let Some(subscribed) = self.tokens.get_mut(&token) {
            if subscribed.market.is_none() {
                subscribed.market = market;
            }
            return if subscribed.holders.insert(holder) {
                Acquired::Shared(subscribed.shard)
            } else {
                Acquired::Duplicate(subscribed.shard)
            };
        }
        let shard = self.place(market);
        self.shards.entry(shard).or_default().insert(token);
        self.tokens.insert(
            token,
            Subscribed {
                shard,
                market,
                holders: BTreeSet::from([holder]),
            },
        );
        Acquired::New(shard)
    }

    /// `holder` lets go of `token`.
    pub fn release(&mut self, token: &TokenId, holder: &Holder) -> Released {
        let Some(subscribed) = self.tokens.get_mut(token) else {
            return Released::NotHeld;
        };
        if !subscribed.holders.remove(holder) {
            return Released::NotHeld;
        }
        let shard = subscribed.shard;
        if !subscribed.holders.is_empty() {
            return Released::Kept(shard);
        }
        self.tokens.remove(token);
        let empty = match self.shards.get_mut(&shard) {
            Some(tokens) => {
                tokens.remove(token);
                tokens.is_empty()
            }
            None => true,
        };
        if empty {
            self.shards.remove(&shard);
        }
        Released::Unsubscribed { shard, empty }
    }

    /// The shard reading `token`.
    #[must_use]
    pub fn shard_of(&self, token: &TokenId) -> Option<ShardId> {
        self.tokens.get(token).map(|subscribed| subscribed.shard)
    }

    /// The tokens of `shard`, sorted.
    #[must_use]
    pub fn tokens_of(&self, shard: ShardId) -> Vec<TokenId> {
        self.shards
            .get(&shard)
            .map(|tokens| tokens.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Every open shard and its token count.
    pub fn shards(&self) -> impl Iterator<Item = (ShardId, usize)> + '_ {
        self.shards
            .iter()
            .map(|(shard, tokens)| (*shard, tokens.len()))
    }

    /// How many tokens are subscribed.
    #[must_use]
    pub fn token_count(&self) -> usize {
        self.tokens.len()
    }

    /// The shard of the market's other tokens when it has room, else the first with room, else a
    /// new one.
    fn place(&mut self, market: Option<ConditionId>) -> ShardId {
        let has_room = |shard: &ShardId| {
            self.shards
                .get(shard)
                .is_some_and(|tokens| tokens.len() < MAX_TOKENS_PER_SHARD)
        };
        let sibling = market.and_then(|market| {
            self.tokens
                .values()
                .find(|other| other.market == Some(market) && has_room(&other.shard))
                .map(|other| other.shard)
        });
        if let Some(shard) = sibling {
            return shard;
        }
        if let Some(shard) = self.shards.keys().copied().find(|shard| has_room(shard)) {
            return shard;
        }
        let shard = ShardId(self.next_shard);
        self.next_shard = self.next_shard.wrapping_add(1);
        shard
    }
}

#[cfg(test)]
mod tests {
    use polyzing_core::ids::{ConditionId, RuleId, RuleVersion, TokenId};

    use super::{Acquired, Holder, MAX_TOKENS_PER_SHARD, Released, ShardId, Subscriptions};

    fn token(n: u32) -> TokenId {
        let mut bytes = [0; 32];
        bytes[28..].copy_from_slice(&n.to_be_bytes());
        TokenId::from_be_bytes(bytes)
    }

    fn market(n: u8) -> ConditionId {
        format!("0x{}", format!("{n:02x}").repeat(32))
            .parse()
            .unwrap()
    }

    fn holder(n: u32) -> Holder {
        (
            format!("rul_{n:032x}").parse::<RuleId>().unwrap(),
            RuleVersion::new(1).unwrap(),
        )
    }

    #[test]
    fn a_token_stays_until_its_last_holder_lets_go() {
        let mut subscriptions = Subscriptions::new();
        let shard = ShardId(0);
        assert_eq!(
            subscriptions.acquire(token(1), None, holder(1)),
            Acquired::New(shard)
        );
        assert_eq!(
            subscriptions.acquire(token(1), None, holder(2)),
            Acquired::Shared(shard)
        );
        assert_eq!(
            subscriptions.acquire(token(1), None, holder(2)),
            Acquired::Duplicate(shard)
        );
        assert_eq!(
            subscriptions.release(&token(1), &holder(3)),
            Released::NotHeld
        );
        assert_eq!(
            subscriptions.release(&token(1), &holder(1)),
            Released::Kept(shard)
        );
        assert_eq!(
            subscriptions.release(&token(1), &holder(2)),
            Released::Unsubscribed { shard, empty: true }
        );
        assert_eq!(
            subscriptions.release(&token(1), &holder(2)),
            Released::NotHeld
        );
        assert_eq!(subscriptions.token_count(), 0);
        assert_eq!(subscriptions.shards().count(), 0);
    }

    #[test]
    fn past_300_tokens_a_second_shard_opens_and_markets_stay_together() {
        let mut subscriptions = Subscriptions::new();
        for n in 0..u32::try_from(MAX_TOKENS_PER_SHARD - 1).unwrap() {
            subscriptions.acquire(token(n), None, holder(1));
        }
        // One slot left: the first outcome of market 7 takes it, the second cannot follow.
        let first = subscriptions.acquire(token(1_000), Some(market(7)), holder(1));
        let second = subscriptions.acquire(token(1_001), Some(market(7)), holder(1));
        assert_eq!(first, Acquired::New(ShardId(0)));
        assert_eq!(second, Acquired::New(ShardId(1)));
        // Market 8's outcomes share the new shard.
        let third = subscriptions.acquire(token(2_000), Some(market(8)), holder(1));
        let fourth = subscriptions.acquire(token(2_001), Some(market(8)), holder(1));
        assert_eq!(
            (third, fourth),
            (Acquired::New(ShardId(1)), Acquired::New(ShardId(1)))
        );
        let loads: Vec<_> = subscriptions.shards().collect();
        assert_eq!(
            loads,
            vec![(ShardId(0), MAX_TOKENS_PER_SHARD), (ShardId(1), 3)]
        );
        // A freed slot in the first shard is used before the second fills.
        subscriptions.release(&token(5), &holder(1));
        assert_eq!(
            subscriptions.acquire(token(3_000), None, holder(1)),
            Acquired::New(ShardId(0))
        );
    }
}
