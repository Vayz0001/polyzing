//! The market-state task: per-rule-version detector registrations from the compiled sets, epochs on
//! reconnect, edges with incident numbers on the edges lane (A §3.6, §6.4).
//!
//! [`MarketState`] is driven by the sources controller (U45), which turns the compiled sets into
//! one [`Registration`] per rule version and token ([`DetectorSpec::from_rule`]) and registers
//! them here: a rule edit registers the new version and unregisters the old one, in the order
//! [`Registry::register`] asks for. Each registration holds its token through [`Subscriptions`];
//! the token's shard ([`super::shards`]) keeps its book and detectors and answers whether the
//! registration fits the tenant's `detectors_per_token`. A shard opens with its first token and
//! closes with its last. The lifecycle socket, with no token, runs only while
//! [`MarketState::set_lifecycle`] says lifecycle rules exist (A §3.12).
//!
//! [`DetectorSpec::from_rule`]: polyzing_core::detect::registry::DetectorSpec::from_rule
//! [`Registry::register`]: polyzing_core::detect::registry::Registry::register

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::sync::Arc;

use polyzing_core::clock::Clock;
use polyzing_core::detect::registry::{RegisterError, Registration};
use polyzing_core::entitlements::Limits;
use polyzing_core::ids::{ConditionId, RuleId, RuleVersion, TokenId};
use polyzing_core::seams::EdgeSink;
use polyzing_net::ws::WsConnector;
use tokio::sync::{broadcast, oneshot};
use url::Url;

use super::MarketHint;
use super::resnapshot::Resnapshots;
use super::shards::{Command, Hints, Role, ShardDeps, ShardHandle, ShardStats};
use super::subscriptions::{Acquired, Holder, Released, ShardId, Subscriptions};

/// What the market-state task needs.
pub struct MarketStateDeps {
    /// The clock every wait runs on.
    pub clock: Arc<dyn Clock>,
    /// The process's WebSocket connector.
    pub connector: Arc<WsConnector>,
    /// The market channel (`POLYZING_CLOB_WS_URL`).
    pub ws_url: Url,
    /// REST book snapshots (`POLYZING_CLOB_URL`).
    pub resnapshots: Resnapshots,
    /// The engine's edges lane.
    pub edges: Arc<dyn EdgeSink>,
    /// Where lifecycle hints go ([`crate::clob`]'s consumers subscribe to it).
    pub hints: broadcast::Sender<MarketHint>,
}

impl fmt::Debug for MarketStateDeps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MarketStateDeps")
            .field("ws_url", &self.ws_url.origin().ascii_serialization())
            .finish_non_exhaustive()
    }
}

/// Why a registration was not taken.
#[derive(Debug, thiserror::Error)]
pub enum WatchError {
    /// The shard refused it: a limit, a repeat or a token that is no group key.
    #[error(transparent)]
    Register(#[from] RegisterError),
    /// The token's shard stopped; the process is going down.
    #[error("the market-state shard has stopped")]
    Stopped,
}

/// The market-state task's state: subscriptions, shards and the lifecycle socket.
#[derive(Debug)]
pub struct MarketState {
    deps: Arc<ShardDeps>,
    hints: broadcast::Sender<MarketHint>,
    subscriptions: Subscriptions,
    held: HashMap<Holder, BTreeSet<TokenId>>,
    shards: BTreeMap<ShardId, ShardHandle>,
    lifecycle: Option<ShardHandle>,
}

impl MarketState {
    /// No shard and no lifecycle socket yet. Must be used inside a tokio runtime.
    #[must_use]
    pub fn new(deps: MarketStateDeps) -> Self {
        let MarketStateDeps {
            clock,
            connector,
            ws_url,
            resnapshots,
            edges,
            hints,
        } = deps;
        Self {
            deps: Arc::new(ShardDeps {
                clock,
                connector,
                url: ws_url,
                resnapshots,
                edges,
            }),
            hints,
            subscriptions: Subscriptions::new(),
            held: HashMap::new(),
            shards: BTreeMap::new(),
            lifecycle: None,
        }
    }

    /// Registers a rule version's detector on a token of `market` (when known, so a market's
    /// tokens share a socket), under its tenant's `limits`. Waits only for the shard's answer.
    ///
    /// Cancel-safe: the token is held from before the wait, so a registration dropped while it
    /// waits is released by [`MarketState::unregister`] like one that completed. Its outcome is
    /// unknown then, even when the shard refused it: until that unregister, registering the same
    /// rule version again gives [`RegisterError::Duplicate`].
    ///
    /// # Errors
    ///
    /// [`WatchError`] when the shard refused it or has stopped; nothing was kept then.
    pub async fn register(
        &mut self,
        registration: Registration,
        limits: &Limits,
        market: Option<ConditionId>,
    ) -> Result<(), WatchError> {
        let holder = (registration.rule_id, registration.rule_version);
        let token = registration.token;
        let shard = match self.subscriptions.acquire(token, market, holder) {
            Acquired::New(shard) | Acquired::Shared(shard) => shard,
            Acquired::Duplicate(_) => return Err(RegisterError::Duplicate.into()),
        };
        self.held.entry(holder).or_default().insert(token);
        let deps = &self.deps;
        let handle = self
            .shards
            .entry(shard)
            .or_insert_with(|| ShardHandle::spawn(Arc::clone(deps), Role::Books));
        let (reply, answer) = oneshot::channel();
        let command = Command::Register {
            registration,
            limits: Box::new(limits.clone()),
            reply,
        };
        let registered = match handle.send(command) {
            Ok(()) => match answer.await {
                Ok(registered) => registered.map_err(WatchError::from),
                Err(_) => Err(WatchError::Stopped),
            },
            Err(_) => Err(WatchError::Stopped),
        };
        if let Err(err) = registered {
            self.forget(holder, &token);
            if let Released::Unsubscribed { shard, empty: true } =
                self.subscriptions.release(&token, &holder)
            {
                self.shards.remove(&shard);
            }
            return Err(err);
        }
        Ok(())
    }

    /// Removes a rule version from every token it watches; a token no rule version holds any
    /// more is unsubscribed, and a shard left with no token closes.
    pub fn unregister(&mut self, rule_id: RuleId, rule_version: RuleVersion) {
        let holder = (rule_id, rule_version);
        let Some(tokens) = self.held.remove(&holder) else {
            return;
        };
        let mut touched = BTreeSet::new();
        for token in &tokens {
            match self.subscriptions.release(token, &holder) {
                Released::Kept(shard) | Released::Unsubscribed { shard, .. } => {
                    touched.insert(shard);
                }
                Released::NotHeld => {}
            }
        }
        for shard in touched {
            let empty = self.subscriptions.tokens_of(shard).is_empty();
            if empty {
                // Dropping the handle stops the shard and closes its socket.
                self.shards.remove(&shard);
            } else if let Some(handle) = self.shards.get(&shard) {
                let command = Command::Unregister {
                    rule_id,
                    rule_version,
                };
                if handle.send(command).is_err() {
                    tracing::warn!("a stopped market-state shard missed an unregistration");
                }
            }
        }
    }

    /// Removes one token from a rule version that keeps its other tokens, so their books and open
    /// incidents go on; the token is unsubscribed if no rule version holds it any more, and its
    /// shard closes if that was its last token.
    pub fn unregister_token(
        &mut self,
        rule_id: RuleId,
        rule_version: RuleVersion,
        token: &TokenId,
    ) {
        let holder = (rule_id, rule_version);
        self.forget(holder, token);
        let shard = match self.subscriptions.release(token, &holder) {
            Released::Unsubscribed { shard, empty: true } => {
                // Dropping the handle stops the shard and closes its socket.
                self.shards.remove(&shard);
                return;
            }
            Released::Kept(shard) | Released::Unsubscribed { shard, .. } => shard,
            Released::NotHeld => return,
        };
        if let Some(handle) = self.shards.get(&shard) {
            let command = Command::UnregisterToken {
                rule_id,
                rule_version,
                token: *token,
            };
            if handle.send(command).is_err() {
                tracing::warn!("a stopped market-state shard missed an unregistration");
            }
        }
    }

    /// Registers `registration` in place of rule version `gone`'s detector on the same token, in
    /// one step on the token's shard: the token stays subscribed with its book, even when the
    /// swap is what makes room under the tenant's limits. `gone` lets go of the token whatever
    /// the outcome; a shard left with no token closes.
    ///
    /// # Errors
    ///
    /// [`WatchError`] when the shard refused `registration` or has stopped; it holds nothing
    /// then.
    pub async fn replace(
        &mut self,
        gone: (RuleId, RuleVersion),
        registration: Registration,
        limits: &Limits,
        market: Option<ConditionId>,
    ) -> Result<(), WatchError> {
        let holder = (registration.rule_id, registration.rule_version);
        let token = registration.token;
        let shard = match self.subscriptions.acquire(token, market, holder) {
            Acquired::New(shard) | Acquired::Shared(shard) => shard,
            Acquired::Duplicate(_) => {
                self.unregister_token(gone.0, gone.1, &token);
                return Err(RegisterError::Duplicate.into());
            }
        };
        self.held.entry(holder).or_default().insert(token);
        let deps = &self.deps;
        let handle = self
            .shards
            .entry(shard)
            .or_insert_with(|| ShardHandle::spawn(Arc::clone(deps), Role::Books));
        let (reply, answer) = oneshot::channel();
        let command = Command::Replace {
            gone,
            registration,
            limits: Box::new(limits.clone()),
            reply,
        };
        let registered = match handle.send(command) {
            Ok(()) => match answer.await {
                Ok(registered) => registered.map_err(WatchError::from),
                Err(_) => Err(WatchError::Stopped),
            },
            Err(_) => Err(WatchError::Stopped),
        };
        // The shard dropped `gone`'s detector on the token, so its hold goes either way; while
        // `holder` holds the token too, that release leaves it subscribed.
        self.forget(gone, &token);
        let mut released = self.subscriptions.release(&token, &gone);
        if registered.is_err() {
            self.forget(holder, &token);
            released = self.subscriptions.release(&token, &holder);
        }
        if let Released::Unsubscribed { shard, empty: true } = released {
            self.shards.remove(&shard);
        }
        registered
    }

    /// Drops `token` from what `holder` holds.
    fn forget(&mut self, holder: Holder, token: &TokenId) {
        if let Some(tokens) = self.held.get_mut(&holder) {
            tokens.remove(token);
            if tokens.is_empty() {
                self.held.remove(&holder);
            }
        }
    }

    /// Opens the lifecycle socket while `wanted` (lifecycle rules exist), and closes it otherwise.
    pub fn set_lifecycle(&mut self, wanted: bool) {
        match (wanted, self.lifecycle.is_some()) {
            (true, false) => {
                let role = Role::Lifecycle(Hints::new(self.hints.clone()));
                self.lifecycle = Some(ShardHandle::spawn(Arc::clone(&self.deps), role));
            }
            (false, true) => self.lifecycle = None,
            _ => {}
        }
    }

    /// How many book shards are open.
    #[must_use]
    pub fn shard_count(&self) -> usize {
        self.shards.len()
    }

    /// How many tokens are subscribed.
    #[must_use]
    pub fn token_count(&self) -> usize {
        self.subscriptions.token_count()
    }

    /// What the open shards and the lifecycle socket have done, summed.
    #[must_use]
    pub fn stats(&self) -> ShardStats {
        self.shards
            .values()
            .chain(&self.lifecycle)
            .fold(ShardStats::default(), |sum, shard| sum.plus(shard.stats()))
    }

    /// Stops every shard and the lifecycle socket and waits until they have.
    pub async fn shutdown(self) {
        let Self {
            shards, lifecycle, ..
        } = self;
        for shard in shards.into_values().chain(lifecycle) {
            shard.stop().await;
        }
    }
}
